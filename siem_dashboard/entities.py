"""Entity pages, pivoting, saved searches and mini query syntax
(v3 Phase 6).

One place for everything that answers "show me everything about this
user / IP / service" and "find events/incidents matching these
fields":

- Entity summary + unified timeline (events + incidents + risk
  points; Phase 7 notes slot in as another timeline kind) with
  keyset pagination, plus peer lists (user<->IP, IP<->service,
  service<->user/IP). Every query is filtered by the viewer's
  target scope (``scope.py``); an entity with no data in scope
  renders the same honest empty state whether it exists only
  outside the scope or not at all, so entity pages are never an
  existence oracle across scopes.
- A mini query syntax (``user:alice ip:1.2.3.4 type:login_failed
  severity:>=high after:-24h``) parsed into an allowlisted filter
  list and compiled to parameterized SQL. User input is only ever
  a bound parameter, never concatenated into SQL. Unknown fields,
  operators or values raise :class:`QueryError` and nothing runs
  (no partial execution). Plain text without ``field:`` tokens
  keeps working as the old free-text search.
- Saved searches: the same validated filter list stored as JSON,
  owner-only edit/delete, optionally shared within scope. A shared
  search is visible only when the viewer's scope intersects the
  search's effective targets, and it always runs under the
  viewer's own scope, so sharing can never widen access.

Nothing here blocks anything automatically; pages inform, the
analyst decides. See docs/ENTITIES_AND_SEARCH.md.
"""
import base64
import ipaddress
import json
import os
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Optional

from . import cases, enrich, risk, scope as scopemod, services
from .db import audit, now_iso

ENTITY_TYPES = ('user', 'ip', 'service')
SEVERITIES = ('low', 'medium', 'high', 'critical')
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}
DISPOSITIONS = ('OPEN', 'INVESTIGATING', 'CONTAINED',
                'FALSE_POSITIVE')
INCIDENT_CATEGORIES = ('A01', 'A02', 'A03', 'A04', 'A05', 'A06',
                       'A07', 'A08', 'A09', 'A10', 'DDoS')
WEB_CATEGORIES = ('sqli', 'xss', 'cmdi', 'xxe', 'traversal',
                  'ssrf', 'open_redirect', 'scanner')
OPEN_DISPOSITIONS = ('OPEN', 'INVESTIGATING')
STATUSES = ('NEW', 'ACKNOWLEDGED', 'INVESTIGATING', 'RESOLVED',
            'CLOSED')
ACTIVE_STATUSES = ('NEW', 'ACKNOWLEDGED', 'INVESTIGATING')
KINDS = ('events', 'incidents')

CONFIG_KEYS = (
    'SIEM_ENTITY_TIMELINE_PAGE_SIZE', 'SIEM_ENTITY_PEER_LIMIT',
    'SIEM_SAVED_SEARCH_MAX_PER_USER',
)
_runtime_config: dict = {}


def set_runtime_config(overrides: Optional[dict]) -> None:
    """Remember the app's config, like notify/enrich/risk."""
    global _runtime_config
    _runtime_config = dict(overrides or {})


def resolve_config(overrides: Optional[dict] = None) -> dict:
    """Effective config: overrides, runtime config, environment,
    then safe defaults. Invalid values fall back, never crash."""
    merged = dict(_runtime_config)
    if overrides:
        merged.update(overrides)

    def pick_int(key, default, low, high):
        raw = merged.get(key)
        if raw in (None, ''):
            raw = os.environ.get(key, '')
        try:
            value = int(float(raw))
        except (TypeError, ValueError, OverflowError):
            return default
        return value if low <= value <= high else default

    return {
        'timeline_page_size': pick_int(
            'SIEM_ENTITY_TIMELINE_PAGE_SIZE', 25, 1, 100),
        'peer_limit': pick_int('SIEM_ENTITY_PEER_LIMIT', 10, 1, 50),
        'saved_search_max': pick_int(
            'SIEM_SAVED_SEARCH_MAX_PER_USER', 50, 1, 1000),
    }


class QueryError(ValueError):
    """A query / saved-search filter problem with a message safe
    to show the analyst. Raised before any SQL runs."""


# ---------------------------------------------------------------------
# Mini query syntax -> validated filter list -> parameterized SQL
# ---------------------------------------------------------------------
# Canonical fields and their aliases. A filter is a dict
# {'field', 'op', 'value'} with op in eq/ne/contains/gte/gt/lte/lt;
# after/before carry op 'eq' and a relative ('-24h') or ISO value
# that is resolved at compile time, so a saved search stays
# relative instead of freezing yesterday's timestamp.
FIELD_ALIASES = {
    'user': 'user', 'username': 'user',
    'ip': 'ip', 'source_ip': 'ip',
    'type': 'type', 'event_type': 'type',
    'severity': 'severity',
    'service': 'service',
    'target': 'target', 'target_id': 'target',
    'category': 'category',
    'disposition': 'disposition', 'status': 'status',
    'after': 'after', 'since': 'after',
    'before': 'before', 'until': 'before',
    'text': 'text',
}
# Which fields each view supports. severity/disposition exist only
# on incidents (events carry no severity); everything else is
# shared, with type/category mapped per view at compile time.
FIELDS_BY_KIND = {
    'events': {'user', 'ip', 'type', 'service', 'target',
               'category', 'after', 'before', 'text'},
    'incidents': {'user', 'ip', 'type', 'severity', 'service',
                  'target', 'category', 'disposition', 'status',
                  'after',
                  'before', 'text'},
}
_CONTAINS_FIELDS = {'user', 'text'}
_COMPARE_FIELDS = {'severity'}
_TYPE_RE = re.compile(r'^[a-z][a-z0-9_-]{0,63}$')
_RELATIVE_RE = re.compile(r'^-(\d{1,6})(m|h|d|w)$')
_FIELD_TOKEN_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*:')


def is_query_syntax(text: str) -> bool:
    """True when the search text uses ``field:value`` tokens.

    Any token shaped like ``word:...`` switches the whole box to
    query syntax (and then every token must be a valid field
    filter, so a typo is a clear error instead of a silent
    free-text search). Text with no such token is plain search,
    exactly as before Phase 6."""
    try:
        tokens = _tokenize(text or '')
    except QueryError:
        # Unbalanced quote in something field-shaped is a query
        # error, not plain text; plain text with a stray quote
        # stays plain.
        return bool(re.search(r'(?:^|\s)[A-Za-z_][A-Za-z0-9_]*:',
                              text or ''))
    return any(_FIELD_TOKEN_RE.match(tok) for tok in tokens)


def _tokenize(text: str) -> list:
    """Split on whitespace, honouring single/double quotes so
    values may contain spaces: user:"alice smith". Backslash
    escapes the next character inside double quotes."""
    tokens, buf, quote = [], [], None
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == '\\' and quote == '"' and i + 1 < len(text):
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            else:
                buf.append(ch)
        elif ch in ('"', "'"):
            quote = ch
        elif ch.isspace():
            if buf:
                tokens.append(''.join(buf))
                buf = []
        else:
            buf.append(ch)
        i += 1
    if quote:
        raise QueryError(
            'Unbalanced quote in the search query. Close the quote or remove it.')
    if buf:
        tokens.append(''.join(buf))
    return tokens


def parse_query(text: str, kind: str) -> list:
    """Parse mini query syntax into a validated filter list.

    Raises QueryError on any unknown field/operator/value; the
    caller must then run nothing (no partial execution)."""
    if kind not in KINDS:
        raise QueryError(f'Unknown search view: {kind}')
    filters = []
    for token in _tokenize((text or '').strip()[:512]):
        match = re.match(r'^([A-Za-z_][A-Za-z0-9_]*):(.*)$',
                         token, re.DOTALL)
        if not match:
            raise QueryError(
                f'"{token}" is not a field filter. In query syntax every term looks like field:value, for example user:alice severity:>=high after:-24h. Remove the field syntax to search plain text.')
        raw_field, raw_value = match.group(1).lower(), match.group(2)
        field = FIELD_ALIASES.get(raw_field)
        if field is None:
            known = ', '.join(sorted(set(FIELD_ALIASES.values())))
            raise QueryError(
                f'Unknown search field "{raw_field}". Known '
                f'fields: {known}.')
        op, value = 'eq', raw_value
        for prefix, name in (('>=', 'gte'), ('<=', 'lte'),
                             ('!=', 'ne'), ('>', 'gt'),
                             ('<', 'lt'), ('~', 'contains')):
            if raw_value.startswith(prefix):
                op, value = name, raw_value[len(prefix):]
                break
        filters.append({'field': field, 'op': op, 'value': value})
    return validate_filters(filters, kind)


def _clean_value(field: str, value) -> str:
    value = str(value if value is not None else '').strip()
    if not value:
        raise QueryError(f'Search field "{field}" needs a value, '
                         f'for example {field}:example.')
    if len(value) > 128 or any(ord(ch) < 32 for ch in value):
        raise QueryError(f'Search value for "{field}" is too long '
                         'or contains control characters.')
    return value


def _validate_time_value(field: str, value: str) -> str:
    if _RELATIVE_RE.match(value):
        return value
    # Absolute ISO date/datetime; a bare date means start of day.
    candidate = value.replace('Z', '+00:00')
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        raise QueryError(
            f'"{field}:{value}" is not a time I understand. Use a relative window like after:-24h or after:-7d, or an ISO date like after:2026-12-01.')
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.isoformat(timespec='seconds')


def validate_filters(filters, kind: str) -> list:
    """Validate a filter list (from the query parser or a saved
    search's JSON) against the allowlist for ``kind`` and return
    the canonical list. Anything unknown raises QueryError."""
    if kind not in KINDS:
        raise QueryError(f'Unknown search view: {kind}')
    if not isinstance(filters, list) or len(filters) > 20:
        raise QueryError('A search may carry at most 20 filters.')
    out = []
    for item in filters:
        if not isinstance(item, dict):
            raise QueryError('Malformed search filter.')
        field = FIELD_ALIASES.get(str(item.get('field', '')).lower())
        op = str(item.get('op', 'eq')).lower()
        if field is None or field not in FIELDS_BY_KIND[kind]:
            raise QueryError(
                f'Field "{item.get("field")}" cannot be used on '
                f'the {kind} view.')
        if op not in ('eq', 'ne', 'contains', 'gte', 'gt',
                      'lte', 'lt'):
            raise QueryError(f'Unknown operator "{op}" for field '
                             f'"{field}".')
        if op == 'contains' and field not in _CONTAINS_FIELDS:
            raise QueryError(
                f'Contains (~) works only for user/text, not '
                f'"{field}".')
        if op in ('gte', 'gt', 'lte', 'lt') \
                and field not in _COMPARE_FIELDS:
            raise QueryError(
                f'Comparison operators work only for severity, '
                f'not "{field}".')
        if field in ('after', 'before') and op != 'eq':
            raise QueryError(f'"{field}" takes a plain value, '
                             f'for example {field}:-24h.')
        if field == 'text' and op != 'contains':
            raise QueryError('text: searches free text, for '
                             'example text:login.')
        value = _clean_value(field, item.get('value'))
        if field == 'ip':
            try:
                value = str(ipaddress.ip_address(value))
            except ValueError:
                raise QueryError(
                    f'"{value}" is not a valid IP address.')
        elif field == 'type':
            value = value.lower()
            if not _TYPE_RE.match(value):
                raise QueryError(
                    f'"{value}" is not a valid type name '
                    '(letters, numbers, underscores, hyphens).')
        elif field == 'severity':
            value = value.lower()
            if value not in SEVERITY_RANK:
                raise QueryError(
                    'Severity must be low, medium, high or '
                    'critical, for example severity:>=high.')
        elif field == 'service':
            value = value.lower()
            if value not in services.SERVICES:
                known = ', '.join(services.SERVICE_KEYS)
                raise QueryError(
                    f'Unknown service "{value}". Generic '
                    f'services: {known}.')
        elif field == 'category':
            allowed = (WEB_CATEGORIES if kind == 'events'
                       else INCIDENT_CATEGORIES)
            candidate = (value.lower() if kind == 'events'
                         else value.upper()
                         if value.lower() != 'ddos' else 'DDoS')
            if candidate not in allowed:
                label = ('web attack pattern (for example '
                         'category:sqli)' if kind == 'events'
                         else 'attack type (for example '
                              'category:A03, Injection)')
                raise QueryError(
                    f'"{value}" is not a known {label} here.')
            value = candidate
        elif field == 'disposition':
            value = value.upper()
            if value not in DISPOSITIONS:
                raise QueryError(
                    'Disposition must be one of '
                    + ', '.join(DISPOSITIONS) + '.')
        elif field == 'status':
            value = value.upper()
            if value not in STATUSES:
                raise QueryError(
                    'Status must be one of '
                    + ', '.join(STATUSES) + '.')
        elif field in ('after', 'before'):
            value = _validate_time_value(field, value)
        elif field == 'target':
            if value.isdigit():
                value = str(int(value))
        out.append({'field': field, 'op': op, 'value': value})
    return out


def _resolve_time(value: str, now: datetime) -> str:
    match = _RELATIVE_RE.match(value)
    if match:
        amount, unit = int(match.group(1)), match.group(2)
        delta = {'m': timedelta(minutes=amount),
                 'h': timedelta(hours=amount),
                 'd': timedelta(days=amount),
                 'w': timedelta(weeks=amount)}[unit]
        return (now - delta).isoformat(timespec='seconds')
    return value


def like_escape(text: str) -> str:
    """Escape LIKE wildcards so a search for % or _ stays literal
    (parameter binding already stops SQL injection; this stops
    wildcard broadening)."""
    return (text.replace('\\', '\\\\').replace('%', '\\%')
            .replace('_', '\\_'))


def contains_clause(column: str, value: str):
    return (f"{column} LIKE ? ESCAPE '\\'",
            [f'%{like_escape(value)}%'])


def plain_text_clause(kind: str, text: str):
    """The pre-Phase-6 free-text search, wildcard-escaped."""
    pattern = f'%{like_escape(text.strip()[:128])}%'
    if kind == 'events':
        columns = ('e.username', 'e.source_ip', 'e.event_type',
                   'e.service', 'e.path_template')
    else:
        columns = ('i.title', 'i.username', 'i.source_ip',
                   'i.severity')
    clause = '(' + ' OR '.join(
        f"{col} LIKE ? ESCAPE '\\'" for col in columns) + ')'
    return clause, [pattern] * len(columns)


def compile_filters(filters: list, kind: str,
                    now: Optional[datetime] = None):
    """Validated filters -> (SQL clauses, bound params).

    Column names come only from the trusted maps below; every
    user value is a bound parameter. The caller ANDs these with
    the viewer's scope clause, which is what makes a saved or
    shared search unable to widen access."""
    now = now or datetime.now(timezone.utc)
    alias = 'e' if kind == 'events' else 'i'
    columns = {
        'user': f'{alias}.username',
        'ip': f'{alias}.source_ip',
        'service': f'{alias}.service',
        'type': ('e.event_type' if kind == 'events'
                 else 'i.method'),
        'category': ('e.web_category' if kind == 'events'
                     else 'i.category'),
        'disposition': 'i.disposition',
        'status': 'i.status',
        'severity': 'i.severity',
    }
    time_column = ('e.received_at' if kind == 'events'
                   else 'i.first_seen')
    clauses, params = [], []
    for item in filters:
        field, op, value = item['field'], item['op'], item['value']
        if field in ('after', 'before'):
            sign = '>=' if field == 'after' else '<='
            clauses.append(f'{time_column}{sign}?')
            params.append(_resolve_time(value, now))
        elif field == 'text':
            clause, bound = plain_text_clause(kind, value)
            clauses.append(clause)
            params += bound
        elif field == 'target':
            if value.isdigit():
                if op == 'ne':
                    clauses.append(
                        f'({alias}.target_id IS NULL OR '
                        f'{alias}.target_id<>?)')
                else:
                    clauses.append(f'{alias}.target_id=?')
                params.append(int(value))
            else:
                # Exact target name; the list queries join targets
                # as t. Scope clause still applies on top.
                if op == 'ne':
                    clauses.append(
                        f'({alias}.target_id IS NULL OR '
                        't.name IS NULL OR t.name<>?)')
                else:
                    clauses.append('t.name=?')
                params.append(value)
        elif field == 'severity' and op != 'eq':
            rank = SEVERITY_RANK[value]
            if op == 'ne':
                clauses.append('i.severity<>?')
                params.append(value)
            else:
                keep = [name for name in SEVERITIES
                        if (SEVERITY_RANK[name] >= rank
                            if op == 'gte' else
                            SEVERITY_RANK[name] > rank
                            if op == 'gt' else
                            SEVERITY_RANK[name] <= rank
                            if op == 'lte' else
                            SEVERITY_RANK[name] < rank)]
                if not keep:
                    clauses.append('1=0')
                else:
                    marks = ','.join('?' for _ in keep)
                    clauses.append(f'i.severity IN ({marks})')
                    params += keep
        elif op == 'contains':
            clause, bound = contains_clause(columns[field], value)
            clauses.append(clause)
            params += bound
        elif op == 'ne':
            clauses.append(f'{columns[field]}<>?')
            params.append(value)
        else:
            clauses.append(f'{columns[field]}=?')
            params.append(value)
    return clauses, params


def filters_to_query(filters: list) -> str:
    """Canonical query-syntax string for a filter list (used to
    run a saved search through the normal search box)."""
    prefix = {'eq': '', 'ne': '!=', 'contains': '~',
              'gte': '>=', 'gt': '>', 'lte': '<=', 'lt': '<'}
    parts = []
    for item in filters:
        value = item['value']
        if re.search(r'[\s"\']', value):
            value = '"' + value.replace('\\', '\\\\') \
                               .replace('"', '\\"') + '"'
        parts.append(f"{item['field']}:{prefix[item['op']]}{value}")
    return ' '.join(parts)


def page_query(kind: str, filters: dict, q: str) -> str:
    """Canonical query string capturing the current page filters
    + search box, for the save-search form. The legacy username
    box is a substring search, so it becomes user:~value; the
    other boxes are exact. Raises QueryError when the current
    search text itself is invalid query syntax."""
    items = []
    q = (q or '').strip()
    if q:
        if is_query_syntax(q):
            items += parse_query(q, kind)
        else:
            items.append({'field': 'text', 'op': 'contains',
                          'value': q[:128]})
    mapping = [
        ('username', 'user', 'contains'),
        ('source_ip', 'ip', 'eq'),
        ('event_type', 'type', 'eq'),
        ('severity', 'severity', 'eq'),
        ('category', 'category', 'eq'),
        ('web_category', 'category', 'eq'),
        ('service', 'service', 'eq'),
        ('target_id', 'target', 'eq'),
        ('since', 'after', 'eq'),
        ('until', 'before', 'eq'),
    ]
    for param, field, op in mapping:
        value = str(filters.get(param) or '').strip()
        if value:
            items.append({'field': field, 'op': op,
                          'value': value})
    return filters_to_query(validate_filters(items, kind))


# ---------------------------------------------------------------------
# Entity summary, timeline, peers
# ---------------------------------------------------------------------
# Entity identity columns per table. Trusted literals only.
_ENTITY_COLUMNS = {
    'events': {'user': 'username', 'ip': 'source_ip',
               'service': 'service'},
    'incidents': {'user': 'username', 'ip': 'source_ip',
                  'service': 'service'},
}
# Timeline order: newest first; ties broken by kind rank then id,
# both descending, so the order is total and keyset-stable.
# Phase 7 notes add a kind here (rank below risk) without changing
# the cursor format.
TIMELINE_RANKS = {'incident': 3, 'risk': 2, 'event': 1, 'note': 0}


def _entity_clause(table_alias: str, table: str, entity_type: str,
                   key: str):
    column = _ENTITY_COLUMNS[table][entity_type]
    return f'{table_alias}.{column}=?', [key]


def entity_summary(conn, scope, entity_type: str, key: str) -> dict:
    """Header facts for one entity inside ``scope``.

    ``has_data`` is False when nothing in scope mentions the
    entity; the route then renders the honest empty state, byte
    for byte the same whether the entity exists only outside the
    scope or not at all (no existence oracle)."""
    summary = {
        'entity_type': entity_type, 'entity_key': key,
        'has_data': False, 'first_seen': None, 'last_seen': None,
        'event_count': 0, 'incident_count': 0,
        'open_incident_count': 0, 'open_incidents': [],
        'risk': risk.entity_risk(conn, scope, entity_type, key),
        'geo': None, 'reputation': [],
        'geo_available': False, 'is_public_ip': False,
        'external_reputation_enabled': False,
    }
    if entity_type not in ENTITY_TYPES or not key:
        return summary
    firsts, lasts = [], []
    for table, alias, first_col, last_col in (
            ('events', 'e', 'received_at', 'received_at'),
            ('incidents', 'i', 'first_seen', 'last_seen')):
        scope_clause, scope_params = scopemod.clause(
            f'{alias}.target_id', scope)
        match, match_params = _entity_clause(
            alias, table, entity_type, key)
        row = conn.execute(
            f'SELECT COUNT(*) n, MIN({alias}.{first_col}) first_ts, '
            f'MAX({alias}.{last_col}) last_ts FROM {table} {alias} '
            f'WHERE {scope_clause} AND {match}',
            scope_params + match_params).fetchone()
        count = row['n'] or 0
        summary['event_count' if table == 'events'
                else 'incident_count'] = count
        if count:
            firsts.append(row['first_ts'])
            lasts.append(row['last_ts'])
    # Risk points are entity data too (a monitor-mode-only entity
    # still has a page worth showing, labelled shadow).
    scope_clause, scope_params = scopemod.clause('r.target_id',
                                                 scope)
    try:
        row = conn.execute(
            'SELECT COUNT(*) n, MIN(r.ts) first_ts, '
            'MAX(r.ts) last_ts FROM risk_events r '
            f'WHERE {scope_clause} AND r.entity_type=? '
            'AND r.entity_key=?',
            scope_params + [entity_type, key]).fetchone()
        risk_count = row['n'] or 0
        if risk_count:
            firsts.append(row['first_ts'])
            lasts.append(row['last_ts'])
    except sqlite3.OperationalError:
        risk_count = 0
    summary['risk_event_count'] = risk_count
    summary['has_data'] = bool(
        summary['event_count'] or summary['incident_count']
        or risk_count)
    if firsts:
        summary['first_seen'] = min(firsts)
        summary['last_seen'] = max(lasts)
    if summary['incident_count']:
        scope_clause, scope_params = scopemod.clause('i.target_id',
                                                     scope)
        match, match_params = _entity_clause(
            'i', 'incidents', entity_type, key)
        marks = ','.join('?' for _ in ACTIVE_STATUSES)
        active = f"{cases.status_sql('i.')} IN ({marks})"
        summary['open_incident_count'] = conn.execute(
            f'SELECT COUNT(*) n FROM incidents i '
            f'WHERE {scope_clause} AND {match} '
            f'AND {active}',
            scope_params + match_params
            + list(ACTIVE_STATUSES)).fetchone()['n']
        summary['open_incidents'] = [dict(r) for r in conn.execute(
            'SELECT i.id, i.title, i.severity, i.risk_score, '
            'i.disposition, i.status, i.category, i.service, '
            'i.username, i.source_ip, i.first_seen, '
            'i.last_seen, i.synthetic, '
            't.name AS target_name FROM incidents i '
            'LEFT JOIN targets t ON t.id=i.target_id '
            f'WHERE {scope_clause} AND {match} '
            f'AND {active} '
            'ORDER BY i.last_seen DESC, i.id DESC LIMIT 10',
            scope_params + match_params
            + list(ACTIVE_STATUSES))]
    if entity_type == 'ip' and summary['has_data']:
        # Geo/reputation only when scoped data exists: looking an
        # out-of-scope IP up would leak that it was seen at all.
        # Read-only: stored event geo, else the enrichment cache;
        # reputation from unexpired cache rows. No network, no
        # writes, on a page view.
        ip = enrich.public_ip(key)
        summary['is_public_ip'] = ip is not None
        cfg = enrich.resolve_config()
        summary['external_reputation_enabled'] = bool(
            cfg['reputation_external'])
        try:
            summary['geo_available'] = bool(
                enrich.status(conn, cfg)['available'])
        except Exception:
            summary['geo_available'] = False
        scope_clause, scope_params = scopemod.clause('e.target_id',
                                                     scope)
        row = conn.execute(
            'SELECT geo_country, geo_asn, geo_asn_org, '
            'geo_is_hosting, geo_lat, geo_lon FROM events e '
            f'WHERE {scope_clause} AND e.source_ip=? '
            "AND (e.geo_country<>'' OR e.geo_asn IS NOT NULL) "
            'ORDER BY e.received_at DESC, e.id DESC LIMIT 1',
            scope_params + [key]).fetchone()
        if row is not None:
            summary['geo'] = {
                'country_code': row['geo_country'] or '',
                'asn': row['geo_asn'],
                'asn_org': row['geo_asn_org'] or '',
                'is_hosting': (None if row['geo_is_hosting']
                               is None
                               else bool(row['geo_is_hosting'])),
                'latitude': row['geo_lat'],
                'longitude': row['geo_lon'],
            }
        elif ip is not None:
            try:
                cached = conn.execute(
                    'SELECT * FROM ip_enrichment WHERE ip=?',
                    (str(ip),)).fetchone()
            except sqlite3.OperationalError:
                cached = None
            if cached is not None and (cached['country_code']
                                       or cached['asn']):
                summary['geo'] = {
                    'country_code': cached['country_code'] or '',
                    'asn': cached['asn'],
                    'asn_org': cached['asn_org'] or '',
                    'is_hosting': (None if cached['is_hosting']
                                   is None else
                                   bool(cached['is_hosting'])),
                    'latitude': cached['latitude'],
                    'longitude': cached['longitude'],
                }
        if ip is not None:
            try:
                rows = conn.execute(
                    'SELECT * FROM ip_reputation WHERE ip=? '
                    'AND expires_at>? ORDER BY source',
                    (str(ip), now_iso())).fetchall()
                summary['reputation'] = [{
                    'source': r['source'], 'score': r['score'],
                    'categories': json.loads(
                        r['categories'] or '[]'),
                    'fetched_at': r['fetched_at'],
                    'expires_at': r['expires_at'],
                } for r in rows]
            except (sqlite3.OperationalError, ValueError):
                summary['reputation'] = []
    return summary


def encode_cursor(ts: str, kind: str, row_id: int) -> str:
    raw = json.dumps([ts, TIMELINE_RANKS[kind], int(row_id)])
    return base64.urlsafe_b64encode(
        raw.encode()).decode().rstrip('=')


def decode_cursor(cursor: str):
    """(ts, rank, id) or QueryError; a tampered cursor is a clear
    error, never a silent restart or a SQL fragment."""
    try:
        padded = cursor + '=' * (-len(cursor) % 4)
        ts, rank, row_id = json.loads(
            base64.urlsafe_b64decode(padded.encode()).decode())
        if not isinstance(ts, str) or len(ts) > 64 \
                or rank not in TIMELINE_RANKS.values() \
                or not isinstance(row_id, int):
            raise ValueError('shape')
        return ts, int(rank), int(row_id)
    except Exception:
        raise QueryError(
            'That timeline page link is not valid. Start again from the entity page.')


def _keyset_clause(ts_column: str, id_column: str, rank: int,
                   cursor) -> tuple:
    """Rows strictly after ``cursor`` in (ts, rank, id) DESC
    order, for one source kind. Newer inserts land before the
    cursor, so paging never duplicates or skips existing rows."""
    if cursor is None:
        return '1=1', []
    ts, cursor_rank, cursor_id = cursor
    if rank < cursor_rank:
        return f'{ts_column}<=?', [ts]
    if rank > cursor_rank:
        return f'{ts_column}<?', [ts]
    return (f'({ts_column}<? OR ({ts_column}=? AND '
            f'{id_column}<?))'), [ts, ts, cursor_id]


def timeline(conn, scope, entity_type: str, key: str,
             cursor: Optional[str] = None,
             limit: Optional[int] = None):
    """Unified newest-first timeline: events (received_at),
    incidents (first_seen), risk points (ts) and Phase 7 case
    notes (created_at), merged with keyset pagination. Returns
    (items, next_cursor|None).

    Each source is fetched with the keyset condition and
    LIMIT limit+1, which is enough to merge the next page
    correctly."""
    cfg = resolve_config()
    limit = limit or cfg['timeline_page_size']
    limit = max(1, min(100, int(limit)))
    decoded = decode_cursor(cursor) if cursor else None
    if entity_type not in ENTITY_TYPES or not key:
        return [], None
    fetch = limit + 1
    items = []

    scope_clause, scope_params = scopemod.clause('e.target_id',
                                                 scope)
    match, match_params = _entity_clause('e', 'events',
                                         entity_type, key)
    keyset, keyset_params = _keyset_clause(
        'e.received_at', 'e.id', TIMELINE_RANKS['event'], decoded)
    for row in conn.execute(
            'SELECT e.id, e.received_at, e.ts, e.event_type, '
            'e.username, e.source_ip, e.service, e.web_category, '
            'e.web_pattern, e.synthetic, e.target_id, '
            't.name AS target_name FROM events e '
            'LEFT JOIN targets t ON t.id=e.target_id '
            f'WHERE {scope_clause} AND {match} AND {keyset} '
            'ORDER BY e.received_at DESC, e.id DESC LIMIT ?',
            scope_params + match_params + keyset_params
            + [fetch]):
        items.append({
            'kind': 'event', 'id': row['id'],
            'ts': row['received_at'], 'event_ts': row['ts'],
            'title': row['event_type'],
            'username': row['username'],
            'source_ip': row['source_ip'],
            'service': row['service'],
            'web_category': row['web_category'],
            'web_pattern': row['web_pattern'],
            'synthetic': bool(row['synthetic']),
            'target_id': row['target_id'],
            'target_name': row['target_name'] or '',
        })

    scope_clause, scope_params = scopemod.clause('i.target_id',
                                                 scope)
    match, match_params = _entity_clause('i', 'incidents',
                                         entity_type, key)
    keyset, keyset_params = _keyset_clause(
        'i.first_seen', 'i.id', TIMELINE_RANKS['incident'],
        decoded)
    for row in conn.execute(
            'SELECT i.id, i.first_seen, i.last_seen, i.title, '
            'i.severity, i.risk_score, i.disposition, i.status, '
            'i.category, '
            'i.method, i.username, i.source_ip, i.service, '
            'i.synthetic, i.target_id, t.name AS target_name '
            'FROM incidents i '
            'LEFT JOIN targets t ON t.id=i.target_id '
            f'WHERE {scope_clause} AND {match} AND {keyset} '
            'ORDER BY i.first_seen DESC, i.id DESC LIMIT ?',
            scope_params + match_params + keyset_params
            + [fetch]):
        items.append({
            'kind': 'incident', 'id': row['id'],
            'ts': row['first_seen'], 'last_seen': row['last_seen'],
            'title': row['title'], 'severity': row['severity'],
            'risk_score': row['risk_score'],
            'disposition': row['disposition'],
            'status': row['status'] if 'status' in row.keys()
            else '',
            'category': row['category'], 'method': row['method'],
            'username': row['username'],
            'source_ip': row['source_ip'],
            'service': row['service'],
            'synthetic': bool(row['synthetic']),
            'target_id': row['target_id'],
            'target_name': row['target_name'] or '',
        })

    scope_clause, scope_params = scopemod.clause('r.target_id',
                                                 scope)
    keyset, keyset_params = _keyset_clause(
        'r.ts', 'r.id', TIMELINE_RANKS['risk'], decoded)
    try:
        risk_rows = conn.execute(
            'SELECT r.id, r.ts, r.rule_id, r.points, r.mitre, '
            'r.incident_id, r.shadow, r.explanation_json, '
            'r.target_id, t.name AS target_name '
            'FROM risk_events r '
            'LEFT JOIN targets t ON t.id=r.target_id '
            f'WHERE {scope_clause} AND r.entity_type=? '
            f'AND r.entity_key=? AND {keyset} '
            'ORDER BY r.ts DESC, r.id DESC LIMIT ?',
            scope_params + [entity_type, key] + keyset_params
            + [fetch]).fetchall()
    except sqlite3.OperationalError:
        risk_rows = []
    for row in risk_rows:
        try:
            title = json.loads(
                row['explanation_json'] or '{}').get('title') \
                or row['rule_id']
        except ValueError:
            title = row['rule_id']
        items.append({
            'kind': 'risk', 'id': row['id'], 'ts': row['ts'],
            'title': title, 'rule_id': row['rule_id'],
            'points': row['points'], 'mitre': row['mitre'],
            'incident_id': row['incident_id'],
            'shadow': bool(row['shadow']),
            'target_id': row['target_id'],
            'target_name': row['target_name'] or '',
        })

    # Phase 7: analyst case notes on incidents about this entity
    # (rank reserved in Phase 6). Scope applies to the incident's
    # target, so a note never leaks across scopes.
    scope_clause, scope_params = scopemod.clause('i.target_id',
                                                 scope)
    match, match_params = _entity_clause('i', 'incidents',
                                         entity_type, key)
    keyset, keyset_params = _keyset_clause(
        'n.created_at', 'n.id', TIMELINE_RANKS['note'], decoded)
    try:
        note_rows = conn.execute(
            'SELECT n.id, n.created_at, n.author, n.body, '
            'n.incident_id, i.title AS incident_title, '
            'i.target_id, t.name AS target_name '
            'FROM incident_notes n '
            'JOIN incidents i ON i.id=n.incident_id '
            'LEFT JOIN targets t ON t.id=i.target_id '
            f'WHERE {scope_clause} AND {match} AND {keyset} '
            'ORDER BY n.created_at DESC, n.id DESC LIMIT ?',
            scope_params + match_params + keyset_params
            + [fetch]).fetchall()
    except sqlite3.OperationalError:
        note_rows = []
    from .detection import present_text  # lazy: cycle
    for row in note_rows:
        body = (present_text(row['body'])
                if row['author'] == 'system' else row['body'])
        items.append({
            'kind': 'note', 'id': row['id'],
            'ts': row['created_at'],
            'title': body[:200],
            'author': row['author'],
            'incident_id': row['incident_id'],
            'incident_title': row['incident_title'],
            'target_id': row['target_id'],
            'target_name': row['target_name'] or '',
        })

    items.sort(key=lambda item: (item['ts'],
                                 TIMELINE_RANKS[item['kind']],
                                 item['id']), reverse=True)
    page = items[:limit]
    next_cursor = None
    if len(items) > limit and page:
        last = page[-1]
        next_cursor = encode_cursor(last['ts'], last['kind'],
                                    last['id'])
    return page, next_cursor


def peers(conn, scope, entity_type: str, key: str,
          limit: Optional[int] = None) -> dict:
    """Top related entities from scoped events: user->IPs/services,
    IP->users/services, service->users/IPs. Counts are event
    counts inside the viewer's scope, labelled as such."""
    cfg = resolve_config()
    limit = max(1, min(50, int(limit or cfg['peer_limit'])))
    wanted = {'user': ('ip', 'service'),
              'ip': ('user', 'service'),
              'service': ('user', 'ip')}.get(entity_type, ())
    out = {}
    if not key:
        return {name: [] for name in wanted}
    scope_clause, scope_params = scopemod.clause('e.target_id',
                                                 scope)
    match, match_params = _entity_clause('e', 'events',
                                         entity_type, key)
    for peer_type in wanted:
        column = _ENTITY_COLUMNS['events'][peer_type]
        rows = conn.execute(
            f'SELECT e.{column} AS peer_key, COUNT(*) n, '
            'MAX(e.received_at) last_seen FROM events e '
            f'WHERE {scope_clause} AND {match} '
            f"AND e.{column}<>'' "
            f'GROUP BY e.{column} ORDER BY n DESC, '
            'last_seen DESC, peer_key LIMIT ?',
            scope_params + match_params + [limit]).fetchall()
        out[peer_type] = [{'entity_type': peer_type,
                           'entity_key': r['peer_key'],
                           'count': r['n'],
                           'last_seen': r['last_seen']}
                          for r in rows]
    return out


# ---------------------------------------------------------------------
# Saved searches
# ---------------------------------------------------------------------

def _saved_row(row, owner_username='') -> dict:
    try:
        payload = json.loads(row['filter_json'] or '{}')
    except ValueError:
        payload = {}
    filters = payload.get('filters') or []
    return {
        'id': row['id'], 'owner_id': row['owner_id'],
        'owner_username': owner_username,
        'name': row['name'],
        'kind': payload.get('kind') or 'events',
        'filters': filters,
        'query': payload.get('query') or '',
        'shared': bool(row['shared_within_scope']),
        'created_at': row['created_at'],
    }


def _effective_target_ids(conn, saved: dict, owner_scope):
    """Targets a saved search is about: its target filter when it
    has one (names resolved to ids), else every target its owner
    can see (all targets for an Admin owner)."""
    target_values = [f['value'] for f in saved['filters']
                     if f.get('field') == 'target'
                     and f.get('op') == 'eq']
    if target_values:
        ids = None
        for value in target_values:
            if str(value).isdigit():
                found = {int(value)}
            else:
                found = {r['id'] for r in conn.execute(
                    'SELECT id FROM targets WHERE name=?',
                    (value,))}
            ids = found if ids is None else ids & found
        return ids or set()
    if owner_scope is None:
        return {r['id'] for r in conn.execute(
            'SELECT id FROM targets')}
    return set(owner_scope)


def saved_search_visible(conn, saved: dict, user, scope) -> bool:
    """Owner always; shared searches only when the viewer's scope
    intersects the search's effective targets (Admins intersect
    everything). Running a search additionally ANDs the viewer's
    scope, so visibility never widens the data returned."""
    if user is not None and saved['owner_id'] == user['id']:
        return True
    if not saved['shared']:
        return False
    if scope is None:
        return True
    if not scope:
        return False
    owner = conn.execute('SELECT * FROM users WHERE id=?',
                         (saved['owner_id'],)).fetchone()
    if owner is None:
        return False
    owner_scope = scopemod.visible_target_ids(conn, owner)
    effective = _effective_target_ids(conn, saved, owner_scope)
    return bool(set(scope) & effective)


def list_saved_searches(conn, user, scope,
                        kind: Optional[str] = None) -> list:
    """Saved searches ``user`` may see (own + shared-intersecting),
    newest first, optionally for one view kind."""
    try:
        rows = conn.execute(
            'SELECT s.*, u.username AS owner_username '
            'FROM saved_searches s '
            'LEFT JOIN users u ON u.id=s.owner_id '
            'WHERE s.owner_id=? OR s.shared_within_scope=1 '
            'ORDER BY s.id DESC', (user['id'],)).fetchall()
    except sqlite3.OperationalError:
        return []
    out = []
    for row in rows:
        saved = _saved_row(row, row['owner_username'] or '')
        if kind and saved['kind'] != kind:
            continue
        if saved_search_visible(conn, saved, user, scope):
            saved['is_owner'] = saved['owner_id'] == user['id']
            out.append(saved)
    return out


def get_saved_search(conn, search_id: int, user, scope):
    """One visible saved search, or None (missing and invisible
    look the same to the caller: 404)."""
    try:
        row = conn.execute(
            'SELECT s.*, u.username AS owner_username '
            'FROM saved_searches s '
            'LEFT JOIN users u ON u.id=s.owner_id WHERE s.id=?',
            (search_id,)).fetchone()
    except sqlite3.OperationalError:
        return None
    if row is None:
        return None
    saved = _saved_row(row, row['owner_username'] or '')
    if not saved_search_visible(conn, saved, user, scope):
        return None
    saved['is_owner'] = saved['owner_id'] == user['id']
    return saved


def _validate_saved(conn, user, scope, name, kind, query):
    name = str(name or '').strip()[:80]
    if not name:
        raise QueryError('Give the saved search a name.')
    if kind not in KINDS:
        raise QueryError('Saved search view must be events or '
                         'incidents.')
    query = str(query or '').strip()[:512]
    if not query:
        raise QueryError(
            'The saved search is empty. Add a filter or a query '
            'like user:alice after:-24h first.')
    if is_query_syntax(query):
        filters = parse_query(query, kind)
    else:
        filters = validate_filters(
            [{'field': 'text', 'op': 'contains', 'value': query}],
            kind)
    # A search naming a target outside the creator's scope would
    # only ever run empty for them and could leak the target's
    # existence when shared; refuse it at save time.
    if scope is not None:
        for item in filters:
            if item['field'] == 'target' and item['op'] == 'eq':
                if item['value'].isdigit():
                    visible = int(item['value']) in scope
                else:
                    visible = any(
                        r['id'] in scope for r in conn.execute(
                            'SELECT id FROM targets WHERE name=?',
                            (item['value'],)))
                if not visible:
                    raise QueryError(
                        'That target is not in your assigned '
                        'scope, so this search cannot be saved.')
    return name, kind, filters


def create_saved_search(conn, user, scope, name, kind, query,
                        shared: bool) -> int:
    """Create + audit. Caller commits."""
    name, kind, filters = _validate_saved(
        conn, user, scope, name, kind, query)
    cfg = resolve_config()
    count = conn.execute(
        'SELECT COUNT(*) n FROM saved_searches WHERE owner_id=?',
        (user['id'],)).fetchone()['n']
    if count >= cfg['saved_search_max']:
        raise QueryError(
            f'You already have {count} saved searches (limit '
            f"{cfg['saved_search_max']}, "
            'SIEM_SAVED_SEARCH_MAX_PER_USER). Delete one first.')
    payload = {'kind': kind, 'filters': filters,
               'query': filters_to_query(filters)}
    cur = conn.execute(
        'INSERT INTO saved_searches(owner_id,name,filter_json,'
        'shared_within_scope,created_at) VALUES(?,?,?,?,?)',
        (user['id'], name, json.dumps(payload),
         1 if shared else 0, now_iso()))
    audit(conn, user['username'], 'saved_search_create',
          f'id={cur.lastrowid} kind={kind} '
          f'shared={1 if shared else 0}')
    return cur.lastrowid


def update_saved_search(conn, user, scope, search_id: int, name,
                        kind, query, shared: bool) -> bool:
    """Owner-only edit (the route checks ownership first; this
    re-checks in the WHERE clause). Caller commits."""
    name, kind, filters = _validate_saved(
        conn, user, scope, name, kind, query)
    payload = {'kind': kind, 'filters': filters,
               'query': filters_to_query(filters)}
    cur = conn.execute(
        'UPDATE saved_searches SET name=?, filter_json=?, '
        'shared_within_scope=? WHERE id=? AND owner_id=?',
        (name, json.dumps(payload), 1 if shared else 0,
         search_id, user['id']))
    if cur.rowcount:
        audit(conn, user['username'], 'saved_search_update',
              f'id={search_id} kind={kind} '
              f'shared={1 if shared else 0}')
    return bool(cur.rowcount)


def delete_saved_search(conn, user, search_id: int) -> bool:
    """Owner-only delete. Caller commits."""
    cur = conn.execute(
        'DELETE FROM saved_searches WHERE id=? AND owner_id=?',
        (search_id, user['id']))
    if cur.rowcount:
        audit(conn, user['username'], 'saved_search_delete',
              f'id={search_id}')
    return bool(cur.rowcount)
