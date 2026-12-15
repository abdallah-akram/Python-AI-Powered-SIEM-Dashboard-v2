"""Web-attack pattern classification for ingested HTTP telemetry.

Deterministic, documented, false-positive aware. Classification runs
transiently on the decoded path / parameter names / parameter values
BEFORE redaction/storage; only the category, matched pattern name,
confidence, normalized path template and a request fingerprint are
stored. Raw payloads, raw query values and secrets are never stored.

This is detection from logs the site sends us. It is NOT vulnerability
scanning and NOT penetration testing, and it blocks nothing.
"""
import hashlib
import ipaddress
import re
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from .redactor import redact_text

MAX_PATH = 512
MAX_PARAMS = 32
MAX_PARAM_NAME = 64
MAX_VALUE_SCAN = 2048

_METHODS = {'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'}

# Sensitive paths probed by scanners (OWASP A05/A04 probing). Matched on
# the normalized path only; a single hit is evidence, a burst is an
# incident (see detection.py thresholds).
SENSITIVE_PATHS = (
    ('/.env', 'env_file'), ('/.git', 'git_dir'),
    ('/wp-admin', 'wp_admin'), ('/wp-login.php', 'wp_login'),
    ('/phpmyadmin', 'phpmyadmin'), ('/adminer', 'adminer'),
    ('/.aws', 'aws_credentials'), ('/config.php', 'config_file'),
    ('/backup', 'backup_path'), ('/.svn', 'svn_dir'),
    ('/server-status', 'server_status'), ('/actuator', 'actuator'),
)

_REDIRECT_PARAMS = {'next', 'redirect', 'redirect_uri', 'return',
                    'returnurl', 'return_url', 'goto', 'dest',
                    'destination', 'continue', 'callback'}
_URL_PARAMS = _REDIRECT_PARAMS | {'fetch', 'proxy', 'image', 'img',
                                  'src', 'host', 'target', 'endpoint',
                                  'webhook', 'feed', 'load'}

# (category, confidence, pattern_name, regex over decoded lowercase text)
_PATTERNS = [
    # --- SQL injection -------------------------------------------------
    ('sqli', 'high', 'union_select',
     re.compile(r'\bunion\s+(all\s+)?select\b')),
    ('sqli', 'high', 'tautology',
     re.compile(r"('\s*or\s*'?1'?\s*=\s*'?1|\bor\s+1\s*=\s*1\b|"
                r"'\s*or\s*'[^']*'\s*=\s*'[^']*)")),
    ('sqli', 'high', 'time_based',
     re.compile(r'\b(sleep\s*\(|benchmark\s*\(|waitfor\s+delay|'
                r'pg_sleep\s*\()')),
    ('sqli', 'high', 'schema_probe',
     re.compile(r'\b(information_schema|pg_catalog|sys\.tables)\b')),
    ('sqli', 'high', 'stacked_query',
     re.compile(r';\s*(drop|delete|insert|update|alter|create)\s+'
                r'(table|into|from)\b')),
    ('sqli', 'low', 'sql_keywords',
     re.compile(r'\b(select|insert|update|delete)\b[^;]{0,80}'
                r'\b(from|into|where|set)\b')),
    ('sqli', 'low', 'sql_comment',
     re.compile(r"'\s*(--|#|/\*)")),
    # --- XSS ------------------------------------------------------------
    ('xss', 'high', 'script_tag', re.compile(r'<\s*script\b')),
    ('xss', 'high', 'event_handler',
     re.compile(r'<[^>]{0,120}\bon(error|load|click|mouseover|focus|'
                r'animationstart)\s*=')),
    ('xss', 'high', 'javascript_uri', re.compile(r'javascript\s*:')),
    ('xss', 'high', 'svg_iframe',
     re.compile(r'<\s*(svg|iframe|object|embed|math)\b')),
    ('xss', 'high', 'dom_cookie',
     re.compile(r'document\s*\.\s*(cookie|location|write)')),
    ('xss', 'low', 'html_tag_in_param',
     re.compile(r'<\s*(img|a|div|body|input|form|details)\b[^>]*>')),
    # --- XXE ------------------------------------------------------------
    ('xxe', 'high', 'xxe_entity',
     re.compile(r'<!\s*(doctype|entity)\b[^>]{0,200}'
                r'(system|public|parameter)')),
    ('xxe', 'low', 'doctype_present',
     re.compile(r'<!\s*doctype\b')),
    # --- path traversal / LFI ------------------------------------------
    ('traversal', 'high', 'dotdot_slash',
     re.compile(r'(\.\./|\.\.\\|%2e%2e)')),
    ('traversal', 'high', 'etc_passwd',
     re.compile(r'(/etc/(passwd|shadow)|boot\.ini|win\.ini)')),
    ('traversal', 'high', 'wrapper_scheme',
     re.compile(r'\b(php|expect|zip|phar)://')),
    # --- command injection ---------------------------------------------
    ('cmdi', 'high', 'shell_chain',
     re.compile(r'(;|\||&&|\|\|)\s*(id|whoami|uname|cat\s|ls\s|pwd|'
                r'curl\s|wget\s|nc\s|bash|sh\s|powershell|cmd\.exe)')),
    ('cmdi', 'high', 'command_substitution',
     re.compile(r'(\$\([^)]{1,80}\)|`[^`]{1,80}`)')),
    ('cmdi', 'high', 'reverse_shell',
     re.compile(r'(bash\s+-i|/dev/tcp/|nc\s+-[a-z]*e\b|'
                r'mkfifo\s)')),
]

_METADATA_HOSTS = {'metadata.google.internal', 'metadata', 'instance-data'}
_DANGEROUS_SCHEMES = ('gopher://', 'dict://', 'file://', 'ftp://',
                      'tftp://', 'ldap://', 'ldaps://')


def _decode(text):
    """Percent-decode up to 3 rounds (double-encoding is a classic
    evasion); cap length so a huge value cannot burn CPU."""
    out = str(text or '')[:MAX_VALUE_SCAN]
    for _ in range(3):
        decoded = unquote_plus(out)
        if decoded == out:
            break
        out = decoded
    return out


def _is_internal_host(host):
    host = (host or '').strip().lower().strip('[]')
    if not host:
        return False
    if host in _METADATA_HOSTS or host == 'localhost' \
            or host.endswith('.localhost') or host.endswith('.internal') \
            or host.endswith('.local'):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_reserved or ip.is_unspecified)


def _ssrf_match(param_name, value):
    """Return pattern name if a parameter value points at an internal
    or metadata destination. Runs transiently; value never stored."""
    text = _decode(value).strip().lower()
    if any(text.startswith(s) for s in _DANGEROUS_SCHEMES):
        return 'dangerous_scheme'
    # bare internal IP / host as the whole value of a URL-ish parameter
    candidate = text
    if '://' in candidate:
        host = urlsplit(candidate).hostname or ''
    elif candidate.startswith('//'):
        host = urlsplit('http:' + candidate).hostname or ''
    elif param_name in _URL_PARAMS:
        host = candidate.split('/')[0].split(':')[0]
    else:
        return None
    if _is_internal_host(host):
        if host in ('169.254.169.254', 'metadata.google.internal',
                    'metadata'):
            return 'cloud_metadata'
        return 'internal_host'
    return None


def _open_redirect_match(param_name, value):
    if param_name not in _REDIRECT_PARAMS:
        return None
    text = _decode(value).strip().lower()
    if text.startswith('//') or text.startswith('http://') \
            or text.startswith('https://') or text.startswith('/\\'):
        return 'external_redirect_target'
    return None


def classify(path, params):
    """Classify one request. ``params`` is a list of (name, value).

    Returns (category, confidence, pattern_name) or ('', '', '').
    High confidence wins over low; first high match in pattern order.
    """
    haystacks = [_decode(path).lower()]
    for _name, value in params:
        haystacks.append(_decode(value).lower())
    low = None
    for category, confidence, name, regex in _PATTERNS:
        if any(regex.search(h) for h in haystacks):
            if confidence == 'high':
                return category, confidence, name
            if low is None:
                low = (category, confidence, name)
    for name, value in params:
        lname = str(name).lower()
        pattern = _ssrf_match(lname, value)
        if pattern:
            return 'ssrf', 'high', pattern
    for name, value in params:
        pattern = _open_redirect_match(str(name).lower(), value)
        if pattern and low is None:
            low = ('open_redirect', 'low', pattern)
    # sensitive-path probing is evidence even with no payload pattern
    norm_path = '/' + _decode(path).lower().strip('/')
    for prefix, name in SENSITIVE_PATHS:
        if norm_path == prefix or norm_path.startswith(prefix + '/') \
                or norm_path.startswith(prefix + '.'):
            if low is None:
                low = ('scanner', 'low', name)
            break
    return low or ('', '', '')


def ua_family(user_agent):
    """Coarse user-agent family only — never store the raw string."""
    ua = str(user_agent or '').lower()
    if not ua:
        return ''
    for needle, family in (
            ('sqlmap', 'sqlmap'), ('nikto', 'nikto'), ('nmap', 'nmap'),
            ('masscan', 'masscan'), ('zgrab', 'zgrab'),
            ('python-requests', 'python-requests'), ('curl/', 'curl'),
            ('wget/', 'wget'), ('go-http-client', 'go-http-client'),
            ('headlesschrome', 'headless-chrome'), ('bot', 'bot'),
            ('crawler', 'crawler'), ('spider', 'spider'),
            ('edg/', 'edge'), ('chrome/', 'chrome'),
            ('firefox/', 'firefox'), ('safari/', 'safari')):
        if needle in ua:
            return family
    return 'other'


def _path_template(path):
    """Replace object-id-like segments (numeric, UUID, long token)
    with {id} so IDOR bursts group by template, not raw id."""
    out = []
    for segment in path.split('/'):
        if re.fullmatch(r'\d+', segment) or re.fullmatch(
                r'[0-9a-f]{8}-[0-9a-f-]{27,}', segment, re.I) \
                or re.fullmatch(r'[A-Za-z0-9_-]{24,}', segment):
            out.append('{id}')
        else:
            out.append(segment)
    return '/'.join(out) or '/'


def normalize_http(payload):
    """Extract stored HTTP fields from an ingest payload.

    Accepts contract v2.1 fields: http_method (or method), path (or
    url / request_uri, may carry a query string), query_params (object)
    or query_string, user_agent, referer (or referer_host), bytes_out.
    Query VALUES are used transiently for classification, then dropped:
    only parameter names are stored. Returns a dict of stored fields.
    """
    raw_path = str(payload.get('path') or payload.get('url')
                   or payload.get('request_uri') or '')[:MAX_PATH * 2]
    params = []
    if '?' in raw_path:
        raw_path, _, query = raw_path.partition('?')
        params.extend(parse_qsl(query, keep_blank_values=True))
    if isinstance(payload.get('query_params'), dict):
        params.extend((str(k), str(v)) for k, v in
                      payload['query_params'].items())
    if payload.get('query_string'):
        params.extend(parse_qsl(str(payload['query_string'])[:MAX_VALUE_SCAN],
                                keep_blank_values=True))
    params = params[:MAX_PARAMS]

    method = str(payload.get('http_method') or payload.get('method')
                 or '').upper()[:10]
    if method not in _METHODS:
        method = method if method.isalpha() else ''

    decoded_path = _decode(raw_path)
    if '://' in decoded_path:  # full URL sent instead of a path
        decoded_path = urlsplit(decoded_path).path or '/'
    if decoded_path and not decoded_path.startswith('/'):
        decoded_path = '/' + decoded_path
    # redact anything secret-shaped that rode in the path itself
    path = redact_text(decoded_path)[:MAX_PATH]
    template = _path_template(path)
    param_names = ','.join(sorted(
        {str(n)[:MAX_PARAM_NAME] for n, _v in params}))[:512]

    category, confidence, pattern = classify(decoded_path, params)

    referer_host = str(payload.get('referer_host') or '')[:128]
    if not referer_host and payload.get('referer'):
        referer_host = (urlsplit(str(payload['referer'])).hostname
                        or '')[:128]
    bytes_out = payload.get('bytes_out')
    if not isinstance(bytes_out, int) or bytes_out < 0:
        bytes_out = None

    fingerprint_src = f"{method}|{decoded_path}|{param_names}"
    # Hash (never store) object references: id-like path segments and
    # id-like parameter values, so IDOR bursts can count distinct
    # objects without keeping the raw identifiers.
    object_refs = [seg for seg in decoded_path.split('/')
                   if re.fullmatch(r'\d+', seg) or re.fullmatch(
                       r'[0-9a-f]{8}-[0-9a-f-]{27,}', seg, re.I)]
    object_refs += [str(v) for n, v in params
                    if str(n).lower() in ('id', 'user_id', 'account_id',
                                          'order_id', 'object_id',
                                          'customer_id', 'record_id')]
    object_ref_hash = hashlib.sha256(
        '|'.join(object_refs).encode()).hexdigest()[:32] \
        if object_refs else ''
    return {
        'http_method': method,
        'path': path,
        'path_template': template[:MAX_PATH],
        'param_names': param_names,
        'ua_family': ua_family(payload.get('user_agent')),
        'referer_host': referer_host.lower(),
        'bytes_out': bytes_out,
        'request_fingerprint': hashlib.sha256(
            fingerprint_src.encode()).hexdigest()[:32] if path else '',
        'web_category': category,
        'web_pattern': pattern,
        'web_confidence': confidence,
        'object_ref_hash': object_ref_hash,
    }
