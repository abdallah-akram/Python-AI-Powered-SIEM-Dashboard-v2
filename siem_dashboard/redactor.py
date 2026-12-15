"""Redact secrets from log text before storage or display.

Synthetic-secret tests live in tests/test_dashboard.py. This module never
returns the original secret: every match becomes ``[REDACTED]``.
"""
import re

_PATTERNS = [
    # JSON / key=value secrets: "password": "x", token=x, api_key: x ...
    (re.compile(
        r'(?i)("?(?:password|passwd|pwd|token|api[_-]?key|secret|authorization|'
        r'session(?:id)?|cookie)"?\s*[:=]\s*)(?:(?:Bearer|Basic)\s+)?'
        r'("[^"]*"|\'[^\']*\'|[^\s,;}&]+)'),
     r'\1"[REDACTED]"'),
    # JWT (three base64url segments, header starts with eyJ)
    (re.compile(r'\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b'),
     '[REDACTED-JWT]'),
    # Bearer / Basic credentials
    (re.compile(r'(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}'),
     r'\1 [REDACTED]'),
    # Credentials embedded in URLs: scheme://user:pass@host
    (re.compile(r'(://[^/\s:@]+:)[^/\s@]+(@)'), r'\1[REDACTED]\2'),
    # Cookie / session headers: Cookie: a=b; sessionid=c
    (re.compile(r'(?i)\b(cookie|set-cookie)\s*:\s*[^\r\n]+'),
     r'\1: [REDACTED]'),
    (re.compile(r'(?i)\b(sessionid|session_id|sid)=[^\s;,&]+'),
     r'\1=[REDACTED]'),
]

_SECRET_KEYS = {
    'password', 'passwd', 'pwd', 'token', 'api_key', 'apikey', 'secret',
    'authorization', 'cookie', 'session', 'sessionid', 'session_id',
    'raw_sql', 'sql', 'query_text',
}


def redact_text(text):
    if not text:
        return text or ''
    out = str(text)
    for pattern, repl in _PATTERNS:
        out = pattern.sub(repl, out)
    return out


def redact_mapping(data):
    """Return a copy with secret-bearing keys removed/redacted recursively."""
    if isinstance(data, dict):
        clean = {}
        for key, value in data.items():
            if str(key).lower() in _SECRET_KEYS:
                clean[key] = '[REDACTED]'
            else:
                clean[key] = redact_mapping(value)
        return clean
    if isinstance(data, list):
        return [redact_mapping(v) for v in data]
    if isinstance(data, str):
        return redact_text(data)
    return data
