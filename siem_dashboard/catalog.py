"""Centralized detection-rule catalog (v4 Phase 3).

This module is the single descriptive source for every rule the
dashboard can raise: identity, famous-name description, severity,
OWASP category, MITRE mapping, required telemetry (event types +
fields), conditions, thresholds, windows, correlation grouping,
cooldown behaviour and false-positive considerations.

It is data consumed by the Rules page, the OWASP panel and the
MITRE page -- not a parallel fiction. ``tests/test_v4_phase3.py``
asserts that every registered rule has exactly one catalog entry
and vice versa, and that severity/category/MITRE for the
table-driven rules (database + web patterns) match the values in
``detection.DB_RULES`` / ``detection.WEB_RULES``. Threshold text
names the environment variable that tunes each value; defaults
below are the code defaults at the time of writing.

Telemetry semantics: a rule is "Insufficient Telemetry" when the
event types / service tag / fields it needs have *never* been
received in the viewer's scope (self-test target excluded). That
is a statement about blindness, not recency: stale-but-once-seen
telemetry is the Overview visibility indicator's job. A blind
rule is never shown as fully operational.

Nothing here blocks anything; the catalog only describes.
"""
import sqlite3
import threading
import time

from . import scope as scopemod

# ------------------------------------------------------------------
# MITRE ATT&CK tactics (kill-chain order) + technique mapping for
# every technique our rules emit. T1496 (Resource Hijacking, the
# cost-abuse rules) and T1562.001 (Impair Defenses: Disable or
# Modify Tools, the silence rule) were missing from the old map.
TACTICS = ('Reconnaissance', 'Resource Development',
           'Initial Access', 'Execution', 'Persistence',
           'Privilege Escalation', 'Defense Evasion',
           'Credential Access', 'Discovery', 'Lateral Movement',
           'Collection', 'Command and Control', 'Exfiltration',
           'Impact')
TECHNIQUE_TACTIC = {
    'T1048': 'Exfiltration',
    'T1059': 'Execution',
    'T1059.007': 'Execution',
    'T1068': 'Privilege Escalation',
    'T1078': 'Initial Access',
    'T1110': 'Credential Access',
    'T1190': 'Initial Access',
    'T1204': 'Execution',
    'T1485': 'Impact',
    'T1496': 'Impact',
    'T1498': 'Impact',
    'T1562.001': 'Defense Evasion',
    'T1565': 'Impact',
    'T1595': 'Reconnaissance',
}
TECHNIQUE_NAMES = {
    'T1048': 'Exfiltration Over Alternative Protocol',
    'T1059': 'Command and Scripting Interpreter',
    'T1059.007': 'Command and Scripting Interpreter: JavaScript',
    'T1068': 'Exploitation for Privilege Escalation',
    'T1078': 'Valid Accounts',
    'T1110': 'Brute Force',
    'T1190': 'Exploit Public-Facing Application',
    'T1204': 'User Execution',
    'T1485': 'Data Destruction',
    'T1496': 'Resource Hijacking',
    'T1498': 'Network Denial of Service',
    'T1562.001': 'Impair Defenses: Disable or Modify Tools',
    'T1565': 'Data Manipulation',
    'T1595': 'Active Scanning',
}

# OWASP evidence states. "confirmed" is reserved for rules where
# the logged event *is* the harmful action (a DROP ran, a bucket
# was made public, a honeytoken was touched, failures were
# followed by success + escalation). A pattern match plus an
# HTTP 200 is an attempt, never proof the exploit worked.
OWASP_STATES = ('suspicious', 'attempt', 'confirmed')
OWASP_STATE_LABELS = {
    'suspicious': 'Suspicious',
    'attempt': 'Attempt',
    'confirmed': 'Confirmed',
}
OWASP_STATE_EXPLANATIONS = {
    'suspicious': 'Pattern or probing behaviour only; no '
                  'evidence anything succeeded.',
    'attempt': 'A real attack attempt was logged; the logs do '
               'not prove it succeeded.',
    'confirmed': 'The logged event is itself the harmful '
                 'action, or success is directly evidenced.',
}

_COOLDOWN = ('Dedup window is the cooldown: repeats update the '
             'open incident (no new notification) unless severity '
             'escalates or the incident was resolved/closed.')
_DAY = 'calendar day (UTC, by received_at) per target'


def _e(rule_id, name, description, severity, category, mitre,
       service, telemetry_types, required_fields, conditions,
       thresholds, window, correlation, fp, owasp_state='attempt',
       threshold_envs=(), locked=False):
    return {
        'rule_id': rule_id, 'name': name,
        'description': description, 'severity': severity,
        'category': category, 'mitre': mitre, 'service': service,
        'telemetry_types': tuple(telemetry_types),
        'required_fields': tuple(required_fields),
        'conditions': conditions, 'thresholds': thresholds,
        'window': window, 'correlation': correlation,
        'cooldown': _COOLDOWN, 'fp_considerations': fp,
        'owasp_state': owasp_state,
        'threshold_envs': tuple(threshold_envs),
        'locked': locked,
    }


_HTTP = ('http_request', 'page_view')
_HTTP_FIELDS = ('path_template', 'http_status', 'source_ip')
_WEB_FIELDS = ('web_category', 'web_pattern', 'web_confidence',
               'path_template', 'param_names', 'source_ip')
_LOGIN_FIELDS = ('username', 'source_ip')

_ENTRIES = [
    # ---- authentication / login ----------------------------------
    _e('brute_force_login_burst', 'Brute-force login burst',
       'Brute Force — someone is guessing one account\'s '
       'password over and over.',
       'high', 'A07', 'T1110', 'frontend', ('login_failed',),
       _LOGIN_FIELDS,
       'Failed logins for one user (or one IP when no user) on '
       'one target reach the burst threshold in the window. An '
       'earlier success never suppresses it.',
       '>= 5 failed logins (SIEM_BRUTE_FORCE_BURST); risk rises '
       'at >= 10', 'rolling 10 minutes '
       '(SIEM_BRUTE_FORCE_WINDOW_MIN)',
       f'Same target + user/IP, {_DAY}; session_id splits the '
       'story when present',
       'A user who forgot their password, or a shared NAT '
       'address, can look like this.',
       threshold_envs=('SIEM_BRUTE_FORCE_BURST',
                       'SIEM_BRUTE_FORCE_WINDOW_MIN')),
    _e('login_to_data_attack_story', 'Login-to-data attack story',
       'Account Takeover — failed logins, then a success, then '
       'privilege change or data export, in that order.',
       'critical', 'A07', 'T1110, T1078, T1068, T1048',
       'frontend',
       ('login_failed', 'login_success', 'privilege_change',
        'data_export'), _LOGIN_FIELDS,
       'Time-ordered sequence for one user: >= 3 failures, then '
       'a success, then privilege_change or data_export.',
       '>= 3 failures before the success', 'rolling 60 minutes '
       '(SIEM_LOGIN_STORY_WINDOW_MIN)',
       f'Same target + user, {_DAY}',
       'An admin who mistyped, logged in and legitimately '
       'exported data matches the shape; check the export.',
       owasp_state='confirmed',
       threshold_envs=('SIEM_LOGIN_STORY_WINDOW_MIN',)),
    _e('credential_stuffing_pattern', 'Credential stuffing pattern',
       'Credential Stuffing — leaked username/password pairs '
       'tried against many accounts from one address.',
       'high', 'A07', 'T1110', 'frontend', ('login_failed',),
       _LOGIN_FIELDS,
       'One IP fails logins for many distinct users quickly.',
       '>= 20 failures and >= 10 distinct users '
       '(SIEM_STUFFING_TOTAL / SIEM_STUFFING_USERS)',
       'rolling 10 minutes', f'Same target + source IP, {_DAY}',
       'A corporate NAT or VPN exit with many real users '
       'failing at once (e.g. after a password-policy change).',
       threshold_envs=('SIEM_STUFFING_TOTAL',
                       'SIEM_STUFFING_USERS')),
    _e('password_spraying_pattern', 'Password spraying pattern',
       'Password Spraying — one common password tried slowly '
       'against many accounts to dodge lockouts.',
       'high', 'A07', 'T1110', 'frontend', ('login_failed',),
       _LOGIN_FIELDS,
       'One IP fails a few times each for many distinct users '
       '(only checked when credential stuffing did not fire).',
       '>= 10 distinct users, <= 2 failures each '
       '(SIEM_SPRAY_USERS / SIEM_SPRAY_MAX_PER_USER)',
       'rolling 30 minutes', f'Same target + source IP, {_DAY}',
       'Shared egress addresses aggregate many real users.',
       threshold_envs=('SIEM_SPRAY_USERS',
                       'SIEM_SPRAY_MAX_PER_USER')),
    # ---- web patterns (Broken Access Control / Injection / SSRF) -
    _e('web_injection_pattern_sqli', 'Web injection pattern (SQLi)',
       'SQL Injection — attacker input shaped like a database '
       'query, trying to make the database obey them.',
       'high', 'A03', 'T1190', 'frontend', _HTTP, _WEB_FIELDS,
       'Server-side pattern classifier matches SQLi shapes '
       '(union select, tautology, time-based, schema probe, '
       'stacked query) in path/parameter values, classified '
       'transiently; values are never stored.',
       '1 high-confidence match, or >= 5 low-confidence from '
       'one IP (SIEM_LOW_PATTERN_BURST)',
       'low-confidence burst: rolling 10 minutes '
       '(SIEM_WEB_PATTERN_WINDOW_MINUTES)',
       f'Same target + category + source IP, {_DAY}',
       'Search text or code samples containing SQL words can '
       'match low-confidence patterns.',
       threshold_envs=('SIEM_LOW_PATTERN_BURST',
                       'SIEM_WEB_PATTERN_WINDOW_MINUTES')),
    _e('web_injection_pattern_xss', 'Web injection pattern (XSS)',
       'Cross-Site Scripting (XSS) — script-shaped input trying '
       'to run in another user\'s browser.',
       'high', 'A03', 'T1190, T1059.007', 'frontend', _HTTP,
       _WEB_FIELDS,
       'Pattern classifier matches script tags, event handlers, '
       'javascript: URIs, svg/iframe/object embeds or '
       'document.cookie access.',
       '1 high-confidence match, or >= 5 low-confidence from '
       'one IP (SIEM_LOW_PATTERN_BURST)',
       'low-confidence burst: rolling 10 minutes '
       '(SIEM_WEB_PATTERN_WINDOW_MINUTES)',
       f'Same target + category + source IP, {_DAY}',
       'Rich-text editors and pasted HTML can match.',
       threshold_envs=('SIEM_LOW_PATTERN_BURST',
                       'SIEM_WEB_PATTERN_WINDOW_MINUTES')),
    _e('web_command_injection_pattern',
       'Web command injection pattern',
       'Command Injection — input shaped like shell commands, '
       'trying to make the server run them.',
       'critical', 'A03', 'T1190, T1059', 'frontend', _HTTP,
       _WEB_FIELDS,
       'Pattern classifier matches shell chains, command '
       'substitution or reverse-shell shapes.',
       '1 high-confidence match, or >= 5 low-confidence from '
       'one IP (SIEM_LOW_PATTERN_BURST)',
       'low-confidence burst: rolling 10 minutes '
       '(SIEM_WEB_PATTERN_WINDOW_MINUTES)',
       f'Same target + category + source IP, {_DAY}',
       'Pasted shell snippets in support forms can match.',
       threshold_envs=('SIEM_LOW_PATTERN_BURST',
                       'SIEM_WEB_PATTERN_WINDOW_MINUTES')),
    _e('web_xxe_pattern', 'Web XXE pattern',
       'XML External Entity (XXE) — XML declaring external '
       'entities to read server files.',
       'high', 'A03', 'T1190', 'frontend', _HTTP, _WEB_FIELDS,
       'Pattern classifier matches DOCTYPE/ENTITY declarations '
       'with SYSTEM/PUBLIC references.',
       '1 high-confidence match, or >= 5 low-confidence from '
       'one IP (SIEM_LOW_PATTERN_BURST)',
       'low-confidence burst: rolling 10 minutes '
       '(SIEM_WEB_PATTERN_WINDOW_MINUTES)',
       f'Same target + category + source IP, {_DAY}',
       'Legitimate XML uploads with a DOCTYPE can match the '
       'low-confidence pattern.',
       threshold_envs=('SIEM_LOW_PATTERN_BURST',
                       'SIEM_WEB_PATTERN_WINDOW_MINUTES')),
    _e('path_traversal_lfi_pattern', 'Path traversal / LFI pattern',
       'Path Traversal — ../ sequences trying to escape the web '
       'root and read files like /etc/passwd.',
       'high', 'A01', 'T1190', 'frontend', _HTTP, _WEB_FIELDS,
       'Pattern classifier matches ../, ..\\, encoded dots, '
       '/etc/passwd-style paths or php:// wrappers.',
       '1 high-confidence match, or >= 5 low-confidence from '
       'one IP (SIEM_LOW_PATTERN_BURST)',
       'low-confidence burst: rolling 10 minutes '
       '(SIEM_WEB_PATTERN_WINDOW_MINUTES)',
       f'Same target + category + source IP, {_DAY}',
       'Relative links in user content can contain ../.',
       threshold_envs=('SIEM_LOW_PATTERN_BURST',
                       'SIEM_WEB_PATTERN_WINDOW_MINUTES')),
    _e('ssrf_pattern_internal_metadata_target',
       'SSRF pattern (internal/metadata target)',
       'Server-Side Request Forgery (SSRF) — the server is '
       'tricked into calling internal or cloud-metadata '
       'addresses.',
       'high', 'A10', 'T1190', 'frontend', _HTTP, _WEB_FIELDS,
       'A URL-ish parameter value points at localhost, a '
       'private/link-local address, a metadata host, or uses a '
       'dangerous scheme (gopher/file/dict/...). Values are '
       'classified transiently and never stored.',
       '1 high-confidence match, or >= 5 low-confidence from '
       'one IP (SIEM_LOW_PATTERN_BURST)',
       'low-confidence burst: rolling 10 minutes '
       '(SIEM_WEB_PATTERN_WINDOW_MINUTES)',
       f'Same target + category + source IP, {_DAY}',
       'Webhook/URL-preview features legitimately fetch '
       'user-supplied URLs; internal targets are still wrong.',
       threshold_envs=('SIEM_LOW_PATTERN_BURST',
                       'SIEM_WEB_PATTERN_WINDOW_MINUTES')),
    _e('open_redirect_pattern_burst', 'Open redirect pattern burst',
       'Open Redirect — a redirect parameter pointing off-site, '
       'used to lend phishing links your domain\'s trust.',
       'medium', 'A01', 'T1204', 'frontend', _HTTP, _WEB_FIELDS,
       'Redirect parameters (next/redirect/return_url/...) '
       'carrying external URLs, repeated from one IP. Always '
       'low confidence, so it only fires as a burst.',
       '>= 5 matching requests from one IP '
       '(SIEM_LOW_PATTERN_BURST)',
       'rolling 10 minutes (SIEM_WEB_PATTERN_WINDOW_MINUTES)',
       f'Same target + category + source IP, {_DAY}',
       'SSO and payment return flows legitimately redirect '
       'off-site.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_LOW_PATTERN_BURST',
                       'SIEM_WEB_PATTERN_WINDOW_MINUTES')),
    _e('scanner_probing_of_sensitive_paths',
       'Scanner probing of sensitive paths',
       'Scanner Probing — requests for /.env, /.git and other '
       'paths only an attacker or scanner asks for.',
       'medium', 'A05', 'T1595', 'frontend', _HTTP, _WEB_FIELDS,
       'Sensitive-path hits (env files, VCS dirs, admin panels, '
       'backup paths) from one IP.',
       '>= 8 sensitive-path hits from one IP '
       '(SIEM_SCANNER_SENSITIVE)',
       'rolling 10 minutes (SIEM_WEB_PATTERN_WINDOW_MINUTES)',
       f'Same target + category + source IP, {_DAY}',
       'An authorised vulnerability scan looks identical; '
       'check for a scheduled scan first.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_SCANNER_SENSITIVE',
                       'SIEM_WEB_PATTERN_WINDOW_MINUTES')),
    _e('scanner_probing_404_burst', 'Scanner probing (404 burst)',
       'Directory Brute Force — many 404s from one address '
       'mapping what exists on the site.',
       'medium', 'A05', 'T1595', 'frontend', _HTTP, _HTTP_FIELDS,
       'HTTP 404 responses for one source IP reach the burst '
       'threshold.',
       '>= 20 HTTP 404s (SIEM_SCANNER_404)',
       'rolling 10 minutes (SIEM_WEB_PATTERN_WINDOW_MINUTES)',
       f'Same target + source IP, {_DAY}',
       'A broken deploy or stale bookmarks can 404 in bulk.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_SCANNER_404',
                       'SIEM_WEB_PATTERN_WINDOW_MINUTES')),
    _e('admin_path_probing_403_burst',
       'Admin path probing (403 burst)',
       'Broken Access Control probing — repeated 403s on '
       '/admin paths from someone who should not be there.',
       'high', 'A01', 'T1078', 'frontend', _HTTP, _HTTP_FIELDS,
       'HTTP 403 responses on /admin* path templates for one '
       'IP/user.',
       '>= 5 HTTP 403s on /admin* (SIEM_ADMIN_PROBE_403)',
       'rolling 10 minutes (SIEM_WEB_PATTERN_WINDOW_MINUTES)',
       f'Same target + source IP + user, {_DAY}',
       'A misconfigured role can lock a real admin out '
       'repeatedly.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_ADMIN_PROBE_403',
                       'SIEM_WEB_PATTERN_WINDOW_MINUTES')),
    _e('possible_idor_object_enumeration',
       'Possible IDOR object enumeration',
       'IDOR (Insecure Direct Object Reference) — walking '
       'through object ids that are not yours.',
       'high', 'A01', 'T1078', 'frontend', _HTTP,
       ('path_template', 'object_ref_hash', 'http_status',
        'username', 'source_ip'),
       'Many distinct objects (hashed ids) on one path '
       'template by one user/IP, with a denied (403/404) mix.',
       '>= 10 distinct objects and >= 5 denied '
       '(SIEM_IDOR_DISTINCT / SIEM_IDOR_DENIED_MIN)',
       'rolling 10 minutes (SIEM_WEB_PATTERN_WINDOW_MINUTES)',
       f'Same target + path template + user/IP, {_DAY}',
       'Bulk legitimate browsing (reports, exports) touches '
       'many objects; the denied mix is the discriminator.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_IDOR_DISTINCT',
                       'SIEM_IDOR_DENIED_MIN',
                       'SIEM_WEB_PATTERN_WINDOW_MINUTES')),
    _e('possible_volumetric_flood', 'Possible volumetric flood',
       'Denial of Service (DDoS) — flooding the site so real '
       'users cannot reach it. Detection only; nothing is '
       'blocked.',
       'high', 'DDoS', 'T1498', 'frontend', _HTTP,
       ('http_status', 'source_ip'),
       'HTTP event rate for the target or one IP crosses the '
       'per-minute threshold; classified single-source vs '
       'distributed by distinct IPs and top share.',
       '>= 300/min target (SIEM_FLOOD_TARGET_PER_MIN) or '
       '>= 200/min one IP (SIEM_FLOOD_IP_PER_MIN); distributed '
       'at >= 20 IPs (SIEM_FLOOD_DISTINCT_IPS)',
       'rolling 1 minute; deduped per 10-minute bucket',
       'Same target + flood kind + 10-minute bucket',
       'A launch, viral link or retry storm is real traffic '
       'with the same shape.',
       threshold_envs=('SIEM_FLOOD_TARGET_PER_MIN',
                       'SIEM_FLOOD_IP_PER_MIN',
                       'SIEM_FLOOD_DISTINCT_IPS')),
    _e('possible_error_flood_5xx_burst',
       'Possible error flood (5xx burst)',
       'Error Flood — the site is drowning in its own 5xx '
       'errors, from attack or failure.',
       'high', 'DDoS', 'T1498', 'frontend', _HTTP,
       ('http_status', 'source_ip'),
       'High HTTP rate with a majority of 5xx responses.',
       '>= 50/min total (SIEM_ERROR_FLOOD_MIN), >= 30 5xx '
       '(SIEM_ERROR_FLOOD_5XX_MIN), >= 50% 5xx ratio',
       'rolling 1 minute; deduped per 10-minute bucket',
       'Same target + 10-minute bucket',
       'A bad deploy produces exactly this without any '
       'attacker.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_ERROR_FLOOD_MIN',
                       'SIEM_ERROR_FLOOD_5XX_MIN')),
    # ---- database -------------------------------------------------
    _e('failed_database_login', 'Failed database login',
       'Failed Database Login — someone or something failed to '
       'authenticate to the database.',
       'medium', 'A07', 'T1110', 'database', ('db_login_failed',),
       ('db_user', 'source_ip'),
       'A single db_login_failed audit event.',
       '1 event', 'single event',
       f'Same target + title + user/db_user, {_DAY}',
       'A rotated password not yet updated in one service.',
       owasp_state='suspicious'),
    _e('database_privilege_grant', 'Database privilege GRANT',
       'Privilege Escalation in the database — GRANT gives an '
       'account more power than it had.',
       'high', 'A01', 'T1068', 'database', ('db_grant',),
       ('db_user', 'table_name'),
       'A single db_grant audit event.',
       '1 event', 'single event',
       f'Same target + title + user/db_user, {_DAY}',
       'Planned migrations and provisioning grant privileges '
       'legitimately.',
       owasp_state='confirmed'),
    _e('database_privilege_revoke', 'Database privilege REVOKE',
       'Database REVOKE — privileges removed; can be cleanup '
       'or an attacker locking others out.',
       'medium', 'A01', 'T1068', 'database', ('db_revoke',),
       ('db_user', 'table_name'),
       'A single db_revoke audit event.',
       '1 event', 'single event',
       f'Same target + title + user/db_user, {_DAY}',
       'Routine access reviews revoke privileges.',
       owasp_state='confirmed'),
    _e('database_drop_statement', 'Database DROP statement',
       'Data Destruction — DROP deletes a table or database '
       'outright.',
       'high', 'A01', 'T1485', 'database', ('db_drop',),
       ('db_user', 'table_name'),
       'A single db_drop audit event.',
       '1 event', 'single event',
       f'Same target + title + user/db_user, {_DAY}',
       'Migrations drop obsolete tables; verify the change '
       'record.',
       owasp_state='confirmed'),
    _e('database_alter_statement', 'Database ALTER statement',
       'Schema Change — ALTER reshapes tables; unexpected '
       'schema changes break or backdoor applications.',
       'medium', 'A01', 'T1565', 'database', ('db_alter',),
       ('db_user', 'table_name'),
       'A single db_alter audit event.',
       '1 event', 'single event',
       f'Same target + title + user/db_user, {_DAY}',
       'Normal migrations alter schema.',
       owasp_state='confirmed'),
    _e('sql_injection_pattern_in_db_audit_event',
       'SQL injection pattern in DB audit event',
       'SQL Injection seen at the database — the injection '
       'pattern reached the database audit log.',
       'high', 'A03', 'T1190', 'database',
       ('db_injection_pattern',), ('db_user', 'table_name'),
       'A single db_injection_pattern audit event (the sender '
       'fingerprinted an injection pattern; raw SQL is never '
       'stored).',
       '1 event', 'single event',
       f'Same target + title + user/db_user, {_DAY}',
       'Sender-side fingerprinting can mislabel reporting '
       'queries.',
       owasp_state='attempt'),
    _e('honeytoken_table_accessed', 'Honeytoken table accessed',
       'Honeytoken — a decoy table no normal user should '
       'touch was accessed.',
       'critical', 'A01', 'T1048', 'database',
       ('honeytoken_access', 'db_query', 'db_bulk_export'),
       ('table_name', 'db_user'),
       'A honeytoken_access event, or any database event '
       'whose table name contains "honeytoken".',
       '1 event', 'single event',
       f'Same target + title + user/db_user, {_DAY}',
       'Near-zero by construction; only a misnamed real table '
       'or a self-test explains it.',
       owasp_state='confirmed'),
    _e('bulk_database_export', 'Bulk database export',
       'Bulk Export / Exfiltration — a very large result set '
       'left the database in one query.',
       'high', 'A01', 'T1048', 'database',
       ('db_bulk_export', 'db_query'),
       ('rows_returned', 'table_name', 'db_user'),
       'A db_bulk_export event, or a db_query returning at '
       'least the row threshold.',
       '>= 1000 rows in one query', 'single event',
       f'Same target + title + user/db_user, {_DAY}',
       'Reports, backups and analytics exports are bulk by '
       'design.',
       owasp_state='confirmed'),
    _e('database_connection_failure_burst',
       'Database connection failure burst',
       'Database Connection Failures — repeated failures can '
       'be credential guessing or a broken service.',
       'high', 'A07', 'T1110', 'database',
       ('db_connection_failed',), ('db_user', 'source_ip'),
       'Connection failures for one IP/db_user burst.',
       '>= 10 in window (SIEM_PG_CONN_FAIL_BURST)',
       'rolling 10 minutes',
       f'Same target + title + user/IP, {_DAY}',
       'An outage or credential rotation fails every '
       'connection at once.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_PG_CONN_FAIL_BURST',)),
    _e('database_long_running_query', 'Database long-running query',
       'Long-Running Query — a query hogging the database can '
       'be abuse or a missing index.',
       'medium', 'DDoS', 'T1498', 'database',
       ('db_long_query', 'db_query'), ('duration_ms',
                                        'table_name'),
       'A db_long_query event, or a db_query at/over the '
       'duration threshold.',
       '>= 30000 ms (SIEM_PG_LONG_QUERY_MS)', 'single event',
       f'Same target + title + user/IP, {_DAY}',
       'Analytics and reporting queries run long legitimately.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_PG_LONG_QUERY_MS',)),
    _e('database_lock_wait', 'Database lock wait',
       'Database Lock Wait — transactions stuck behind a lock.',
       'medium', 'DDoS', 'T1498', 'database', ('db_lock_wait',),
       ('metric_name', 'metric_value'),
       'Lock-wait metric at/over threshold.',
       '>= 10000 ms (SIEM_PG_LOCK_WAIT_MS)', 'single event',
       f'Same target + title + user/IP, {_DAY}',
       'Migrations and batch jobs hold locks.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_PG_LOCK_WAIT_MS',)),
    _e('database_replication_lag', 'Database replication lag',
       'Replication Lag — a replica falling behind can mean '
       'overload or a failing node.',
       'medium', 'A09', 'T1498', 'database',
       ('db_replication_lag',), ('metric_name', 'metric_value'),
       'Replication-lag metric at/over threshold.',
       '>= 60 s (SIEM_PG_REPLICATION_LAG_S)', 'single event',
       f'Same target + title + user/IP, {_DAY}',
       'Bulk loads legitimately lag replicas.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_PG_REPLICATION_LAG_S',)),
    # ---- GraphQL ---------------------------------------------------
    _e('graphql_api_introspection_attempt',
       'GraphQL API introspection attempt',
       'GraphQL Introspection — asking the API to describe its '
       'whole schema, a recon gift if left enabled.',
       'high', 'A05', 'T1595', 'graphql',
       ('graphql_introspection',), ('service_operation',),
       'A single graphql_introspection event on the graphql '
       'service.',
       '1 event', 'single event',
       f'Same target + title + user/IP + resource, {_DAY}',
       'Developer tooling introspects in staging; production '
       'should not.',
       owasp_state='suspicious'),
    _e('graphql_admin_or_role_escalation_event',
       'GraphQL admin or role escalation event',
       'GraphQL Admin/Role Escalation — an admin-secret or '
       'role-change action happened.',
       'critical', 'A01', 'T1068', 'graphql',
       ('graphql_admin_event',), ('service_operation',
                                  'outcome'),
       'A single graphql_admin_event. The secret itself is '
       'never stored.',
       '1 event', 'single event',
       f'Same target + title + user/IP + resource, {_DAY}',
       'Planned role administration; verify who and why.',
       owasp_state='confirmed'),
    _e('graphql_authentication_failure_burst',
       'GraphQL authentication failure burst',
       'GraphQL Auth Failures — repeated authentication '
       'failures against the API.',
       'high', 'A07', 'T1110', 'graphql',
       ('graphql_auth_failed',), _LOGIN_FIELDS,
       'Auth failures for one IP/user burst.',
       '>= 10 in window (SIEM_GRAPHQL_AUTH_BURST)',
       'rolling 10 minutes',
       f'Same target + title + user/IP, {_DAY}',
       'An expired token in a retrying client.',
       threshold_envs=('SIEM_GRAPHQL_AUTH_BURST',)),
    _e('graphql_permission_denied_burst',
       'GraphQL permission denied burst',
       'GraphQL Permission Probing — repeated row/column '
       'permission denials reaching for data the role should '
       'not see.',
       'high', 'A01', 'T1078', 'graphql',
       ('graphql_permission_denied',), _LOGIN_FIELDS,
       'Permission denials for one IP/user burst.',
       '>= 10 in window (SIEM_GRAPHQL_DENIED_BURST)',
       'rolling 10 minutes',
       f'Same target + title + user/IP, {_DAY}',
       'A frontend bug requesting fields the role lost.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_GRAPHQL_DENIED_BURST',)),
    _e('graphql_api_error_burst', 'GraphQL API error burst',
       'GraphQL Error Burst — the API is erroring at volume.',
       'medium', 'A09', 'T1498', 'graphql',
       ('graphql_operation', 'graphql_error'), ('outcome',),
       'Operations with error/failed outcome burst.',
       '>= 20 in window (SIEM_GRAPHQL_ERROR_BURST)',
       'rolling 10 minutes',
       f'Same target + title + user/IP, {_DAY}',
       'A bad deploy errors for everyone.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_GRAPHQL_ERROR_BURST',)),
    _e('graphql_slow_operation_burst',
       'GraphQL slow operation burst',
       'GraphQL Slow Operations — expensive operations can be '
       'a denial-of-service lever.',
       'medium', 'DDoS', 'T1498', 'graphql',
       ('graphql_operation',), ('duration_ms',),
       'Operations at/over the slow threshold burst.',
       '>= 5 operations >= 2000 ms (SIEM_GRAPHQL_SLOW_BURST / '
       'SIEM_GRAPHQL_SLOW_MS)', 'rolling 10 minutes',
       f'Same target + title + user/IP, {_DAY}',
       'Heavy legitimate reports are slow.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_GRAPHQL_SLOW_BURST',
                       'SIEM_GRAPHQL_SLOW_MS')),
    _e('graphql_query_depth_anomaly', 'GraphQL query depth anomaly',
       'GraphQL Query Depth — deeply nested queries can '
       'exhaust the server.',
       'high', 'DDoS', 'T1498', 'graphql',
       ('graphql_operation', 'graphql_error'),
       ('metric_name', 'metric_value', 'service_operation'),
       'query_depth metric at/over threshold. Variables and '
       'raw query are never stored.',
       'depth >= 10 (SIEM_GRAPHQL_MAX_DEPTH)', 'single event',
       f'Same target + title + user/IP + resource, {_DAY}',
       'Deeply nested legitimate schemas exist.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_GRAPHQL_MAX_DEPTH',)),
    _e('graphql_query_complexity_anomaly',
       'GraphQL query complexity anomaly',
       'GraphQL Query Complexity — one query asking for an '
       'enormous amount of work.',
       'high', 'DDoS', 'T1498', 'graphql',
       ('graphql_operation', 'graphql_error'),
       ('metric_name', 'metric_value', 'service_operation'),
       'query_complexity/query_cost metric at/over threshold.',
       'complexity >= 1000 (SIEM_GRAPHQL_MAX_COMPLEXITY)',
       'single event',
       f'Same target + title + user/IP + resource, {_DAY}',
       'Dashboard-style aggregate queries are complex.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_GRAPHQL_MAX_COMPLEXITY',)),
    # ---- payment ---------------------------------------------------
    _e('payment_gateway_webhook_signature_verification_failed',
       'Payment gateway webhook signature verification failed',
       'Webhook Signature Failure (Software and Data Integrity '
       'Failures) — a payment webhook whose HMAC verdict was '
       'invalid; forged or misconfigured.',
       'high', 'A08', 'T1190', 'payment',
       ('payment_webhook', 'payment_transaction'),
       ('outcome', 'resource_hash', 'amount_bucket'),
       'Outcome signature_failed / invalid_signature / '
       'hmac_failed on the payment service. The secret never '
       'reaches the SIEM; no card data is stored.',
       '1 event', 'single event',
       f'Same target + title + user/IP + resource, {_DAY}',
       'A rotated webhook secret not yet updated on one side '
       'fails every signature.',
       owasp_state='attempt'),
    _e('payment_gateway_payment_failure_burst',
       'Payment gateway payment failure burst',
       'Card Testing shape — many failed payments from one '
       'actor can be stolen-card validation.',
       'high', 'A07', 'T1110', 'payment',
       ('payment_transaction', 'payment_webhook'),
       ('outcome', 'username', 'source_ip'),
       'Failed/declined/error payments for one IP/user burst.',
       '>= 10 in window (SIEM_PAYMENT_FAILURE_BURST)',
       'rolling 10 minutes',
       f'Same target + title + user/IP, {_DAY}',
       'A gateway outage declines everyone.',
       threshold_envs=('SIEM_PAYMENT_FAILURE_BURST',)),
    _e('payment_gateway_duplicate_webhook_burst',
       'Payment gateway duplicate webhook burst',
       'Duplicate Webhooks (Integrity) — the same transaction '
       'delivered repeatedly; replay or broken idempotency.',
       'medium', 'A08', 'T1190', 'payment',
       ('payment_webhook', 'payment_transaction',
        'payment_refund', 'payment_void'),
       ('outcome', 'resource_hash'),
       'Duplicate-outcome events for one transaction hash '
       'burst. Single duplicates are normal; idempotency '
       'should absorb them.',
       '>= 3 duplicates (SIEM_PAYMENT_DUP_WEBHOOKS)',
       'rolling 60 minutes',
       f'Same target + title + user/IP, {_DAY}',
       'Provider retries after timeouts duplicate deliveries.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_PAYMENT_DUP_WEBHOOKS',)),
    _e('payment_gateway_large_amount_for_review',
       'Payment gateway large amount for review',
       'Large Payment for Review — an unusually large amount '
       'bucket deserves a human look.',
       'medium', 'A04', 'T1048', 'payment',
       ('payment_transaction', 'payment_refund'),
       ('amount_bucket', 'resource_hash', 'outcome'),
       'Amount bucket over_10k (exact amount and card data '
       'are never stored).',
       'amount_bucket = over_10k', 'single event',
       f'Same target + title + user/IP + resource, {_DAY}',
       'Legitimate large purchases exist; this is a review '
       'prompt, not an accusation.',
       owasp_state='suspicious'),
    # ---- storage ---------------------------------------------------
    _e('storage_bucket_made_public', 'Storage bucket made public',
       'Public Bucket (Security Misconfiguration) — object '
       'storage opened to the whole internet.',
       'critical', 'A05', 'T1565', 'storage',
       ('storage_policy_change',), ('outcome', 'resource_name',
                                    'service_operation'),
       'Policy change with public/public_acl/policy_public '
       'outcome.',
       '1 event', 'single event',
       f'Same target + title + user/IP + resource, {_DAY}',
       'Intentionally public asset buckets; verify this one '
       'was meant to be.',
       owasp_state='confirmed'),
    _e('storage_bucket_policy_change',
       'Storage bucket policy change',
       'Bucket Policy Change — who can reach stored objects '
       'just changed.',
       'high', 'A05', 'T1565', 'storage',
       ('storage_policy_change',), ('outcome', 'resource_name',
                                    'service_operation'),
       'Any non-public storage_policy_change event.',
       '1 event', 'single event',
       f'Same target + title + user/IP + resource, {_DAY}',
       'Planned access changes and provisioning.',
       owasp_state='confirmed'),
    _e('storage_access_denied_burst', 'Storage access denied burst',
       'Storage Access Probing — repeated denials reaching '
       'for objects that are not theirs.',
       'high', 'A01', 'T1078', 'storage',
       ('storage_access_denied',), ('resource_name',
                                    'username', 'source_ip'),
       'Access-denied events for one IP/user burst.',
       '>= 20 in window (SIEM_STORAGE_DENIED_BURST)',
       'rolling 10 minutes',
       f'Same target + title + user/IP, {_DAY}',
       'Expired signed URLs retry and deny in bulk.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_STORAGE_DENIED_BURST',)),
    _e('storage_delete_burst', 'Storage delete burst',
       'Mass Deletion — objects being deleted at volume.',
       'high', 'A01', 'T1485', 'storage',
       ('storage_object_access',), ('service_operation',
                                    'resource_name'),
       'Delete operations on the storage service burst '
       '(counted across the service, not per actor).',
       '>= 20 deletes (SIEM_STORAGE_DELETE_BURST)',
       'rolling 10 minutes',
       f'Same target + title + user/IP, {_DAY}',
       'Lifecycle expiry and cleanup jobs delete in bulk.',
       owasp_state='confirmed',
       threshold_envs=('SIEM_STORAGE_DELETE_BURST',)),
    _e('storage_upload_burst', 'Storage upload burst',
       'Upload Burst — objects being written at volume; '
       'staging, abuse or a runaway job.',
       'medium', 'A05', 'T1565', 'storage',
       ('storage_object_access',), ('service_operation',
                                    'resource_name'),
       'Put operations on the storage service burst.',
       '>= 100 puts (SIEM_STORAGE_PUT_BURST)',
       'rolling 10 minutes',
       f'Same target + title + user/IP, {_DAY}',
       'Imports and media processing upload in bulk.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_STORAGE_PUT_BURST',)),
    _e('storage_large_download_egress',
       'Storage large download egress',
       'Large Download Egress / Exfiltration — a lot of bytes '
       'left object storage quickly.',
       'high', 'A01', 'T1048', 'storage',
       ('storage_object_access',), ('service_operation',
                                    'bytes_out', 'resource_name'),
       'Summed bytes_out of get operations in the window '
       'crosses the egress threshold. Object keys are stored '
       'only as hashes.',
       '>= 1,000,000,000 bytes in 10 minutes '
       '(SIEM_STORAGE_EGRESS_BYTES)', 'rolling 10 minutes',
       f'Same target + title + user/IP, {_DAY}',
       'Backups, exports and CDN warm-ups move gigabytes.',
       owasp_state='confirmed',
       threshold_envs=('SIEM_STORAGE_EGRESS_BYTES',)),
    # ---- text-to-speech -------------------------------------------
    _e('text_to_speech_api_auth_failure_burst',
       'Text-to-speech API auth failure burst',
       'API Key Misuse shape — repeated auth failures against '
       'a paid text-to-speech API.',
       'high', 'A07', 'T1110', 'tts', ('tts_api', 'tts_usage'),
       ('outcome',),
       'auth_failed/unauthorized/invalid_key outcomes burst '
       '(service-wide). Keys are never stored.',
       '>= 5 in window (SIEM_TTS_AUTH_BURST)',
       'rolling 10 minutes',
       f'Same target + title + user/IP, {_DAY}',
       'A rotated key not yet deployed.',
       threshold_envs=('SIEM_TTS_AUTH_BURST',)),
    _e('text_to_speech_api_error_or_quota_burst',
       'Text-to-speech API error or quota burst',
       'Text-to-Speech Errors/Quota — the paid API is erroring '
       'or quota-limited at volume.',
       'medium', 'A09', 'T1498', 'tts', ('tts_api', 'tts_usage'),
       ('outcome',),
       'error/quota_exceeded/rate_limited outcomes burst.',
       '>= 10 in window (SIEM_TTS_ERROR_BURST)',
       'rolling 10 minutes',
       f'Same target + title + user/IP, {_DAY}',
       'Provider incidents and plan limits.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_TTS_ERROR_BURST',)),
    _e('text_to_speech_usage_cost_spike',
       'Text-to-speech usage cost spike',
       'Usage Cost Spike — reported text-to-speech cost in '
       'one window is unusually high.',
       'medium', 'A04', 'T1498', 'tts', ('tts_api', 'tts_usage'),
       ('metric_name', 'metric_value'),
       'cost_usd metric at/over threshold (sender-reported '
       'window).',
       '>= 50 USD (SIEM_TTS_COST_USD)', 'single reported window',
       f'Same target + title + user/IP + resource, {_DAY}',
       'A legitimate bulk narration job.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_TTS_COST_USD',)),
    _e('text_to_speech_character_usage_spike',
       'Text-to-speech character usage spike',
       'Character Usage Spike — a very large amount of text '
       'sent for synthesis.',
       'medium', 'A04', 'T1498', 'tts', ('tts_api', 'tts_usage'),
       ('metric_name', 'metric_value'),
       'characters metric at/over threshold.',
       '>= 500000 characters (SIEM_TTS_CHARACTERS)',
       'single reported window',
       f'Same target + title + user/IP + resource, {_DAY}',
       'Audiobook-scale legitimate jobs.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_TTS_CHARACTERS',)),
    # ---- speech-to-text -------------------------------------------
    _e('speech_to_text_endpoint_auth_failure_burst',
       'Speech-to-text endpoint auth failure burst',
       'Speech-to-Text Auth Failures — repeated auth failures '
       'from one source against the GPU endpoint.',
       'high', 'A07', 'T1110', 'stt', ('stt_auth_failed',),
       ('source_ip',),
       'Auth failures from one IP burst.',
       '>= 5 in window (SIEM_STT_AUTH_BURST)',
       'rolling 10 minutes',
       f'Same target + title + user/IP, {_DAY}',
       'A stale client credential retrying.',
       threshold_envs=('SIEM_STT_AUTH_BURST',)),
    _e('speech_to_text_job_failure_burst',
       'Speech-to-text job failure burst',
       'Speech-to-Text Job Failures — transcription jobs '
       'failing repeatedly.',
       'medium', 'A09', 'T1498', 'stt', ('stt_job',),
       ('outcome',),
       'failed/error job outcomes burst.',
       '>= 5 in window (SIEM_STT_JOB_FAIL_BURST)',
       'rolling 10 minutes',
       f'Same target + title + user/IP, {_DAY}',
       'Bad audio inputs and model deploys.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_STT_JOB_FAIL_BURST',)),
    _e('speech_to_text_gpu_temperature_high',
       'Speech-to-text GPU temperature high',
       'GPU Overheating — hardware health, not an attack by '
       'itself.',
       'high', 'A09', 'T1498', 'stt',
       ('stt_health', 'stt_job', 'stt_auth_failed'),
       ('metric_name', 'metric_value'),
       'gpu_temp_c metric at/over threshold. No audio content '
       'is stored.',
       '>= 85 C (SIEM_STT_GPU_TEMP_C)', 'single event',
       f'Same target + title + user/IP + metric, {_DAY}',
       'Cooling failure or a hot room.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_STT_GPU_TEMP_C',)),
    _e('speech_to_text_gpu_utilization_saturated',
       'Speech-to-text GPU utilization saturated',
       'GPU Saturated — the GPU is pegged; abuse and overload '
       'look alike here.',
       'medium', 'A09', 'T1498', 'stt',
       ('stt_health', 'stt_job', 'stt_auth_failed'),
       ('metric_name', 'metric_value'),
       'gpu_util_pct metric at/over threshold.',
       '>= 95% (SIEM_STT_GPU_UTIL_PCT)', 'single event',
       f'Same target + title + user/IP + metric, {_DAY}',
       'Peak legitimate transcription load.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_STT_GPU_UTIL_PCT',)),
    _e('speech_to_text_gpu_memory_saturated',
       'Speech-to-text GPU memory saturated',
       'GPU Memory Saturated — VRAM exhaustion risks job '
       'failures.',
       'medium', 'A09', 'T1498', 'stt',
       ('stt_health', 'stt_job', 'stt_auth_failed'),
       ('metric_name', 'metric_value'),
       'gpu_memory_pct metric at/over threshold.',
       '>= 95% (SIEM_STT_GPU_MEM_PCT)', 'single event',
       f'Same target + title + user/IP + metric, {_DAY}',
       'Larger models or batch sizes.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_STT_GPU_MEM_PCT',)),
    _e('speech_to_text_queue_depth_high',
       'Speech-to-text queue depth high',
       'Queue Backlog — transcription jobs piling up faster '
       'than they drain.',
       'medium', 'A09', 'T1498', 'stt',
       ('stt_health', 'stt_job', 'stt_auth_failed'),
       ('metric_name', 'metric_value'),
       'queue_depth metric at/over threshold.',
       '>= 50 (SIEM_STT_QUEUE_DEPTH)', 'single event',
       f'Same target + title + user/IP + metric, {_DAY}',
       'A bulk upload of recordings.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_STT_QUEUE_DEPTH',)),
    _e('speech_to_text_cost_burn_rate_high',
       'Speech-to-text cost burn rate high',
       'Cost Burn Rate — the GPU service is burning money '
       'faster than expected.',
       'medium', 'A09', 'T1498', 'stt',
       ('stt_health', 'stt_job', 'stt_auth_failed'),
       ('metric_name', 'metric_value'),
       'cost_per_hour_usd metric at/over threshold.',
       '>= 20 USD/hour (SIEM_STT_COST_PER_HOUR)',
       'single event',
       f'Same target + title + user/IP + metric, {_DAY}',
       'Deliberate scale-up for a deadline.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_STT_COST_PER_HOUR',)),
    # ---- geo / ASN (monitor by default) ---------------------------
    _e('impossible_travel',
       'Impossible travel — logins too far apart too fast',
       'Impossible Travel — one account in two places faster '
       'than a person can move; a classic takeover sign.',
       'high', 'A07', 'T1078', 'frontend', ('login_success',),
       ('username', 'source_ip', 'geo_country'),
       'Two successful logins for one user: > 500 km apart '
       'and > 900 km/h (city precision), or a country change '
       'within the window (country precision). Needs local '
       'geo enrichment; an unexpired allowlist entry '
       'suppresses it.',
       '500 km + 900 km/h, or country change within 120 min '
       '(SIEM_GEO_COUNTRY_CHANGE_MINUTES)',
       'vs immediately previous successful login',
       f'Same target + rule + user + country, {_DAY}',
       'VPN exit changes and mobile carrier routing move '
       'apparent location instantly.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_GEO_COUNTRY_CHANGE_MINUTES',)),
    _e('new_country_for_user',
       'New country for this user — first login from a new place',
       'New Country Login — first success from a country this '
       'user has never used, after a solid baseline.',
       'medium', 'A07', 'T1078', 'frontend', ('login_success',),
       ('username', 'source_ip', 'geo_country'),
       'Baseline first (>= 10 prior logins spanning >= 14 '
       'days), then a country not in the baseline. Allowlist '
       'suppresses.',
       'baseline >= 10 logins / >= 14 days '
       '(SIEM_GEO_NEW_MIN_LOGINS / SIEM_GEO_NEW_MIN_DAYS)',
       'all prior successful logins for the user',
       f'Same target + rule + user + country, {_DAY}',
       'Travel explains this often.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_GEO_NEW_MIN_LOGINS',
                       'SIEM_GEO_NEW_MIN_DAYS')),
    _e('new_asn_for_user',
       'New network (ASN) for this user — first login from a '
       'new provider network',
       'New Network Login — first success from a provider '
       'network this user has never used.',
       'medium', 'A07', 'T1078', 'frontend', ('login_success',),
       ('username', 'source_ip', 'geo_asn'),
       'Baseline first (>= 10 prior logins spanning >= 14 '
       'days), then an ASN not in the baseline. Allowlist '
       'suppresses.',
       'baseline >= 10 logins / >= 14 days '
       '(SIEM_GEO_NEW_MIN_LOGINS / SIEM_GEO_NEW_MIN_DAYS)',
       'all prior successful logins for the user',
       f'Same target + rule + user + ASN, {_DAY}',
       'A new ISP, mobile network or VPN.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_GEO_NEW_MIN_LOGINS',
                       'SIEM_GEO_NEW_MIN_DAYS')),
    _e('login_from_hosting_asn',
       'Login from a hosting/cloud network — often used to '
       'hide the real location',
       'Hosting-Network Login — success from a datacenter '
       'network rather than a home/mobile connection '
       '(approximate classification).',
       'medium', 'A07', 'T1078', 'frontend', ('login_success',),
       ('username', 'source_ip', 'geo_asn', 'geo_is_hosting'),
       'Geo enrichment flags the ASN as hosting/cloud. '
       'Allowlist suppresses.',
       'geo_is_hosting = 1 (heuristic ASN list + org '
       'keywords)', 'single login',
       f'Same target + rule + user + ASN, {_DAY}',
       'Corporate VPNs and privacy relays exit from hosting '
       'networks.',
       owasp_state='suspicious'),
    _e('many_countries_one_user',
       'Many countries for one user in an hour — possible '
       'shared or stolen account',
       'Many Countries, One Account — one user apparently in '
       'several countries within an hour.',
       'high', 'A07', 'T1078', 'frontend', ('login_success',),
       ('username', 'source_ip', 'geo_country'),
       'Distinct login countries for one user in one hour '
       'reach the threshold. Allowlist suppresses.',
       '>= 3 countries in 1 hour '
       '(SIEM_GEO_MANY_COUNTRIES_1H)', 'rolling 1 hour',
       f'Same target + rule + user, {_DAY}',
       'Shared team accounts and VPN hopping.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_GEO_MANY_COUNTRIES_1H',)),
    # ---- silence / honeytoken / models / risk ---------------------
    _e('source_silent',
       'Source silent — a monitored service stopped sending '
       'logs (Security Logging and Monitoring Failures)',
       'Logging Failure — a confirmed service stopped sending '
       'events/heartbeats; broken connector, stopped service, '
       'or logging switched off during an attack.',
       'medium', 'A09', 'T1562.001', '',
       (), ('service',),  # any service-tagged activity
       'Confirmed asset only: no events for that service '
       '(heartbeats count only when tagged with the service) '
       'for longer than expected heartbeat x multiplier. '
       'Maintenance windows suppress; resumed activity '
       'auto-resolves. Severity is high when asset '
       'criticality >= 4, else medium.',
       'expected_heartbeat_seconds x 3 '
       '(SIEM_SILENCE_MULTIPLIER)', 'per-asset heartbeat '
       'interval',
       'One open incident per asset + last-activity time',
       'Deploys, outages and connector restarts are silent '
       'too; that is why it starts in monitor mode.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_SILENCE_MULTIPLIER',)),
    _e('web_honeytoken',
       'Web honeytoken touched — decoy only an attacker would '
       'use (Broken Access Control)',
       'Honeytoken — a decoy path or decoy key with no '
       'legitimate use was touched.',
       'critical', 'A01', 'T1078', 'frontend',
       ('http_request', 'honeytoken_access'),
       ('path_template', 'source_ip'),
       'Request path matches an enabled decoy path, or the '
       'presented decoy key hashes to an enabled decoy key '
       '(keys stored only as hashes). '
       'SIEM_HONEYTOKENS_ENABLED=0 disables matching.',
       '1 match', 'single event',
       f'Same target + decoy + source IP, {_DAY}',
       'Zero by construction; only the operator testing '
       'their own decoy explains it.',
       owasp_state='confirmed',
       threshold_envs=('SIEM_HONEYTOKENS_ENABLED',)),
    _e('ai_anomaly', 'AI anomaly: unusual activity',
       'AI Anomaly — activity unusual versus the trained '
       'Isolation Forest baseline. Unusual is not proof of '
       'attack.',
       'medium', 'A09', 'T1078', '', (),
       ('username', 'source_ip'),
       'ML model (Isolation Forest), not a rule. Defaults to '
       'Monitor on a fresh deployment until an Admin promotes '
       'it after the monitor period; existing production '
       'models are grandfathered once. A trained production '
       'model scores an ingested event above its threshold '
       '(98th percentile of baseline scores; contamination '
       'SIEM_AI_CONTAMINATION default 0.02, bounded '
       '0.001-0.25, is the separate training parameter). '
       'Lab models are isolated artifacts and never score '
       'production ingest; promotion is explicit and '
       'validated. Explanations are heuristic post-hoc '
       'reasons, labelled as such. Severity scales with '
       'risk: >= 85 critical, >= 70 high, else medium. '
       'Capped per run (SIEM_AI_MAX_INCIDENTS, default 20).',
       '98th-percentile baseline threshold from training', 'per ingested event',
       f'Same target + user + IP + event type, {_DAY}',
       'Any genuine change in working pattern is anomalous '
       'until retrained.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_AI_MAX_INCIDENTS',
                          'SIEM_AI_CONTAMINATION',
                          'SIEM_TRAIN_MIN_EVENTS',
                          'SIEM_TRAIN_MIN_SPAN_DAYS')),
    _e('statistical_baseline',
       'Statistical anomaly: unusual activity',
       'Statistical Anomaly — a rare combination of user / '
       'IP / event type / hour versus the baseline.',
       'medium', 'A09', 'T1078', '', (),
       ('username', 'source_ip'),
       'Statistical baseline, not a machine-learning model. '
       'Defaults to Monitor until promoted. Rarity score '
       'above the trained threshold; explanations are '
       'heuristic and labelled as such. Lab baselines are '
       'isolated artifacts; promotion is explicit and '
       'validated. Severity scales with score. Capped per '
       'run (SIEM_AI_MAX_INCIDENTS, default 20).',
       'baseline rarity threshold from training',
       'per ingested event',
       f'Same target + user + IP + event type, {_DAY}',
       'New users, new IPs and night work are rare by '
       'definition.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_AI_MAX_INCIDENTS',)),
    _e('risk_threshold',
       'Risk threshold crossed — many warning signs for one '
       'entity (Risk-Based Alerting)',
       'Risk-Based Alerting — many small warning signs for '
       'one user/IP/service added up past the threshold; a '
       'slow attack no single rule would catch.',
       'high', '', '', '', (), (),
       'Decayed risk points (half-life 12h, window 7 days) '
       'reach the threshold, or >= 3 distinct primary MITRE '
       'techniques in 24h for one user/IP. Shadow '
       '(monitor-mode) points never count. Aggregates '
       'already-enforced detections, so it cannot be demoted '
       'or disabled; tune via threshold/weights.',
       '>= 100 decayed points (SIEM_RISK_THRESHOLD) or >= 3 '
       'techniques/24h (SIEM_RISK_TECHNIQUES_24H)',
       'rolling 7 days (SIEM_RISK_WINDOW_DAYS), half-life 12h '
       '(SIEM_RISK_HALF_LIFE_HOURS)',
       'One open incident per entity + target; a crossing '
       'after closure opens a fresh generation',
       'A busy admin legitimately accumulates signals; '
       'contributors are listed on the incident.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_RISK_THRESHOLD',
                       'SIEM_RISK_TECHNIQUES_24H',
                       'SIEM_RISK_HALF_LIFE_HOURS',
                       'SIEM_RISK_WINDOW_DAYS'),
       locked=True),
    # ---- cost abuse / Denial of Wallet (monitor by default) -------
    _e('cost_actor_baseline',
       'Cost abuse — one actor far above their own usage '
       'baseline (Denial of Wallet)',
       'Denial of Wallet — one account/address consuming far '
       'more paid usage than its own history.',
       'high', 'A04', 'T1496', '',
       (),  # any event carrying usage/cost numbers
       ('cost_estimate', 'usage_units', 'service'),
       'Actor\'s estimated cost today is at/over the daily '
       'floor and either >= multiplier x their 14-day daily '
       'average or they had no usage in 14 days. '
       'cost_estimate is the sender\'s own estimate; the '
       'dashboard never prices usage.',
       '>= 25/day floor (SIEM_COST_ACTOR_DAILY_MIN) and '
       '>= 3x baseline (SIEM_COST_BASELINE_MULTIPLIER)',
       'today (UTC) vs previous 14 days',
       f'Same target + service + actor, {_DAY}',
       'A legitimate new workload or a runaway retry job.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_COST_ACTOR_DAILY_MIN',
                       'SIEM_COST_BASELINE_MULTIPLIER',
                       'SIEM_COST_ABUSE_ENABLED')),
    _e('cost_daily_budget',
       'Cost abuse — daily service budget exceeded '
       '(Denial of Wallet)',
       'Denial of Wallet — today\'s estimated cost passed '
       'the daily budget set for this asset.',
       'high', 'A04', 'T1496', '',
       (),  # any event carrying usage/cost numbers
       ('cost_estimate', 'service'),
       'Summed cost_estimate today for target+service '
       'reaches the asset\'s daily_budget_cost (blank = no '
       'budget, rule cannot fire).',
       '>= asset daily budget', 'today (UTC)',
       f'Same target + service, {_DAY}',
       'Budget set too low for real demand.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_COST_ABUSE_ENABLED',)),
    _e('cost_spike',
       'Cost abuse — sudden usage spike (Denial of Wallet)',
       'Denial of Wallet — paid usage suddenly spiked, the '
       'shape of a leaked key or abuse bot.',
       'high', 'A04', 'T1496', '',
       (),  # any event carrying usage/cost numbers
       ('cost_estimate', 'service'),
       'Last hour\'s estimated cost is at/over the hourly '
       'floor and >= multiplier x the 14-day hourly average '
       '(or no baseline usage).',
       '>= 10/hour floor (SIEM_COST_SPIKE_MIN_HOURLY) and '
       '>= 5x baseline (SIEM_COST_SPIKE_MULTIPLIER)',
       'rolling 1 hour vs previous 14 days',
       f'Same target + service, {_DAY}',
       'A launch or batch job spikes legitimately.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_COST_SPIKE_MIN_HOURLY',
                       'SIEM_COST_SPIKE_MULTIPLIER',
                       'SIEM_COST_ABUSE_ENABLED')),
    _e('cost_actor_share',
       'Cost abuse — one actor is most of today’s spend '
       '(Denial of Wallet)',
       'Denial of Wallet — one actor dominates today\'s paid '
       'usage.',
       'medium', 'A04', 'T1496', '',
       (),  # any event carrying usage/cost numbers
       ('cost_estimate', 'usage_units', 'service'),
       'Today\'s total is at/over the minimum and one '
       'actor\'s share reaches the share threshold.',
       'total >= 25 (SIEM_COST_ACTOR_SHARE_MIN_TOTAL) and '
       'share >= 80% (SIEM_COST_ACTOR_SHARE)',
       'today (UTC)',
       f'Same target + service + actor, {_DAY}',
       'A single-tenant day or one big legitimate customer.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_COST_ACTOR_SHARE_MIN_TOTAL',
                       'SIEM_COST_ACTOR_SHARE',
                       'SIEM_COST_ABUSE_ENABLED')),
    _e('cost_hosting_asn',
       'Cost abuse — paid usage from a hosting network '
       '(Denial of Wallet)',
       'Denial of Wallet — paid usage from a hosting/cloud '
       'network, where scripts and abuse bots live.',
       'medium', 'A04', 'T1496', '',
       (),  # any event carrying usage/cost numbers
       ('cost_estimate', 'geo_is_hosting', 'service'),
       'One event with cost at/over the minimum arrives from '
       'a geo-flagged hosting network (approximate).',
       'cost >= 1 (SIEM_COST_HOSTING_MIN) and '
       'geo_is_hosting = 1', 'single event',
       f'Same target + service + actor, {_DAY}',
       'Corporate VPN egress from hosting ranges.',
       owasp_state='suspicious',
       threshold_envs=('SIEM_COST_HOSTING_MIN',
                       'SIEM_COST_ABUSE_ENABLED')),
]

CATALOG = {entry['rule_id']: entry for entry in _ENTRIES}


def get(rule_id):
    return CATALOG.get(rule_id or '')


def techniques_for(mitre_text):
    return [t.strip() for t in str(mitre_text or '').split(',')
            if t.strip()]


def owasp_state_for(rule_id, *, web_confidence='',
                    http_status=None, outcome=''):
    """Honest OWASP evidence state for one firing.

    Base state comes from the catalog (what the rule's evidence
    can prove). Signals modulate it, never inflate it: a
    high-confidence web pattern is an attempt whether the
    response was 200, 403 or 500 -- none of those prove the
    exploit worked -- and a low-confidence pattern stays
    suspicious even in a burst. Only catalog-confirmed rules
    (the logged event is the harmful action) return confirmed.
    """
    entry = get(rule_id)
    if entry is None:
        return 'suspicious'
    state = entry['owasp_state']
    if web_confidence == 'low' and state == 'attempt':
        state = 'suspicious'
    return state


# ------------------------------------------------------------------
# Telemetry availability (what has actually been received)

_FIELD_COLUMNS = (
    'username', 'source_ip', 'db_user', 'table_name',
    'rows_returned', 'duration_ms', 'http_status', 'path_template',
    'param_names', 'web_category', 'web_pattern',
    'web_confidence', 'object_ref_hash', 'service',
    'service_operation', 'resource_name', 'resource_hash',
    'metric_name', 'metric_value', 'amount_bucket', 'bytes_out',
    'outcome', 'geo_country', 'geo_asn', 'geo_is_hosting',
    'usage_units', 'cost_estimate', 'session_id_hash',
    'request_id',
)


# Short-TTL cache (pre-push audit): the overview stats path asked
# for availability twice per request (OWASP panel + rule list),
# each a full scan of events. Results are cached for
# TELEMETRY_CACHE_TTL_SECONDS keyed by (database file, scope).
# Correctness trade-off, documented: a brand-new event type can
# take up to the TTL to flip a rule from 'insufficient telemetry'
# to 'available' on the overview/rules pages. Ingest, detection
# and incident creation never read this cache.
TELEMETRY_CACHE_TTL_SECONDS = 30
_telemetry_cache = {}
_telemetry_cache_lock = threading.Lock()


def _telemetry_cache_key(conn, scope):
    try:
        row = conn.execute('PRAGMA database_list').fetchone()
        db_file = row[2] if row else ''
    except Exception:
        db_file = ''
    scope_key = None if scope is None else tuple(sorted(scope))
    return (db_file or id(conn), scope_key)


def _copy_availability(result):
    return {k: (set(v) if isinstance(v, set) else v)
            for k, v in result.items()}


def clear_telemetry_cache():
    with _telemetry_cache_lock:
        _telemetry_cache.clear()


def telemetry_availability(conn, scope=None) -> dict:
    """Event types/services/fields actually received in scope.

    All-time (ever received), self-test target excluded. Scope
    None = Admin/global view; a scoped viewer only counts their
    targets. Missing tables (unmigrated DB) read as no telemetry,
    which is the honest answer for a blind rule. Cached for
    TELEMETRY_CACHE_TTL_SECONDS per (database, scope); see the
    cache note above.
    """
    cache_key = _telemetry_cache_key(conn, scope)
    now = time.monotonic()
    with _telemetry_cache_lock:
        cached = _telemetry_cache.get(cache_key)
        if cached and now - cached[0] < \
                TELEMETRY_CACHE_TTL_SECONDS:
            return _copy_availability(cached[1])
    result = _telemetry_availability_uncached(conn, scope)
    with _telemetry_cache_lock:
        if len(_telemetry_cache) > 64:
            _telemetry_cache.clear()
        _telemetry_cache[cache_key] = (
            time.monotonic(), _copy_availability(result))
    return result


def _telemetry_availability_uncached(conn, scope=None) -> dict:
    clause, params = scopemod.clause('target_id', scope)
    where = (f'{clause} AND COALESCE(target_id,-1) NOT IN '
             '(SELECT id FROM targets WHERE is_selftest=1)')
    result = {'event_types': set(), 'services': set(),
              'fields': set(), 'any_events': False,
              'confirmed_assets': 0, 'enabled_honeytokens': 0,
              'asset_budgets': 0, 'risk_events': 0}
    try:
        result['event_types'] = {r[0] for r in conn.execute(
            f'SELECT DISTINCT event_type FROM events WHERE {where}',
            params)}
        result['services'] = {r[0] for r in conn.execute(
            f"SELECT DISTINCT service FROM events WHERE {where} "
            "AND COALESCE(service,'')<>''", params)}
        sums = ', '.join(
            f"SUM(CASE WHEN {col} IS NOT NULL AND {col}<>'' "
            f'THEN 1 ELSE 0 END)' for col in _FIELD_COLUMNS)
        row = conn.execute(
            f'SELECT COUNT(*), {sums} FROM events WHERE {where}',
            params).fetchone()
        result['any_events'] = bool(row and row[0])
        if row:
            for index, col in enumerate(_FIELD_COLUMNS, start=1):
                if row[index]:
                    result['fields'].add(col)
    except sqlite3.OperationalError:
        pass
    asset_clause, asset_params = scopemod.clause('target_id',
                                                 scope)
    for key, sql, sql_params in (
            ('confirmed_assets',
             'SELECT COUNT(*) FROM assets WHERE confirmed=1 '
             f'AND {asset_clause}', asset_params),
            ('asset_budgets',
             'SELECT COUNT(*) FROM assets '
             'WHERE daily_budget_cost IS NOT NULL '
             'AND daily_budget_cost>0 '
             f'AND {asset_clause}', asset_params),
            ('enabled_honeytokens',
             'SELECT COUNT(*) FROM honeytokens WHERE enabled=1 '
             f'AND {asset_clause}', asset_params),
            ('risk_events',
             f'SELECT COUNT(*) FROM risk_events WHERE {where}',
             params)):
        try:
            result[key] = conn.execute(sql, sql_params) \
                .fetchone()[0] or 0
        except sqlite3.OperationalError:
            result[key] = 0
    return result


def rule_telemetry_status(entry, availability) -> dict:
    """{'state': 'available'|'insufficient', 'missing': [...]}.

    A rule with no listed telemetry types (models, risk) needs
    any events / risk points respectively. Service-tagged rules
    also need that service tag to have been received, because
    the code checks the tag, not just the event type.
    """
    missing = []
    types = entry['telemetry_types']
    if types:
        # Any one of the listed types can feed the rule (e.g.
        # db_bulk_export OR db_query); all missing = blind.
        if not (set(types) & availability['event_types']):
            missing.append('event types: ' + ', '.join(types))
    elif entry['rule_id'] == 'risk_threshold':
        if not availability['risk_events']:
            missing.append('enforced detection risk points')
    elif not availability['any_events']:
        missing.append('any events')
    service = entry['service']
    if service and service not in availability['services']:
        # Login/web events infer frontend, db events infer
        # database at ingest; other services must be tagged.
        missing.append(f'service tag: {service}')
    for field in entry['required_fields']:
        if field == 'service':
            continue  # covered by the service-tag check / types
        if field not in availability['fields']:
            missing.append(f'field: {field}')
    if entry['rule_id'] == 'source_silent' \
            and not availability['confirmed_assets']:
        missing.append('a confirmed asset to watch')
    if entry['rule_id'] == 'web_honeytoken' \
            and not availability['enabled_honeytokens']:
        missing.append('an enabled decoy path/key')
    if entry['rule_id'] == 'cost_daily_budget' \
            and not availability['asset_budgets']:
        missing.append('an asset daily budget')
    return {'state': 'insufficient' if missing else 'available',
            'missing': missing}


# ------------------------------------------------------------------
# MITRE coverage view data

def mitre_coverage(conn, scope=None) -> list:
    """Per-technique: rule coverage vs observed vs tested.

    - rule coverage: catalog rules mapping to the technique,
      with their required telemetry and whether that telemetry
      has ever been received in scope (a gap is a rule that
      exists but is blind, or no rule at all).
    - observed: non-synthetic incidents in scope tagged with
      the technique, plus last observed; synthetic incidents
      are counted separately and never merged in.
    - tested: only from pipeline self-test evidence (a passed
      run whose incident carries the technique). Anything else
      is labelled as having no self-test evidence rather than
      inventing tested coverage.
    """
    availability = telemetry_availability(conn, scope)
    clause, params = scopemod.clause('target_id', scope)
    where = (f'{clause} AND COALESCE(target_id,-1) NOT IN '
             '(SELECT id FROM targets WHERE is_selftest=1)')
    observed, synthetic, last_seen = {}, {}, {}
    try:
        rows = conn.execute(
            'SELECT mitre, synthetic, COUNT(*) n, '
            'MAX(first_seen) last_seen FROM incidents '
            f"WHERE {where} AND COALESCE(mitre,'')<>'' "
            'GROUP BY mitre, synthetic', params).fetchall()
    except sqlite3.OperationalError:
        rows = []
    for row in rows:
        for tech in techniques_for(row['mitre']):
            if row['synthetic']:
                synthetic[tech] = synthetic.get(tech, 0) + row['n']
            else:
                observed[tech] = observed.get(tech, 0) + row['n']
                if row['last_seen'] and row['last_seen'] > \
                        last_seen.get(tech, ''):
                    last_seen[tech] = row['last_seen']
    tested = set()
    try:
        for row in conn.execute(
                'SELECT i.mitre FROM selftest_runs r '
                'JOIN incidents i ON i.id=r.incident_id '
                "WHERE r.status='passed'"):
            tested.update(techniques_for(row['mitre']))
    except sqlite3.OperationalError:
        pass
    out = []
    for tech in sorted(TECHNIQUE_TACTIC):
        rules = []
        for entry in CATALOG.values():
            if tech in techniques_for(entry['mitre']):
                status = rule_telemetry_status(entry, availability)
                rules.append({
                    'rule_id': entry['rule_id'],
                    'name': entry['name'],
                    'telemetry_types': entry['telemetry_types'],
                    'required_fields': entry['required_fields'],
                    'telemetry_state': status['state'],
                    'missing': status['missing'],
                })
        rules.sort(key=lambda r: r['rule_id'])
        blind = [r for r in rules
                 if r['telemetry_state'] == 'insufficient']
        if not rules:
            coverage = 'gap: no rule'
        elif len(blind) == len(rules):
            coverage = 'gap: insufficient telemetry'
        elif blind:
            coverage = 'partial telemetry'
        else:
            coverage = 'rule coverage with telemetry'
        out.append({
            'technique': tech,
            'name': TECHNIQUE_NAMES.get(tech, tech),
            'tactic': TECHNIQUE_TACTIC[tech],
            'rules': rules, 'coverage': coverage,
            'observed': observed.get(tech, 0),
            'synthetic_observed': synthetic.get(tech, 0),
            'last_observed': last_seen.get(tech),
            'tested': tech in tested,
            'tested_label': ('self-test evidence' if tech in tested
                             else 'no self-test evidence'),
        })
    return out
