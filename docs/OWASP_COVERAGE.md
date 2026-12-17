# Attack types we watch for — coverage, honestly

The famous OWASP Top 10 (2021) vulnerability name comes first,
with a simple explanation under it; the code is kept in parentheses
for reference only. Internal category codes in the DB/API
are unchanged.

This pack detects **attacks visible in logs the site sends to the
SIEM**. It does not scan for vulnerabilities, does not penetration
test anything, and blocks nothing — the analyst decides. Synthetic
fixtures only until Part B connects a real site (owner confirmation
still pending; no connector is guessed or built here).

## How an HTTP event is handled (ingest contract v2.1)

Optional fields on `http_request` / `page_view` events:
`http_method`, `path` (or `url` / `request_uri`, may carry a query
string), `query_params` (object) or `query_string`, `user_agent`,
`referer` / `referer_host`, `bytes_out`, plus the existing
`http_status`. Length limits apply (path 1024, query string 2048,
≤32 parameters, parameter names ≤64, values scanned ≤2048 chars).

Classification runs **transiently** on the decoded (≤3 rounds)
path/parameter names/values **before redaction and storage**, so SSRF
targets and payload patterns can be recognised without keeping them.
Stored evidence is only: normalized `path`, `path_template`
(object ids → `{id}`), parameter **names**, user-agent **family**,
referer **host**, `bytes_out`, `request_fingerprint`
(hash of method + path + parameter names), `object_ref_hash`
(hash of object references), and `web_category` / `web_pattern` /
`web_confidence`. Raw query values and raw payloads are never stored.
The sender's own label is never trusted; classification is server-side.

## Coverage table

| Attack type | State | How it is detected here | Evidence needed from the real site (Part B) |
|---|---|---|---|
| **Broken Access Control**<br><small>someone reached data or pages that are not theirs</small> (A01) | **Detected (partial scope)** | IDOR burst: ≥10 distinct objects on one path template by one user/IP in 10 min with ≥5 responses 403/404. Admin probing: ≥5× 403 on `/admin*` in 10 min. Path traversal/LFI patterns (single high-confidence). Privilege change / data export in the login story. DB GRANT/DROP/bulk-export/honeytoken rules. | Authenticated user id per request, object routes, 403/404 statuses, privilege-change and export events. Business-logic abuse with valid access and 200s is **not** visible from these logs. |
| **Cryptographic Failures**<br><small>secrets or data not protected properly (not visible in logs)</small> (A02) | **Not from logs** | Nothing here can see weak TLS, plaintext storage or bad key management. | TLS/config review and code/data review in Part B; not a log rule. |
| **Injection**<br><small>attacker input was treated as a command or query (SQLi, XSS, command injection)</small> (A03) | **Detected** | Server-side pattern classifier: SQLi (union/tautology/time-based/schema/stacked), XSS (script/event-handler/`javascript:`/svg-iframe/DOM cookie), command injection (shell chain/substitution/reverse shell), XXE (DOCTYPE/ENTITY SYSTEM). One high-confidence match = incident; low-confidence patterns need ≥5 from one IP in 10 min. | Method, path, parameter names+values (transient), status. Encrypted/obfuscated payloads beyond 3 decode rounds, and second-order injection, will be missed. |
| **Insecure Design**<br><small>the feature itself was designed without safety checks (only probing visible)</small> (A04) | **Partial** | Only its observable shadow: scanner probing, admin probing, IDOR enumeration, credential attacks. Missing rate limits / abuse cases show up as those bursts. | Design/threat-model review in Part B. |
| **Security Misconfiguration**<br><small>settings left open or default (scanner probing sensitive paths)</small> (A05) | **Partial** | Scanner behaviour: ≥8 sensitive-path hits (`/.env`, `/.git`, `/wp-admin`, `/phpmyadmin`, `/.aws`, `/config.php`, `/backup`, `/server-status`, …) or ≥20× 404 from one IP in 10 min. | Path + status per request. Whether the probed file actually exists/exposes data cannot be proven from the request log alone. |
| **Vulnerable and Outdated Components**<br><small>old libraries with known flaws (not visible in logs)</small> (A06) | **Not from logs** | No version inventory is received, so no CVE matching is claimed. | Component/version inventory (SBOM) in Part B. |
| **Identification and Authentication Failures**<br><small>weak login checks (brute force, stuffing, spraying)</small> (A07) | **Detected** | Brute force ≥5 fails for one user (or one IP) on one target in a rolling 10 min window, regardless of any earlier success, deduped to one incident; login story (≥3 fails → success → privilege/export, time-ordered within 60 min); credential stuffing ≥20 fails / ≥10 users / one IP / 10 min; password spraying ≥10 users, ≤2 fails each, one IP / 30 min; failed DB logins. No passwords are received or stored. | Login success/failure events with username; source IP from the connection (or trusted proxy). MFA/session-fixation state is not in the contract yet. |
| **Software and Data Integrity Failures**<br><small>updates or data changed without verification (not visible in logs)</small> (A08) | **Not from logs** | Update/CI/deserialization integrity is not observable in request logs. (This repo's own model artifact is hash-verified, but that is our file, not the site's.) | CI/update pipeline evidence in Part B. |
| **Security Logging and Monitoring Failures**<br><small>attacks happen with nobody watching (this SIEM covers it)</small> (A09) | **This SIEM** | Ingest health, per-target Connected/LOST/NO_LOG_SOURCE, lag + clock-skew warning, dropped/parse counters, append-only audit log. A target that sends nothing says so honestly. | The site must actually send complete logs; gaps before the connector are invisible — that is the Part B ground-truth check. |
| **Server-Side Request Forgery (SSRF)**<br><small>server was tricked into calling internal addresses</small> (A10) | **Detected** | Parameter values pointing at internal/metadata destinations (localhost, RFC1918, link-local, `169.254.169.254`, `metadata.google.internal`, `*.internal`) or dangerous schemes (`gopher://`, `file://`, `dict://`, …), classified transiently, value never stored. | URL-ish parameter values (transient). SSRF via DNS rebinding or redirect chains needs egress logs in Part B. |
| **Denial of Service (DDoS)**<br><small>flooding the site so real users cannot reach it</small> (not OWASP) | **Detected** | Rolling 60 s window: target ≥300 HTTP events/min **or** one IP ≥200/min → "Possible volumetric flood", classified single-source (top IP ≥50%) vs distributed (≥20 IPs, top <50%) vs volumetric; deduped per 10-min bucket. Error flood: ≥50/min with ≥30 5xx and ≥50% 5xx ratio. Reasons carry peak rate, top talkers, status mix. | HTTP request events with status; real source IPs need a trusted-proxy setup in Part B, otherwise all traffic appears to come from the connector. Network-layer (L3/L4) floods that never reach the app are invisible here. Note: 15 failed logins in a row is brute force (A07), not DDoS — flood detection needs `http_request` volume at the thresholds above. Passwords are never sent or logged, so a SQLi payload typed into the password field cannot and should not be classified; web patterns are classified transiently from `http_request` path/query values (e.g. username/search), which are then dropped. |

## Thresholds (exact, env-overridable)

| Rule | Threshold | Window | Env var |
|---|---|---|---|
| Low-confidence pattern burst | 5 | 10 min | `SIEM_LOW_PATTERN_BURST` |
| Scanner sensitive paths | 8 | 10 min | `SIEM_SCANNER_SENSITIVE` |
| Scanner 404 burst | 20 | 10 min | `SIEM_SCANNER_404` |
| Admin probing | 5× 403 on `/admin*` | 10 min | `SIEM_ADMIN_PROBE_403` |
| IDOR enumeration | 10 distinct objects + 5 denied | 10 min | `SIEM_IDOR_DISTINCT`, `SIEM_IDOR_DENIED_MIN` |
| Credential stuffing | 20 fails, 10 users, 1 IP | 10 min | `SIEM_STUFFING_TOTAL`, `SIEM_STUFFING_USERS` |
| Password spraying | 10 users, ≤2 fails each, 1 IP | 30 min | `SIEM_SPRAY_USERS`, `SIEM_SPRAY_MAX_PER_USER` |
| Volumetric flood (target) | 300 HTTP events/min | 60 s rolling | `SIEM_FLOOD_TARGET_PER_MIN` |
| Volumetric flood (per IP) | 200/min | 60 s rolling | `SIEM_FLOOD_IP_PER_MIN` |
| Distributed classification | ≥20 IPs, top <50% | 60 s | `SIEM_FLOOD_DISTINCT_IPS` |
| Error flood | ≥50/min, ≥30 5xx, ≥50% 5xx | 60 s rolling | `SIEM_ERROR_FLOOD_MIN`, `SIEM_ERROR_FLOOD_5XX_MIN` |

High-confidence injection/traversal/SSRF patterns fire on a **single**
request. Every incident carries OWASP `category`, MITRE technique(s),
risk score, reasons with the exact counts/thresholds, and linked
evidence events. Incidents are filterable by category
(`/incidents?category=A03`, `?category=DDoS`); events by web pattern
(`/events?web_category=sqli`).

## False-positive posture

Benign negatives are unit-tested (normal search, apostrophe names,
encoded benign text, internal redirect targets, external feed URLs).
Ambiguous signals (SQL keywords in prose, HTML tags, external redirect
targets, sensitive paths) are low confidence and only become incidents
as bursts. A pattern match proves a *request looked like an attack*,
not that it succeeded — response status and follow-on events in the
timeline are the analyst's evidence.

## Try it (synthetic only)

```bash
SIEM_API_KEY=<from-secret-manager> .venv/bin/python scripts/mock_owasp_sender.py
SIEM_API_KEY=<from-secret-manager> .venv/bin/python scripts/mock_owasp_sender.py --flood 320
```

Tests: `tests/test_owasp_ddos.py` (classifier per category + benign
negatives, raw-value non-storage, migration, bursts, stuffing/spraying,
single-source + distributed flood, error flood, normal-traffic
negative, panel + category filter).
