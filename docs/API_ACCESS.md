# Dashboard API access

The dashboard already has API access. A site or connector sends events
with its own key, and the dashboard verifies the signature before
accepting any event.

## Routes that actually exist

| Route | Method | Access | Purpose |
|---|---|---|---|
| `/api/v2/ingest` | POST | API key + HMAC signature | Receive one event |
| `/health` | GET | public, minimal data | Liveness check; returns only `{"status":"ok"}` |
| `/api/stats` | GET | dashboard sign-in | Overview statistics; accepts `?window=15m|1h|24h|all` |
| `/api/health/detail` | GET | dashboard sign-in | Counters, target state and LAB_MODE |
| `/api/stream` | GET | dashboard sign-in | Live SSE stream of new events/incidents |

The statistics, health and stream routes are for the signed-in browser,
not for an API key. The only route a monitored site uses is
`/api/v2/ingest`. This contract is unchanged by the v4 UI work.

## Creating a key

1. An Admin signs in and opens Targets.
2. Create a target named for the site or service.
3. The key is shown once, in `keyid.secret` form, and stored hashed, so
   it cannot be recovered afterwards.
4. Put the key in the connector's secret manager or `SIEM_API_KEY`
   environment variable. Never in chat, Git, or code.
5. If it is lost or suspected: Rotate on the same page issues a new key
   and revokes the old one immediately; Revoke removes access entirely.

## Sending an event

Three headers are required:

- `X-API-Key`: the full `keyid.secret` key
- `X-Timestamp`: send time in Unix seconds, within 5 minutes of server time
- `X-Signature`: HMAC-SHA256 keyed with the full key over
  `timestamp + "." + body`, hex encoded

The JSON body contains at least:

- `event_id`: unique per event, up to 128 characters. Re-sending the same
  id returns `duplicate` and is not stored twice.
- `event_type`: a known type such as `login_success`, `login_failed`,
  `http_request`, or a service event type.
- Optional: `timestamp`, `username`, `outcome`, `http_status`, and the
  documented web/service fields.
- Optional: `source_ip` — the real IP of the user who caused the event
  (for example who signed in), as the connector saw it at the sign-in
  point from a trusted proxy header (`cf-connecting-ip` or
  `x-forwarded-for`). Because the connector is authenticated by key and
  signature, the dashboard accepts this value after validating it as an
  IPv4/IPv6 address and records it as the actor address, keeping the
  ingest connection address separately in `ingest_ip` for audit. If the
  value is missing or invalid, it falls back to the connection address.
  Passwords are never sent.

Limits: the whole body is at most 64KB; the per-key rate limit defaults
to 1,000 events/minute and is adjustable with
`SIEM_INGEST_RATE_PER_MIN`. Any `target_id` inside the body is always
ignored; the target comes only from the authenticated key.

## Python example

Use the ready-made `scripts/api_client.py`; it reads `SIEM_BASE_URL` and
`SIEM_API_KEY` from the environment only:

```bash
export SIEM_BASE_URL="https://siem.example.com"
export SIEM_API_KEY="keyid.secret"
python scripts/api_client.py
```

Or from connector code:

```python
from api_client import send_event
result = send_event({"event_id": "evt-123", "event_type": "login_failed",
                     "username": "test_user", "outcome": "failed"})
```

## curl example

The signature must be computed over the exact body bytes, so generate it
with a small script. Signature example:

```bash
BODY='{"event_id":"evt-123","event_type":"login_failed","username":"test_user"}'
TS=$(date +%s)
SIG=$(printf '%s.%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac "$SIEM_API_KEY" | awk '{print $2}')
curl -X POST "$SIEM_BASE_URL/api/v2/ingest" \
  -H "X-API-Key: $SIEM_API_KEY" -H "X-Timestamp: $TS" \
  -H "X-Signature: $SIG" -H "Content-Type: application/json" -d "$BODY"
```

## Login events and web attacks: what the connector must send

- For every login attempt send `login_success` or `login_failed` with
  `username`, `outcome`, `http_status` and `path` (for example
  `/api/auth/token`). **The password is never sent or stored** — not in
  the event, not in `query_params`, not in any field. A SQL-injection
  string typed into a password field therefore **is not classified and
  must not be**; the dashboard never receives passwords at all.
- For web patterns (SQL injection, XSS, etc.) to be classified, the
  connector must send an `http_request` event with `http_method`,
  `path`, and `query_params` containing non-secret values only (such as
  a username or search term). Those values are inspected in memory for
  classification and then discarded: what is stored is only the
  parameter name, category, pattern name and a request fingerprint, never
  the raw value.
- Example login-request event (no password):

```json
{"event_id": "evt-login-123", "event_type": "http_request",
 "http_method": "POST", "path": "/api/auth/token",
 "query_params": {"username": "test_user"},
 "username": "test_user", "http_status": 401, "outcome": "failed"}
```

- **Brute force (password guessing):** 5 or more `login_failed` events
  for the same user (or the same address when there is no user) on the
  same target within a rolling 10 minutes create one merged incident,
  even if a successful login came before. Fifteen wrong logins in a row
  are a Brute force incident.
- **That is not DDoS:** flood/DDoS thresholds are 300 HTTP events/minute
  on a target or 200/minute from one address, and those events must be
  `http_request`. Failed logins alone are classified as password
  guessing, not flooding.

## Responses and errors

| Code | Meaning |
|---|---|
| 202 | Event accepted; the response carries the event id and any incidents created |
| 200 | `duplicate`: this `event_id` already arrived; nothing is stored twice |
| 400 | Timestamp outside the 5-minute window, invalid JSON, missing/unknown `event_id`/`event_type`, or a field over its limit |
| 401 | Missing, malformed, revoked or invalid key, or a bad signature. Dashboard routes also return 401 when not signed in |
| 403 | The user's role may not do this, e.g. a Viewer exporting or a non-Admin opening key management |
| 409 | Lab mode only: evaluation with no model or a corrupt model. Not from ingest |
| 413 | Body larger than 64KB |
| 429 | Per-key rate limit exceeded, or too many login attempts |

## Fixed security rules

- In production, send over HTTPS only, through the domain and Caddy proxy.
- Never publish port 5000 to the internet; bind to 127.0.0.1 only.
- `LAB_MODE=0` for any real run.
- The key lives in a secret manager or environment variables, never in
  chat or Git.
- Never send passwords, keys, GraphQL variables, raw SQL, card data, or
  audio content.
- Rotate the key regularly; revoke it immediately if suspected.

## Real website connector

Use `scripts/website_connector.py` as the model in or beside the site
backend: a durable on-disk queue, stable `event_id` for safe retries,
exponential-backoff retry, dead-letter handling for permanent 4xx
errors, and `connector_heartbeat` pulses so target state shows
Connected/LOST honestly. Set `SIEM_BASE_URL`, `SIEM_API_KEY` and
`SIEM_CONNECTOR_SPOOL` in the environment/secret manager only. One-shot
test: `python scripts/website_connector.py` must print queued=0.

## Usage and cost fields (optional, Phase 10)

Service events (`tts`/`stt` and others) may carry three optional fields
for cost-abuse (Denial of Wallet) detection:

- `usage_units`: the consumption number (for example characters or seconds).
- `usage_unit_kind`: one of `chars`, `audio_seconds`, `gpu_seconds`, `requests`.
- `cost_estimate`: the sender's own cost estimate in its billing unit.
  The dashboard does not price usage itself, so the daily budget set on
  the asset must use the same unit.

Numbers and kind only: **never send the text, audio, or paid content**.
Invalid or negative values are ignored, not rejected, so older connectors
keep working unchanged. Example:

```json
{"event_id": "usage-123", "event_type": "tts_usage",
 "service": "tts", "username": "alice",
 "usage_units": 42000, "usage_unit_kind": "chars",
 "cost_estimate": 1.68}
```

## Honeytokens (web bait)

An Admin defines fake paths and keys that have no legitimate use. For the
bait to work the connector must send:

- `path` on every `http_request` event (request path without secret query
  values), or
- `honeytoken_key` when a fake key is presented, or a
  `honeytoken_access` event carrying the fake path/key.

The fake key is fingerprinted (SHA-256) at ingest and never stored in
plain text. Touching the bait raises an immediate critical P1 incident;
nothing is blocked automatically.
