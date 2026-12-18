# Notifications + escalation

Channels send a **short summary + link** when an incident is created,
its severity escalates, or a critical/high incident stays
unacknowledged past its response target (ack SLA). Messages carry
severity, target name, incident title, risk, MITRE label, a short
English line and a deep link — never evidence, usernames,
email addresses, IPs or secrets. Nothing is blocked automatically;
a notification asks an analyst to look.


## Channel kinds

| Kind | What you provide | Notes |
|---|---|---|
| `telegram` | Bot token + chat id | Sent via the Bot API `sendMessage` to the fixed Bot API host only; text capped at 4096 chars; at most 1 message/second per chat. |
| `webhook` | https URL + optional signing secret | Generic JSON POST with a `text` field (compatible with common chat webhook receivers) plus structured fields. With a signing secret, an `X-Signature-256: sha256=<hmac>` header signs the exact body. |
| `email` | SMTP host/port, optional username/password, From, recipients | TLS required (STARTTLS or implicit). The host must be public: private/loopback/link-local/reserved addresses and internal hostnames are refused (SSRF guard, same as webhooks). A deliberate internal relay must be named exactly in `SIEM_SMTP_ALLOWED_HOSTS` (default empty); only an allowlisted host may resolve privately or use plaintext. |

Each channel also has:

- **Scope** — one target (receives only that target) or global
  (every target; Admin-managed, visible to Admins only).
- **Minimum severity** — low/medium/high/critical. Low-severity
  incidents are never sent one by one; they aggregate into an
  hourly digest per channel.
- **Quiet hours** — e.g. `22:00-07:00` in `SIEM_NOTIFY_TIMEZONE`.
  Below-critical sends wait until the window ends; critical always
  goes through.
- **Escalation only (secondary)** — contacted only when an incident
  stays unacknowledged past its ack SLA, together with a re-notify
  to the primary channels. Acknowledgement = any triage disposition
  leaving `OPEN`. Repeats once per SLA interval until acknowledged.

Analysts manage channels for targets assigned to them (creator or
Admin can test/toggle/delete; other users assigned to the same
target can see the channel, masked). Viewers are read-only.

## Setup

1. **Encryption key (required before saving any channel).** Channel
   secrets (bot token, webhook URL, SMTP password) are stored only
   as Fernet ciphertext under `SIEM_ENCRYPTION_KEY`. Without it the
   dashboard refuses to save a channel. Generate and set it:

   ```bash
   python -m siem_dashboard.cli notify-keygen
   # set the printed value as SIEM_ENCRYPTION_KEY in the server
   # environment (never in the repo), then restart
   ```

   Keep it stable: rotating it makes existing channel secrets
   undecryptable (channels stay listed, masked, and deliveries fail
   visibly in the log until the channels are recreated). Losing it
   means recreating channels; incidents and ingest are unaffected.

2. **Deep links.** Set `SIEM_PUBLIC_URL` (e.g.
   `https://siem.example.com`) or `SIEM_DOMAIN` (links become
   `https://$SIEM_DOMAIN/incidents/<id>`). With neither set,
   messages carry the relative path only.

3. **Add a channel** on the Notifications page and use **Test
   send**. The delivery log on the same page shows every attempt
   and failure reason.

### Creating a bot (telegram kind)

1. In the chat app, open the official bot-creation account and
   send `/newbot`.
2. Choose a display name, then a unique username ending in `bot`.
3. Copy the token it gives you (digits, a colon, then a secret
   part) into the channel form. Treat it as a password.
4. Start a chat with your new bot (or add it to the group/channel
   that should receive alerts and make it an admin there), send it
   any message, then read the numeric chat id from the Bot API
   `getUpdates` response for that chat, or use the channel's
   `@name` for a public channel.
5. Save the channel and press **Test send**.

## Delivery mechanics

- **Transactional outbox.** The notification row is written in the
  same database transaction as the incident, so a crash cannot
  lose or invent a notification. Ingest never waits for delivery
  and a broken channel never blocks ingest (still 202); failures
  appear in the delivery log.
- **Worker.** One background thread per process, guarded by a
  database lease with expiry, so a second server worker cannot
  double-send. It also runs the ack-SLA check. Disable with
  `SIEM_NOTIFY_WORKER=0` (then run
  `python -m siem_dashboard.cli notify-run-once` from cron), or
  call `notify.process_outbox_once()` / `notify.run_once()` /
  `notify.drain()` from code. Delivery is at-least-once: a crash
  between send and bookkeeping can repeat one message.
- **Retries.** Exponential backoff from
  `SIEM_NOTIFY_BACKOFF_BASE_SECONDS` (default 30, doubling, capped
  by `SIEM_NOTIFY_BACKOFF_CAP_SECONDS`, default 3600), up to
  `SIEM_NOTIFY_MAX_ATTEMPTS` (default 6), then the row is `dead`
  and stays visible with its last error.
- **Dedup + rate caps.** One row per incident + severity + event
  kind + channel. Global (`SIEM_NOTIFY_GLOBAL_PER_MIN`, default 60)
  and per-channel (`SIEM_NOTIFY_CHANNEL_PER_MIN`, default 20) caps
  defer sends instead of dropping them.

## SSRF guard (webhook and SMTP)

Webhook URLs must be https, carry no embedded credentials, and
resolve only to public addresses. The check runs again at send
time against the exact addresses dialled (pinned-IP connect, TLS
verified against the original host name), and every redirect hop
is re-validated, so DNS rebinding or a redirect cannot steer a
send at a private/loopback/link-local address. A test-only
override (`SIEM_NOTIFY_ALLOW_PRIVATE=1`) permits an http loopback
endpoint for local fake-server tests; it is honoured only when the
app runs with TESTING enabled, applies only to the configured
endpoint (never to redirect targets), and cannot be enabled in
production.

SMTP destinations get the same treatment (v4 Phase 5, a
deliberate change from the old private-relay allowance): the
host must not be a private/loopback/link-local/reserved address,
`localhost`, a single-label name or an internal suffix
(`.local`, `.internal`, `.lan`, `.home`, `.corp`, `.intranet`);
at send time every resolved IPv4/IPv6 address must be global
and the validated address is dialled directly with TLS SNI/cert
verification against the host name. TLS (STARTTLS or implicit)
is required; a server not offering STARTTLS fails instead of
falling back to plaintext. Channels saved before this guard are
re-validated at send time. The one exception is a deliberate
internal relay named exactly in `SIEM_SMTP_ALLOWED_HOSTS`
(comma-separated, default empty): an allowlisted host may
resolve privately and may use plaintext. Treat that list as an
SSRF exception and keep it empty unless you operate the relay.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SIEM_ENCRYPTION_KEY` | — | Fernet key encrypting channel secrets. Required only when channels are used. |
| `SIEM_ENCRYPTION_KEY_PREVIOUS` | — | Comma-separated retired keys, decrypt-only, for key rotation. |
| `SIEM_SMTP_ALLOWED_HOSTS` | empty | Exact SMTP hosts allowed to be internal/plaintext (deliberate relay exception). |
| `SIEM_PUBLIC_URL` | — | Public base URL for deep links. |
| `SIEM_DOMAIN` | — | Public hostname; links use `https://$SIEM_DOMAIN` when `SIEM_PUBLIC_URL` is unset. |
| `SIEM_NOTIFY_WORKER` | `1` | Run the delivery worker thread in the app process. |
| `SIEM_NOTIFY_MAX_ATTEMPTS` | `6` | Delivery attempts before a row is dead. |
| `SIEM_NOTIFY_BACKOFF_BASE_SECONDS` | `30` | First retry delay; doubles per attempt. |
| `SIEM_NOTIFY_BACKOFF_CAP_SECONDS` | `3600` | Maximum retry delay. |
| `SIEM_NOTIFY_GLOBAL_PER_MIN` | `60` | Global send cap per minute. |
| `SIEM_NOTIFY_CHANNEL_PER_MIN` | `20` | Per-channel send cap per minute. |
| `SIEM_NOTIFY_ACK_SLA_CRITICAL_MINUTES` | `15` | Unacknowledged-critical escalation interval. |
| `SIEM_NOTIFY_ACK_SLA_HIGH_MINUTES` | `60` | Unacknowledged-high escalation interval. |
| `SIEM_NOTIFY_DIGEST_WINDOW_SECONDS` | `3600` | Low-severity digest window. |
| `SIEM_NOTIFY_POLL_SECONDS` | `5` | Worker poll interval. |
| `SIEM_NOTIFY_TIMEOUT_SECONDS` | `10` | Per-send network timeout. |
| `SIEM_NOTIFY_TIMEZONE` | `UTC` | Timezone quiet hours are read in. |
