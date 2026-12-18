# Security notes — Dashboard v2 (current release: v4, schema v14)

- Monitor only websites you own or have written authorization to monitor.
- The dashboard requires login for everything except API-key ingest and a
  data-free `/health`. Default bind is `127.0.0.1`; exposing it beyond
  localhost requires HTTPS, a firewall, and a strong
  `SIEM_SECRET_KEY` from the environment. The session cookie is
  Secure automatically when `SIEM_DOMAIN` or an https
  `SIEM_PUBLIC_URL` is set (`SIEM_COOKIE_SECURE=0` is the explicit
  plain-http dev override, `=1` forces it on). HSTS is sent in
  that production shape; authenticated pages are `no-store`.
- API keys are shown once and stored as salted hashes. Rotate a key if it
  may have leaked; revoke targets you no longer monitor. Keys never belong
  in browser JavaScript, Git, or chat.
- Ingest payloads are untrusted: target identity comes from the key.
  The actor `source_ip` is reported by the HMAC-authenticated
  connector and accepted only after IPv4/IPv6 validation (missing
  or invalid values fall back to the connection address); the
  ingest connection address is always kept separately as
  `ingest_ip`, and `X-Forwarded-For` on that connection is
  honoured only from `SIEM_TRUSTED_PROXIES`. Secrets are redacted
  before storage, and raw SQL literals are never stored.
  Credential failures share one error message so key probing
  cannot distinguish unknown/revoked keys, wrong secrets and bad
  signatures.
- Log text is untrusted telemetry, never instructions to any explainer;
  incident severity is derived from facts (severity floor).
- The system never blocks, locks out, or responds automatically.
  Resolving/closing an incident with a classification (False
  Positive / Benign True Positive / Confirmed Security Incident)
  and explanation documents a human decision; lifecycle transitions
  are optimistic-locked against stale forms.
- First run: with zero users the dashboard redirects to one-time
  `/setup` to create the first Admin. There is no default account or
  password in the repo. Complete setup immediately over HTTPS or an SSH
  tunnel; setup returns 404 forever after the first user exists.
  Username/password changes require the current password and sign out
  other sessions. Admins manage users at `/users`.
- No Flask lab/demo site exists in this repo and production never uses
  the Flask development server (gunicorn in Docker, waitress locally).
  `LAB_MODE` is a dashboard-only university mode. Keep it OFF in
  production. Synthetic `mock_*.py` senders are excluded from Docker.
- Back up the SQLite database file (`SIEM_DB_PATH`) with the app stopped or
  via SQLite's online backup; test restores on a copy. Retention
  defaults **off** deliberately: silently deleting history on
  upgrade would destroy forensic evidence, so set
  `SIEM_RETENTION_DAYS` (or per-class overrides) explicitly for
  the data you collect, and collect the minimum personal data
  needed. Audit rows are never deleted by retention.
- MFA is required for Admins by default once
  `SIEM_ENCRYPTION_KEY` is set (forced enrolment after password
  success, never a lockout). **Warning — read this before
  relying on MFA:** without `SIEM_ENCRYPTION_KEY` the
  requirement is **not enforced at all** (enrolment is
  impossible without the key, so the app deliberately does not
  lock out the only Admin); startup logs a loud warning, but
  until the key is set and the app restarted, login is
  password-only even though `SIEM_REQUIRE_MFA` says otherwise.
  Setting the key is therefore part of go-live, not an optional
  extra. An unrecognised `SIEM_REQUIRE_MFA` value is a
  startup/config error (fail closed) — it never silently turns
  the requirement off; use `off` to disable deliberately.
  Rotate the encryption
  key with `SIEM_ENCRYPTION_KEY_PREVIOUS` holding retired keys
  (decrypt-only) until every secret is re-saved.
- Outbound notification destinations are SSRF-guarded: webhook,
  chat and SMTP hosts must resolve only to public addresses and
  are dialled by pinned IP with TLS verification against the
  host name. SMTP TLS is required. The only exception is an
  exact host named in `SIEM_SMTP_ALLOWED_HOSTS` for a deliberate
  internal relay.
- AI model artifacts are HMAC-SHA256 signed (key derived from
  `SIEM_SECRET_KEY`, else `SIEM_ENCRYPTION_KEY`); unsigned legacy
  artifacts are refused when a signing key is configured. The
  artifact still contains a pickle, so data-directory write access
  is code execution. Keep `SIEM_SECRET_KEY` unchanged across
  redeploys, and attach the persistent volume at `/data` before
  redeploying or the deployment starts empty.
- Off-box backup upload requires an https endpoint and an encrypted
  backup; plaintext/http is refused unless explicitly waived
  (`SIEM_BACKUP_ALLOW_HTTP=1` /
  `SIEM_BACKUP_ALLOW_PLAINTEXT_OFFBOX=1`). Voluntary MFA enrolment
  requires the current password.
