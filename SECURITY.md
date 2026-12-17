# Security notes — Dashboard v2

- Monitor only websites you own or have written authorization to monitor.
- The dashboard requires login for everything except API-key ingest and a
  data-free `/health`. Default bind is `127.0.0.1`; exposing it beyond
  localhost requires HTTPS, a firewall, `SIEM_COOKIE_SECURE=1`, and a strong
  `SIEM_SECRET_KEY` from the environment.
- API keys are shown once and stored as salted hashes. Rotate a key if it
  may have leaked; revoke targets you no longer monitor. Keys never belong
  in browser JavaScript, Git, or chat.
- Ingest payloads are untrusted: target identity comes from the key,
  source IP from the connection (trusted proxies only), secrets are
  redacted before storage, and raw SQL literals are never stored.
- Log text is untrusted telemetry, never instructions to any explainer;
  incident severity is derived from facts (severity floor).
- The system never blocks, locks out, or responds automatically. Triage
  `CONTAINED` documents a human action.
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
  via SQLite's online backup; test restores on a copy. Set a retention
  policy for events/incidents appropriate to the data you collect, and
  collect the minimum personal data needed.
