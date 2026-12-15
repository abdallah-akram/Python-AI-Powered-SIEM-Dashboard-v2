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
- `LAB_MODE` is for the university demo only. Keep it OFF in production.
- Back up the SQLite database file (`SIEM_DB_PATH`) with the app stopped or
  via SQLite's online backup; test restores on a copy. Set a retention
  policy for events/incidents appropriate to the data you collect, and
  collect the minimum personal data needed.
