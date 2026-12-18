# Operations: backups, retention, status, shutdown (v3 Phase 9)

Everything stateful lives under one data directory (`/data` in
Docker): database, `models/`, `backups/`, `geoip/`, and optionally
`archive/`. Attach a persistent volume there before redeploying —
without it every redeploy starts empty. Restore drill: see below.

## Scheduled backups

- **On by default** (`SIEM_BACKUP_ENABLED=1`): one backup per day
  at `SIEM_BACKUP_HOUR` (default `3`, **server local time**; file
  names are UTC stamps). If the app starts after that hour and no
  backup ran today, it catches up immediately. Set
  `SIEM_BACKUP_ENABLED=0` to opt out (manual `cli backup` still
  works).
- Backups use SQLite's online backup API — never a file copy of a
  live database — and land in `<data dir>/backups/` as
  `siem-auto-<UTC stamp>.db` plus a `.meta.json` sidecar (table
  row counts, schema version, sha256 of the file).
- **Rotation:** newest backup of each of the last 7 backup days
  (`SIEM_BACKUP_DAILY_KEEP`) plus newest of each of the last 4
  ISO weeks (`SIEM_BACKUP_WEEKLY_KEEP`). Rotation only touches
  `siem-auto-*` files: manual backups, `pre-migration-*` (kept 5
  by the migration mechanism) and `pre-restore-*` safety copies
  are never rotated, and the last remaining scheduled backup is
  never deleted.
- A failed scheduled backup sends a deduped ops notification
  (one per day per channel) and is audited; previous backups are
  untouched.
- The scheduler is lease-guarded (`ops_scheduler` row in
  `worker_leases`): with 2 server workers only one runs the jobs,
  the other idles. `SIEM_OPS_SCHEDULER=0` disables the thread;
  `cli ops-run-once` runs one pass from cron instead.

### Optional backup encryption

Set `SIEM_BACKUP_ENCRYPTION_KEY` to a Fernet key (generate with
`python -m siem_dashboard.cli notify-keygen`). Backups become
`siem-auto-<stamp>.db.enc`; `restore` and `verify-backup` decrypt
with the same variable. Use a **separate** key from
`SIEM_ENCRYPTION_KEY` and store it outside the server: whoever
holds the backup file plus this key holds the whole database
(users, targets, events). Losing the key makes encrypted backups
unreadable — there is no recovery. Encryption loads the whole
backup into memory (Fernet has no streaming mode), so very large
databases need matching RAM headroom.

### Optional off-box upload (S3-compatible object storage)

Set all of `SIEM_BACKUP_S3_BUCKET`, `SIEM_BACKUP_S3_ACCESS_KEY`,
`SIEM_BACKUP_S3_SECRET_KEY` (plus `SIEM_BACKUP_S3_ENDPOINT` for a
non-default endpoint, optional `SIEM_BACKUP_S3_REGION` /
`SIEM_BACKUP_S3_PREFIX`, default `siem`). Each backup and its
sidecar are uploaded after the local copy succeeds; an upload
failure alerts but never undoes the local backup.

- The client library (`boto3`) is pinned in
  `requirements.txt` and shipped in the image, imported only
  when an upload runs. Startup and local backups never require
  it, and a configured upload cannot fail for a missing
  library.
- Use a **separate least-privilege identity** for backups: write
  (put) access to the backup prefix of one bucket only — not the
  application's other credentials, no delete permission if the
  storage supports that split.
- Enable **bucket versioning** on the storage side so a bad or
  malicious upload cannot destroy the previous good copy, and
  apply a lifecycle rule there mirroring the local rotation.
- Credentials live in the environment only; they are never stored
  in the database, logged, or shown on the Status page (only
  configured / not-configured).
- **Fail-closed guards (pre-push audit):** a configured endpoint
  must be `https://` — an `http://` endpoint is refused unless
  `SIEM_BACKUP_ALLOW_HTTP=1` is set deliberately (for example a
  loopback-only storage proxy). The backup must also be encrypted
  (`SIEM_BACKUP_ENCRYPTION_KEY` set) — uploading a plaintext
  database backup off-box is refused unless
  `SIEM_BACKUP_ALLOW_PLAINTEXT_OFFBOX=1` is set deliberately, in
  which case the bucket holds the whole database in plaintext
  and must be protected accordingly. A refused upload alerts
  like any other off-box failure; the local backup still stands.

## Verify backups (restore drill)

```bash
python -m siem_dashboard.cli verify-backup <data dir>/backups/siem-auto-<stamp>.db
# encrypted: SIEM_BACKUP_ENCRYPTION_KEY=... python -m siem_dashboard.cli verify-backup <file>.db.enc
```

Decrypts if needed, restores into a temporary directory, runs
`PRAGMA integrity_check`, and compares table row counts against
the metadata sidecar. Success records the last-verified time
(Status page + audit). If no restore has been verified in
`SIEM_BACKUP_VERIFY_MAX_AGE_DAYS` (default 35), a deduped ops
notification reminds weekly. Run the drill after enabling
encryption/off-box upload and then monthly; also test one real
`restore` into a scratch data directory before you need it.

Restore itself is unchanged: stop the app,
`cli restore --from <file>` (add `--overwrite` to replace a
database holding data; a safety copy is taken first). Encrypted
files are decrypted automatically with the env key.

## Status: `/health`, `/status`, `/api/v2/status`

- `GET /health` is public and minimal: `{"status": "ok"}` or
  `{"status": "degraded"}` (503 while shutting down or if the
  database does not answer). No paths, counts or versions.
- `GET /status` (page) and `GET /api/v2/status` (JSON) are
  **Admin-only** (global ops data) and audited: database
  path/writable/schema version (`PRAGMA user_version`, currently
  14)/WAL size, disk usage % (warning `SIEM_DISK_WARN_PCT` 70,
  critical `SIEM_DISK_CRIT_PCT` 85 — crossing either sends a
  deduped daily ops notification), last backup age, last
  verified restore, outbox depth + oldest pending, geo database
  age, model state, scheduler/notification lease owners and
  worker states, retention config, and detection-queue depth
  (`detection_queue` pending/failed/done + oldest pending; a
  failed row degrades the status because that event was accepted
  but never detected on). A lease-guarded background drain
  retries pending detections every
  `SIEM_DETECTION_DRAIN_SECONDS` (default 30) even when no new
  events arrive. There is deliberately **no ingest
  backpressure/429** when the queue grows: durably accepting and
  queueing telemetry is safer than refusing it; watch the depth
  here instead. Do not poll the API every
  minute: each view writes an audit row, and audit rows are
  never deleted.

## Graceful shutdown

On SIGTERM (serving path only, never in tests) the app stops
accepting new work (503 except `/health`), drains the
notification outbox for up to `SIEM_SHUTDOWN_DRAIN_SECONDS`
(default 10), releases its scheduler lease, checkpoints the WAL
and audits the shutdown, then exits with normal signal
semantics. Delivery is at-least-once, so a drain cut short loses
nothing. The Docker image sets gunicorn `--graceful-timeout 30`
so the handler can finish; keep any platform stop timeout above
the drain setting.

## Retention

Retention defaults **off** (`SIEM_RETENTION_DAYS` unset = keep
everything). That is deliberate: turning deletion on by default
in an upgrade would silently destroy forensic history the
operator never agreed to drop. Set a policy explicitly; when
set, the scheduler runs retention daily (after the backup, so today's
backup still contains what retention removes);
`cli retention-run` runs it manually; the older
`cli purge --retention-days N` keeps working unchanged.

- Per-data-class days: `SIEM_RETENTION_EVENTS_DAYS`,
  `_INCIDENTS_DAYS`, `_RULE_HITS_DAYS`, `_RISK_EVENTS_DAYS`,
  `_NOTIFICATION_LOG_DAYS`; unset classes inherit
  `SIEM_RETENTION_DAYS`; `0` keeps a class forever. **Note:**
  with `SIEM_RETENTION_DAYS` set, retention is now automatic
  daily instead of manual-only.
- Expired IP enrichment/reputation/allowlist rows always go
  (their TTL is their purpose); `SIEM_RETENTION_IP_CACHE_DAYS`
  optionally caps unexpired cache rows too.
- **Audit rows are never deleted.** Incidents carrying case
  notes are retained (append-only evidence).
- Deletes run in bounded batches (`SIEM_RETENTION_BATCH_SIZE`,
  default 500), each its own short transaction, so ingest is
  never locked behind one long delete.
- With `SIEM_ARCHIVE_DIR` set (e.g. `/data/archive`), rows are
  exported to `retention-<class>-<stamp>.jsonl.gz` before
  deletion; if the archive cannot be written, retention aborts
  before deleting anything. Archives contain the same data as
  the database — protect and rotate them like backups; the app
  does not delete archive files.

## Configuration summary

| Variable | Default | Meaning |
|---|---|---|
| `SIEM_BACKUP_ENABLED` | `1` | Daily scheduled backup |
| `SIEM_BACKUP_HOUR` | `3` | Hour, server local time |
| `SIEM_BACKUP_DIR` | `<data>/backups` | Backup directory |
| `SIEM_BACKUP_DAILY_KEEP` / `_WEEKLY_KEEP` | `7` / `4` | Rotation |
| `SIEM_BACKUP_ENCRYPTION_KEY` | unset | Fernet key for `.db.enc` backups |
| `SIEM_BACKUP_S3_*` | unset | Off-box upload (see above) |
| `SIEM_BACKUP_ALLOW_HTTP` / `SIEM_BACKUP_ALLOW_PLAINTEXT_OFFBOX` | unset (refuse) | Explicit waivers for the off-box https/encryption guards |
| `SIEM_DETECTION_DRAIN_SECONDS` | `30` | Background detection-queue drain interval |
| `SIEM_BACKUP_VERIFY_MAX_AGE_DAYS` | `35` | Verify-drill reminder |
| `SIEM_OPS_SCHEDULER` | `1` | Scheduler thread |
| `SIEM_OPS_POLL_SECONDS` | `60` | Scheduler tick |
| `SIEM_SHUTDOWN_DRAIN_SECONDS` | `10` | Outbox drain on SIGTERM |
| `SIEM_DISK_WARN_PCT` / `_CRIT_PCT` | `70` / `85` | Disk alerts |
| `SIEM_RETENTION_*_DAYS` | inherit / `0` | Per-class retention |
| `SIEM_RETENTION_BATCH_SIZE` | `500` | Delete batch size |
| `SIEM_ARCHIVE_DIR` | unset | JSONL.gz archive export |
