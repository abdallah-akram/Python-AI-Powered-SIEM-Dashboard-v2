"""CLI: users, retention purge, backup/restore. No default passwords.

The database location follows the same resolution as the app
(SIEM_DB_PATH, else SIEM_DATA_DIR, else ./data; see db.resolve_paths),
so these commands operate on the live database without extra flags:

  SIEM_NEW_USER_PASSWORD='...' python -m siem_dashboard.cli create-user \
      --username alice --role Admin
  python -m siem_dashboard.cli purge --retention-days 90
  python -m siem_dashboard.cli backup
      # -> <data dir>/backups/siem-<timestamp>.db
  python -m siem_dashboard.cli restore --from <backup file>
      # refuses to overwrite a database with data unless
      # --overwrite is given (stop the app first)
  python -m siem_dashboard.cli train-ai --confirm-baseline
      # production Isolation Forest training from live events
      # (default last 14 days; --window-days / --target-id to scope).
      # --confirm-baseline is mandatory: it confirms the
      # baseline-poisoning warning. Minimums come from
      # SIEM_TRAIN_MIN_EVENTS / SIEM_TRAIN_MIN_SPAN_DAYS.
  python -m siem_dashboard.cli train-statistical --confirm-baseline
      # same guardrails for the statistical baseline detector
  python -m siem_dashboard.cli notify-keygen
      # print a fresh SIEM_ENCRYPTION_KEY (store it as a secret;
      # channel secrets are encrypted with it)
  python -m siem_dashboard.cli notify-run-once
      # ack-SLA escalation check + one outbox delivery pass
      # (the app worker normally does this continuously)
  python -m siem_dashboard.cli geoip-update
      # download fresh local geo/ASN databases (credentials from
      # SIEM_MAXMIND_ACCOUNT_ID / SIEM_MAXMIND_LICENSE_KEY env,
      # never stored) and atomically replace the files under
      # <data dir>/geoip/; old copies are deleted
  python -m siem_dashboard.cli cases-check
      # Phase 7 periodic checks: SLA breach notifications +
      # silence detection/auto-resolve (the app worker runs these
      # on every tick; use this from cron when the worker is off)
  python -m siem_dashboard.cli mfa-reset --username alice
      # BREAK-GLASS (local shell only): remove a user's MFA and
      # sign out their sessions, e.g. the only Admin lost their
      # authenticator + recovery codes. Audited as cli. Anyone
      # with shell access to the data directory could already
      # read the database, so this adds no new trust.
  python -m siem_dashboard.cli verify-backup <backup file>
      # restore drill: decrypt if needed, restore to a temp dir,
      # integrity_check + row-count comparison against the backup
      # metadata sidecar; records the last-verified time shown on
      # the Admin Status page (alert if none in 35 days)
  python -m siem_dashboard.cli retention-run
      # batched per-data-class retention (SIEM_RETENTION_*_DAYS,
      # optional SIEM_ARCHIVE_DIR JSONL.gz export; audit rows are
      # never deleted). The ops scheduler runs this daily.
  python -m siem_dashboard.cli ops-run-once
      # one lease-guarded scheduler pass (due backup/retention/
      # disk+verify checks/case checks) for cron or debugging
  python -m siem_dashboard.cli selftest
      # Phase 10 pipeline self-test: signed synthetic event
      # through the real ingest path (in-process, no loopback),
      # asserting incident + notification outbox row
  python -m siem_dashboard.cli audit-verify
      # verify the tamper-evident audit hash chain + daily
      # checkpoints; reports the first broken link
  python -m siem_dashboard.cli audit-checkpoint
      # store today's audit checkpoint (HMAC-signed when
      # SIEM_AUDIT_CHECKPOINT_KEY is set, else unsigned-hashed)
  python -m siem_dashboard.cli digest-run [--user NAME] [--force]
      # Phase 10 scoped weekly digest to each user's own
      # channels (schedule is off by default; this is the
      # manual/testing entry point)
  python -m siem_dashboard.cli reputation-update
      # refresh configured blocklist / Tor-exit lists
      # (SIEM_REPUTATION_LIST_URLS) into SQLite; daily cadence
      # unless --force
"""
import argparse
import os
import sys
from datetime import datetime, timezone

from . import (cases, db as dbmod, enrich, mfa, notify, ops,
               phase10, scheduler, training)
from .app import create_user
from .ops import backup_db, purge_expired, restore_db


def main(argv=None):
    parser = argparse.ArgumentParser(prog='siem_dashboard.cli')
    sub = parser.add_subparsers(dest='cmd', required=True)
    default_db = dbmod.resolve_paths()[1]
    cu = sub.add_parser('create-user')
    cu.add_argument('--username', required=True)
    cu.add_argument('--role', default='Viewer',
                    choices=['Admin', 'Analyst', 'Viewer'])
    cu.add_argument('--db', default=default_db)
    purge = sub.add_parser('purge')
    purge.add_argument('--db', default=default_db)
    purge.add_argument('--retention-days', type=int,
                       default=int(os.environ.get('SIEM_RETENTION_DAYS',
                                                  '0')))
    backup = sub.add_parser('backup')
    backup.add_argument('--db', default=default_db)
    backup.add_argument(
        '--to', default=None,
        help='destination file (default: <data dir>/backups/'
             'siem-<timestamp>.db)')
    restore = sub.add_parser('restore')
    restore.add_argument('--db', default=default_db)
    restore.add_argument('--from', dest='source', required=True)
    restore.add_argument('--overwrite', action='store_true',
                         help='replace a destination that holds data '
                              '(stop the app first)')
    for name, artifact in (
            ('train-ai', 'ai_isolation_forest.json'),
            ('train-statistical', 'stat_baseline.json')):
        train = sub.add_parser(name)
        train.add_argument('--db', default=default_db)
        train.add_argument('--window-days', type=int,
                           default=training.DEFAULT_WINDOW_DAYS)
        train.add_argument('--target-id', type=int, default=None)
        train.add_argument(
            '--confirm-baseline', action='store_true',
            help='confirm the baseline-poisoning warning: training '
                 'during an attack teaches the model that attack '
                 'traffic is normal')
        train.add_argument(
            '--model-path', default=None,
            help='artifact path (default: <data dir>/models/'
                 + artifact + ')')
    sub.add_parser('notify-keygen')
    notify_run = sub.add_parser('notify-run-once')
    notify_run.add_argument('--db', default=default_db)
    cases_check = sub.add_parser('cases-check')
    cases_check.add_argument('--db', default=default_db)
    geo_update = sub.add_parser('geoip-update')
    geo_update.add_argument('--db', default=default_db)
    rep_update = sub.add_parser('reputation-update')
    rep_update.add_argument('--db', default=default_db)
    mfa_reset = sub.add_parser('mfa-reset')
    mfa_reset.add_argument('--username', required=True)
    mfa_reset.add_argument('--db', default=default_db)
    mfa_reset.add_argument(
        '--confirm', action='store_true',
        help='confirm removing MFA + signing out all sessions '
             'for this user (break-glass, local shell only)')
    verify = sub.add_parser('verify-backup')
    verify.add_argument('source', help='backup file (.db or '
                        '.db.enc) to restore-test')
    verify.add_argument('--db', default=default_db)
    retention = sub.add_parser('retention-run')
    retention.add_argument('--db', default=default_db)
    ops_once = sub.add_parser('ops-run-once')
    ops_once.add_argument('--db', default=default_db)
    ops_once.add_argument('--force-backup', action='store_true')
    ops_once.add_argument('--force-retention', action='store_true')
    selftest_cmd = sub.add_parser('selftest')
    selftest_cmd.add_argument('--db', default=default_db)
    audit_verify = sub.add_parser('audit-verify')
    audit_verify.add_argument('--db', default=default_db)
    audit_cp = sub.add_parser('audit-checkpoint')
    audit_cp.add_argument('--db', default=default_db)
    digest_run = sub.add_parser('digest-run')
    digest_run.add_argument('--db', default=default_db)
    digest_run.add_argument('--user', default=None)
    digest_run.add_argument(
        '--force', action='store_true',
        help='enqueue even if this week was already recorded '
             '(outbox dedup still prevents double-send)')
    rep_update.add_argument('--force', action='store_true',
                            help='refresh even if a list was '
                                 'updated in the last 24 hours')
    args = parser.parse_args(argv)

    try:
        if args.cmd == 'create-user':
            password = os.environ.get('SIEM_NEW_USER_PASSWORD', '')
            if not password:
                print('Set SIEM_NEW_USER_PASSWORD in the environment '
                      'first.', file=sys.stderr)
                return 2
            create_user(args.db, args.username, password, args.role)
            print(f'Created {args.role} user {args.username!r} '
                  f'in {args.db}')
        elif args.cmd == 'purge':
            conn = dbmod.connect(args.db)
            try:
                result = purge_expired(conn, args.retention_days)
                dbmod.audit(conn, 'cli', 'retention_purge', str(result))
                conn.commit()
            finally:
                conn.close()
            print(f'Retention purge: {result}')
        elif args.cmd == 'backup':
            if args.to is not None:
                # Explicit destination: plain backup file exactly
                # there (unchanged pre-Phase-9 behaviour).
                print(f'Backed up {args.db} -> '
                      f'{backup_db(args.db, args.to)}')
            else:
                # Default: metadata sidecar + optional encryption
                # (SIEM_BACKUP_ENCRYPTION_KEY) + optional off-box
                # upload, same code path as scheduled backups.
                cfg = ops.resolve_config({'DB_PATH': args.db})
                result = ops.create_backup(args.db, cfg)
                print(f"Backed up {args.db} -> {result['path']}"
                      + (' (encrypted)' if result['encrypted']
                         else ''))
                if result['offbox_error']:
                    print('Warning: local backup ok but off-box '
                          f"upload failed: {result['offbox_error']}",
                          file=sys.stderr)
        elif args.cmd == 'verify-backup':
            dbmod.init_db(args.db)
            cfg = ops.resolve_config({'DB_PATH': args.db})
            result = ops.verify_backup(
                args.source, cfg=cfg, live_db_path=args.db)
            counts = ', '.join(
                f'{name}={count}' for name, count in
                sorted(result['table_counts'].items())
                if name in ('users', 'targets', 'events',
                            'incidents', 'audit_log'))
            print(f"Backup verified: {result['file']} "
                  f"(integrity {result['integrity']}, schema "
                  f"version {result['schema_version']}, "
                  f"{'encrypted, ' if result['encrypted'] else ''}"
                  f"row counts {'match metadata' if result['counts_match'] else 'recorded (no metadata sidecar)'}; "
                  f'{counts}). Last-verified time recorded.')
        elif args.cmd == 'retention-run':
            dbmod.init_db(args.db)
            cfg = ops.resolve_config({'DB_PATH': args.db})
            conn = dbmod.connect(args.db)
            try:
                result = ops.retention_run(conn, cfg)
                ops.set_state(conn, 'last_retention_at',
                              dbmod.now_iso())
                dbmod.audit(conn, 'cli', 'retention_run',
                            str(result)[:500])
                conn.commit()
            finally:
                conn.close()
            print(f'Retention run: {result}')
        elif args.cmd == 'ops-run-once':
            dbmod.init_db(args.db)
            cfg = ops.resolve_config({'DB_PATH': args.db})
            result = scheduler.run_once(
                args.db, cfg=cfg,
                force_backup=args.force_backup,
                force_retention=args.force_retention)
            print(f'Ops scheduler pass: {result}')
        elif args.cmd == 'restore':
            print(f'Restored {args.source} -> '
                  f'{restore_db(args.source, args.db, args.overwrite)}')
        elif args.cmd == 'notify-keygen':
            print(notify.generate_key())
        elif args.cmd == 'geoip-update':
            data_dir = os.path.dirname(os.path.abspath(args.db))
            cfg = enrich.resolve_config({'DATA_DIR': data_dir})
            result = enrich.geoip_update(cfg)
            for label, info in result.items():
                print(f"{label} database updated: {info['path']} "
                      f"({info['bytes']} bytes, "
                      f"{info['database_type']})")
            print(enrich.ATTRIBUTION)
        elif args.cmd == 'reputation-update':
            dbmod.init_db(args.db)
            data_dir = os.path.dirname(os.path.abspath(args.db))
            cfg = enrich.resolve_config({'DATA_DIR': data_dir})
            if not enrich.parse_list_urls(cfg['list_urls']):
                print('No reputation lists configured; set '
                      'SIEM_REPUTATION_LIST_URLS (comma-separated '
                      'https URLs, optionally label=https://...).')
                return 0
            conn = dbmod.connect(args.db)
            try:
                result = enrich.refresh_reputation_lists(
                    conn, cfg, force=args.force)
                dbmod.audit(conn, 'cli', 'reputation_update',
                            str(result))
                conn.commit()
            finally:
                conn.close()
            print(f'Reputation lists: {result}')
        elif args.cmd == 'cases-check':
            dbmod.init_db(args.db)
            conn = dbmod.connect(args.db)
            try:
                result = cases.check_all(conn)
                dbmod.audit(conn, 'cli', 'cases_check', str(result))
                conn.commit()
            finally:
                conn.close()
            print(f"Case checks: {result}")
        elif args.cmd == 'mfa-reset':
            if not args.confirm:
                print('Refusing without --confirm: this removes '
                      'MFA and signs out every session for '
                      f'{args.username!r}. Re-run with --confirm '
                      'if this is the intended break-glass '
                      'recovery.', file=sys.stderr)
                return 2
            dbmod.init_db(args.db)
            conn = dbmod.connect(args.db)
            try:
                user = conn.execute(
                    'SELECT id, username FROM users WHERE '
                    'lower(username)=lower(?)',
                    (args.username,)).fetchone()
                if user is None:
                    print(f'No such user: {args.username!r}',
                          file=sys.stderr)
                    return 2
                existed = mfa.reset_user(conn, user['id'])
                mfa.audit(conn, 'cli', 'mfa_reset_cli',
                          user['username'])
                conn.commit()
            finally:
                conn.close()
            print(f"MFA {'removed' if existed else 'was not enrolled'} "
                  f"for {user['username']!r}; all their sessions "
                  'were signed out. They enrol again at next '
                  'login if MFA is required for their role.')
        elif args.cmd == 'notify-run-once':
            dbmod.init_db(args.db)
            result = notify.run_once(args.db)
            print(f"Notifications: {result}")
        elif args.cmd == 'selftest':
            dbmod.init_db(args.db)
            result = phase10.run_selftest_db(args.db, actor='cli')
            print(f"Pipeline self-test {result['status']}: "
                  f"checks={result['checks']} "
                  f"incident={result['incident_id']} "
                  f"outbox={result['outbox_id']}"
                  + (f" error={result['error']}"
                     if result['error'] else ''))
            return 0 if result['status'] == 'passed' else 2
        elif args.cmd == 'audit-verify':
            dbmod.init_db(args.db)
            conn = dbmod.connect(args.db)
            try:
                result = phase10.verify_audit_chain(conn)
            finally:
                conn.close()
            if result['ok']:
                print(f"Audit chain OK: {result['chained']} "
                      f"chained row(s), {result['pre_chain']} "
                      'pre-chain row(s), '
                      f"{len(result['checkpoints'])} checkpoint(s) "
                      'verified.')
                for cp in result['checkpoints']:
                    print(f"  checkpoint {cp['day']}: "
                          f"{'signed' if cp['signed'] else 'UNSIGNED'}"
                          f", {cp['status']}")
                return 0
            print(f"Audit chain BROKEN at row "
                  f"{result['broken_id']}: {result['reason']} "
                  f"({result['chained']} row(s) verified before "
                  'the break).', file=sys.stderr)
            return 2
        elif args.cmd == 'audit-checkpoint':
            dbmod.init_db(args.db)
            conn = dbmod.connect(args.db)
            try:
                result = phase10.create_audit_checkpoint(
                    conn, actor='cli')
                conn.commit()
            finally:
                conn.close()
            print(f"Audit checkpoint {result['day']}: "
                  f"{'created' if result['created'] else 'already existed'}, "
                  f"{'HMAC-signed' if result['signed'] else 'UNSIGNED (set SIEM_AUDIT_CHECKPOINT_KEY)'}"
                  f", last audit row {result['last_audit_id']}.")
        elif args.cmd == 'digest-run':
            dbmod.init_db(args.db)
            conn = dbmod.connect(args.db)
            try:
                results = phase10.run_digests(
                    conn, actor='cli', username=args.user,
                    force=args.force)
                conn.commit()
            finally:
                conn.close()
            for result in results:
                print(f"Digest {result['week']} for "
                      f"{result['username']}: "
                      + ('already sent this week'
                         if result['already_sent'] else
                         f"queued to {result['channels']} "
                         'channel(s)'))
        elif args.cmd in ('train-ai', 'train-statistical'):
            dbmod.init_db(args.db)
            artifact = ('ai_isolation_forest.json'
                        if args.cmd == 'train-ai'
                        else 'stat_baseline.json')
            env_path = os.environ.get(
                'SIEM_AI_MODEL_PATH' if args.cmd == 'train-ai'
                else 'SIEM_MODEL_PATH')
            model_path = args.model_path or env_path or os.path.join(
                os.path.dirname(os.path.abspath(args.db)),
                'models', artifact)
            train_fn = (training.train_ai if args.cmd == 'train-ai'
                        else training.train_statistical)
            conn = dbmod.connect(args.db)
            try:
                result = train_fn(
                    conn, actor='cli', model_path=model_path,
                    window_days=args.window_days,
                    target_id=args.target_id,
                    confirmed=args.confirm_baseline)
            finally:
                conn.close()
            print(f"Trained {result['method']} model "
                  f"{result['model_version']} on "
                  f"{result['events_used']} live events "
                  f"({result['events_excluded']} excluded as tied to "
                  f"open/contained incidents, window "
                  f"{result['window_days']} day(s), threshold "
                  f"{result['threshold']}) -> {model_path}")
    except (FileExistsError, FileNotFoundError, RuntimeError,
            ValueError) as exc:  # EnrichError/NotifyError are ValueErrors
        print(f'Error: {exc}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
