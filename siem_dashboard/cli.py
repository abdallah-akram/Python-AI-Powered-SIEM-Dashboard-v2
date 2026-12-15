"""CLI: users, retention purge, backup/restore. No default passwords.

  SIEM_NEW_USER_PASSWORD='...' python -m siem_dashboard.cli create-user \
      --username alice --role Admin
  python -m siem_dashboard.cli purge --retention-days 90
  python -m siem_dashboard.cli backup --to backups/siem.db
  python -m siem_dashboard.cli restore --from backups/siem.db --overwrite
"""
import argparse
import os
import sys

from . import db as dbmod
from .app import create_user
from .ops import backup_db, purge_expired, restore_db


def main(argv=None):
    parser = argparse.ArgumentParser(prog='siem_dashboard.cli')
    sub = parser.add_subparsers(dest='cmd', required=True)
    default_db = os.environ.get('SIEM_DB_PATH', 'siem_dashboard.db')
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
    backup.add_argument('--to', required=True)
    restore = sub.add_parser('restore')
    restore.add_argument('--db', default=default_db)
    restore.add_argument('--from', dest='source', required=True)
    restore.add_argument('--overwrite', action='store_true',
                         help='replace destination (stop the app first)')
    args = parser.parse_args(argv)

    if args.cmd == 'create-user':
        password = os.environ.get('SIEM_NEW_USER_PASSWORD', '')
        if not password:
            print('Set SIEM_NEW_USER_PASSWORD in the environment first.',
                  file=sys.stderr)
            return 2
        create_user(args.db, args.username, password, args.role)
        print(f'Created {args.role} user {args.username!r} in {args.db}')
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
        print(f'Backed up {args.db} -> {backup_db(args.db, args.to)}')
    elif args.cmd == 'restore':
        print(f'Restored {args.source} -> '
              f'{restore_db(args.source, args.db, args.overwrite)}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
