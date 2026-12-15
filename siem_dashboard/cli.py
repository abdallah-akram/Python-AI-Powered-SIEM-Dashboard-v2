"""CLI: create users without any default password.

Usage:
  SIEM_NEW_USER_PASSWORD='...' python -m siem_dashboard.cli create-user \
      --username alice --role Admin
Password comes from the environment, never from argv or code.
"""
import argparse
import os
import sys

from .app import create_user


def main(argv=None):
    parser = argparse.ArgumentParser(prog='siem_dashboard.cli')
    sub = parser.add_subparsers(dest='cmd', required=True)
    cu = sub.add_parser('create-user')
    cu.add_argument('--username', required=True)
    cu.add_argument('--role', default='Viewer',
                    choices=['Admin', 'Analyst', 'Viewer'])
    cu.add_argument('--db', default=os.environ.get('SIEM_DB_PATH',
                                                   'siem_dashboard.db'))
    args = parser.parse_args(argv)
    password = os.environ.get('SIEM_NEW_USER_PASSWORD', '')
    if not password:
        print('Set SIEM_NEW_USER_PASSWORD in the environment first.',
              file=sys.stderr)
        return 2
    create_user(args.db, args.username, password, args.role)
    print(f'Created {args.role} user {args.username!r} in {args.db}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
