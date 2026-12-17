"""WSGI entrypoint. Production runs via gunicorn/waitress, never the
Flask development server. There is no Flask lab/demo site in this repo.
"""
from siem_dashboard.wsgi import app

__all__ = ['app']
