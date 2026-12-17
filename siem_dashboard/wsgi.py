"""WSGI entrypoint for gunicorn/waitress. Never the Flask dev server.

gunicorn --bind 127.0.0.1:5000 siem_dashboard.wsgi:app
"""
from .app import create_app

app = create_app()
