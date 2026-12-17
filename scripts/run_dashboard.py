"""Always-on launcher: load .env (if present), then serve via waitress.

Used by the Windows Scheduled Task (gunicorn does not run on Windows).
On Linux prefer gunicorn via Docker/systemd instead.

    python scripts/run_dashboard.py
"""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def load_env(path):
    if not path.exists():
        return
    for line in path.read_text(encoding='utf-8').splitlines():
        line = line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, _, value = line.partition('=')
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def main():
    load_env(ROOT / '.env')
    os.chdir(ROOT)
    from siem_dashboard.wsgi import app
    host = os.environ.get('SIEM_HOST', '127.0.0.1')
    port = int(os.environ.get('SIEM_PORT', '5000'))
    try:
        from waitress import serve
    except ImportError:
        print('waitress is not installed; run: pip install -r requirements.txt',
              file=sys.stderr)
        return 2
    print(f'SIEM dashboard on http://{host}:{port} (Ctrl+C to stop)')
    serve(app, host=host, port=port, threads=4)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
