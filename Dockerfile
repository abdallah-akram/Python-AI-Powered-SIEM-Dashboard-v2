FROM python:3.12-slim

# All state (database, models, backups, geoip) lives under /data.
# IMPORTANT: the hosting platform must attach a PERSISTENT VOLUME
# mounted at /data. The VOLUME declaration below alone does not
# persist anything on most PaaS hosts — without an attached volume
# every redeploy starts with an empty database (admin, targets,
# API keys and events lost). See docs/PERSISTENCE_AR.md.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SIEM_HOST=0.0.0.0 \
    SIEM_PORT=5000 \
    SIEM_DATA_DIR=/data \
    LAB_MODE=0

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .
COPY siem_dashboard ./siem_dashboard
COPY rules ./rules
COPY scripts ./scripts

RUN useradd --create-home --uid 10001 siem \
    && mkdir -p /data/models /data/backups /data/geoip /data/archive \
    && chown -R siem:siem /data /app
USER siem

VOLUME ["/data"]
EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=4)"

# 2 workers is enough for a small VPS; SQLite is the scale limit, not CPU.
# --graceful-timeout gives the SIGTERM handler (Phase 9: stop
# accepting, drain outbox, checkpoint WAL) time to finish.
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", \
     "--threads", "4", "--timeout", "60", \
     "--graceful-timeout", "30", \
     "--access-logfile", "-", "--error-logfile", "-", \
     "siem_dashboard.wsgi:app"]
