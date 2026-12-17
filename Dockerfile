FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SIEM_HOST=0.0.0.0 \
    SIEM_PORT=5000 \
    SIEM_DB_PATH=/data/siem_dashboard.db \
    SIEM_MODEL_PATH=/data/models/stat_baseline.json \
    SIEM_AI_MODEL_PATH=/data/models/ai_isolation_forest.json \
    LAB_MODE=0

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .
COPY siem_dashboard ./siem_dashboard
COPY scripts ./scripts

RUN useradd --create-home --uid 10001 siem \
    && mkdir -p /data/models /data/backups \
    && chown -R siem:siem /data /app
USER siem

VOLUME ["/data"]
EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=4)"

# 2 workers is enough for a small VPS; SQLite is the scale limit, not CPU.
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", \
     "--threads", "4", "--timeout", "60", \
     "--access-logfile", "-", "--error-logfile", "-", \
     "siem_dashboard.wsgi:app"]
