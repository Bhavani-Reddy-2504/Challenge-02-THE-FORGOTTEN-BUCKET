FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    EVIDENCE_DB_PATH=/app/data/evidence.db \
    STATE_DB_PATH=/tmp/pelagic_state.db \
    ARTIFACT_DIR=/app/data/artifacts

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY seed ./seed

RUN python seed/build_evidence.py && \
    chmod 0444 /app/data/evidence.db && \
    groupadd -g 10001 pelagic && \
    useradd -u 10001 -g 10001 -s /sbin/nologin -M pelagic && \
    chown -R 10001:10001 /app

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-access-log"]
