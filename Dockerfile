FROM node:22-alpine AS frontend-builder

WORKDIR /frontend
COPY frontend/package*.json ./
RUN npm install --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    EVIDENCE_DB_PATH=/app/backend/data/evidence.db \
    STATE_DB_PATH=/tmp/pelagic_state.db \
    ARTIFACT_DIR=/app/backend/data/artifacts \
    PORT=8080

RUN apt-get update && \
    apt-get install -y --no-install-recommends nginx && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --no-cache-dir -r ./backend/requirements.txt

COPY backend/app ./backend/app
COPY backend/seed ./backend/seed
COPY --from=frontend-builder /frontend/dist /usr/share/nginx/html
COPY nginx/cloud.conf /app/nginx.cloud.conf.tpl
COPY start-cloud.sh /app/start-cloud.sh

RUN python /app/backend/seed/build_evidence.py && \
    chmod 0444 /app/backend/data/evidence.db && \
    sed -i 's/\r$//' /app/start-cloud.sh && \
    chmod 0755 /app/start-cloud.sh && \
    groupadd -g 10001 pelagic && \
    useradd -u 10001 -g 10001 -s /sbin/nologin -M pelagic && \
    chown -R 10001:10001 /app /usr/share/nginx/html

USER 10001:10001

EXPOSE 8080

CMD ["/app/start-cloud.sh"]
