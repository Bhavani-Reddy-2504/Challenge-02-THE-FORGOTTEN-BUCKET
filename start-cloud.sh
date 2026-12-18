#!/usr/bin/env sh
set -eu

LISTEN_PORT="${PORT:-8080}"
sed "s/__PORT__/${LISTEN_PORT}/g" /app/nginx.cloud.conf.tpl > /tmp/cloud_nginx.conf

mkdir -p /tmp/client_temp /tmp/proxy_temp /tmp/fastcgi_temp /tmp/uwsgi_temp /tmp/scgi_temp

PYTHONPATH=/app/backend uvicorn app.main:app \
  --host 127.0.0.1 \
  --port 8000 \
  --workers 1 \
  --no-access-log &
UVICORN_PID=$!

# Wait briefly for FastAPI health endpoint
i=0
while [ "$i" -lt 30 ]; do
  if python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=2)" >/dev/null 2>&1; then
    break
  fi
  i=$((i + 1))
  sleep 0.5
done

trap 'kill "$UVICORN_PID" 2>/dev/null || true' TERM INT

nginx -c /tmp/cloud_nginx.conf -g "daemon off;" &
NGINX_PID=$!

wait "$NGINX_PID"
kill "$UVICORN_PID" 2>/dev/null || true
