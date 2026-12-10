#!/usr/bin/env sh
set -eu

export PORT="${PORT:-10000}"
mkdir -p "${PRIVATE_STORAGE_DIR:-/var/lib/trustvault/private_storage}"
chmod 700 "${PRIVATE_STORAGE_DIR:-/var/lib/trustvault/private_storage}"

echo "[TrustVault] Running Alembic migrations..."
attempt=1
until alembic upgrade head; do
  if [ "$attempt" -ge 10 ]; then
    echo "[TrustVault] Migration failed after $attempt attempts."
    exit 1
  fi
  echo "[TrustVault] Waiting for PostgreSQL ($attempt/10)..."
  attempt=$((attempt + 1))
  sleep 2
done

echo "[TrustVault] Rendering Nginx config for port ${PORT}..."
envsubst '${PORT}' < /deploy/nginx.conf.template > /etc/nginx/conf.d/default.conf

echo "[TrustVault] Starting FastAPI backend on 127.0.0.1:8000..."
uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1 &
UVICORN_PID=$!

cleanup() {
  echo "[TrustVault] Shutting down..."
  kill "$UVICORN_PID" 2>/dev/null || true
}
trap cleanup TERM INT

echo "[TrustVault] Starting Nginx reverse proxy..."
nginx -g 'daemon off;'
