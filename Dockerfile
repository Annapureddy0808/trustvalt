# ==============================================================================
# Stage 1: Build React + Vite Frontend Bundle
# ==============================================================================
FROM node:20-alpine AS frontend-builder

WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ ./
RUN npm run build

# ==============================================================================
# Stage 2: Production Runtime (FastAPI + Uvicorn + Nginx Reverse Proxy)
# ==============================================================================
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=10000 \
    PRIVATE_STORAGE_DIR=/var/lib/trustvault/private_storage

RUN apt-get update && \
    apt-get install -y --no-install-recommends nginx gettext-base curl && \
    rm -rf /var/lib/apt/lists/* && \
    rm -f /etc/nginx/sites-enabled/default /etc/nginx/conf.d/default.conf

WORKDIR /app/backend

COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/ ./
COPY --from=frontend-builder /build/frontend/dist /usr/share/nginx/html
COPY deploy/nginx.conf.template /deploy/nginx.conf.template
COPY deploy/entrypoint.sh /deploy/entrypoint.sh

# Private storage lives strictly outside /usr/share/nginx/html web root
RUN mkdir -p /var/lib/trustvault/private_storage && \
    chmod 700 /var/lib/trustvault/private_storage && \
    sed -i 's/\r$//' /deploy/entrypoint.sh && \
    chmod +x /deploy/entrypoint.sh

EXPOSE 10000

ENTRYPOINT ["/deploy/entrypoint.sh"]
