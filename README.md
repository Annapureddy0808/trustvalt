# TrustVault — Secure Document Sharing & Zero-Trust Access Control

TrustVault is a security-first document vault and controlled sharing platform built with **React + Vite**, **Python FastAPI**, **PostgreSQL**, **SQLAlchemy 2.0**, **Alembic**, **Argon2id**, and **private server-side file storage**.

> **Current Development Phase:** Phase 12 — Final Security Verification & Documentation (Complete)

## Core Security Guarantees

1. **Zero-Trust Centralized Authorization (G1, G3, G4):** Every document operation authenticates the server-side session, verifies ownership or active sharing permission in PostgreSQL, enforces `VIEW` vs `DOWNLOAD` boundaries, and logs the security outcome before touching file bytes.
2. **Immediate Revocation (G2):** Revoking access updates PostgreSQL transactionally with row-level locking and zero authorization caching; every subsequent view, download, or range request fails immediately. *(Note: Server-side revocation prevents future server-authorized access, but cannot erase copies already downloaded or screen-captured prior to revocation.)*
3. **Tamper-Evident Audit Logging (G5):** Append-only PostgreSQL audit table protected by triggers (`BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE`) and least-privilege DB roles (`trustvault_app`), linked with a serialized SHA-256 hash chain (`audit_chain_head`) and external-key HMAC-SHA256 checkpoints (`audit_checkpoints`).
4. **Private Storage Isolation:** Files are stored outside the public web root under opaque 32-hex UUIDs (`PRIVATE_STORAGE_DIR`); physical storage paths and permanent/long-lived URLs are never exposed.

## Project Documentation

- [Architecture Specification](docs/ARCHITECTURE.md)
- [Evaluator Demo Workflow & Architecture Summary](docs/EVALUATOR_DEMO.md)
- [Threat Model & Mitigations](THREATS.md)
- [AI Development & Review Log](PROMPTS.md)

---

## Local Development Setup

### 1. Environment Configuration
1. Copy `.env.example` to `.env`:
   ```powershell
   Copy-Item .env.example .env
   ```
2. Generate strong cryptographic keys (`SECRET_KEY` and `AUDIT_CHECKPOINT_HMAC_KEY`):
   ```powershell
   python -c "import secrets; print(secrets.token_hex(32))"
   ```
3. Set `PRIVATE_STORAGE_DIR` to a directory outside `frontend/` and any public static directory.

### 2. PostgreSQL Role & Migration Setup
```bash
psql -U postgres -f backend/scripts/init_postgres_roles.sql
psql -U postgres -c "CREATE DATABASE trustvault OWNER trustvault_owner;"
cd backend
alembic upgrade head
```

### 3. Run Backend & Frontend Locally
```powershell
# Terminal 1: FastAPI backend (port 8000)
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000

# Terminal 2: React + Vite frontend (port 5173, proxies /api -> 127.0.0.1:8000)
cd frontend
npm install
npm run dev -- --host 127.0.0.1 --port 5173
```
Open `http://localhost:5173/` (matching `FRONTEND_ORIGIN` in `.env`).

### 4. Run Automated Security Acceptance Tests
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```
To include the live PostgreSQL migration, trigger, and `trustvault_app` least-privilege role test:
```powershell
$env:TEST_MIGRATION_DATABASE_URL="postgresql+psycopg://trustvault_owner:PASSWORD@localhost:5432/trustvault"
$env:TEST_DATABASE_URL="postgresql+psycopg://trustvault_app:PASSWORD@localhost:5432/trustvault"
.\.venv\Scripts\python.exe -m pytest -v
```

---

## Production Deployment

TrustVault ships with a multi-stage [Dockerfile](Dockerfile), reverse-proxy config ([deploy/nginx.conf.template](deploy/nginx.conf.template)), startup migration script ([deploy/entrypoint.sh](deploy/entrypoint.sh)), [render.yaml](render.yaml) Blueprint, and [docker-compose.yml](docker-compose.yml).

### Architecture in Production
- **Single-Origin Reverse Proxy:** Nginx serves the compiled React SPA (`frontend/dist`) and proxies `/api/*` to Uvicorn (`127.0.0.1:8000`), keeping `HttpOnly`, `SameSite=Lax`, `Secure=true` cookies strictly same-origin.
- **Private Storage Isolation:** Nginx explicitly returns `404` for `/private_storage` and hidden files; uploaded files live on a persistent disk mounted at `/var/lib/trustvault/private_storage` outside `/usr/share/nginx/html`.
- **Automatic Migrations & Readiness Probe:** `deploy/entrypoint.sh` runs `alembic upgrade head` on startup and Render checks `GET /api/health/ready` (`SELECT 1` on PostgreSQL).

### Option A: Deploy to Render (Recommended Cloud Hosting)
1. Keep your repository **private** until after the hackathon deadline.
2. In the Render Dashboard, select **New → Blueprint** and point to your private repository containing [render.yaml](render.yaml).
3. Render provisions:
   - `trustvault-db` (managed persistent PostgreSQL 16)
   - `trustvault` Docker web service with a persistent disk at `/var/lib/trustvault/private_storage`
   - Auto-generated `SECRET_KEY` and `AUDIT_CHECKPOINT_HMAC_KEY`, `APP_ENV=production`, and `COOKIE_SECURE=true`.
4. After deployment, verify `GET https://<your-app>.onrender.com/api/health/ready` returns `{"status":"ready"}`, then run the live deployed security verifier (`G1`–`G5`, public storage isolation, and redeploy persistence):
   ```powershell
   cd backend
   .\.venv\Scripts\python.exe scripts\verify_deployed_security.py --base-url https://<your-app>.onrender.com
   ```
   After triggering a Render redeploy, run the printed `--check-persistence-doc` command to verify PostgreSQL and private disk persistence across redeployment.

### Option B: Deploy with Docker Compose
1. Populate `.env` with strong `POSTGRES_PASSWORD`, `DATABASE_URL`, `MIGRATION_DATABASE_URL`, `SECRET_KEY`, `AUDIT_CHECKPOINT_HMAC_KEY`, and `FRONTEND_ORIGIN`.
2. Start PostgreSQL + TrustVault:
   ```bash
   docker compose up -d --build
   ```

---

## Key REST API Endpoints

| Method & Path | Auth & CSRF | Purpose |
| :--- | :--- | :--- |
| `POST /api/auth/register` | Public (JSON) | Register standard `USER`, hash Argon2id, rotate session |
| `POST /api/auth/login` | Public (JSON + Rate Limit) | Authenticate, rotate session, log `LOGIN` / `LOGIN_FAILED` |
| `POST /api/auth/logout` | Session + CSRF | Invalidate server session and clear cookies |
| `GET /api/auth/me` | Session | Current authenticated user profile |
| `POST /api/documents` | Session + CSRF | Upload private document + compute SHA-256 fingerprint |
| `GET /api/documents/mine` | Session | List owned documents |
| `GET /api/documents/shared-with-me` | Session | List active documents shared with current user |
| `GET /api/documents/{id}/preview` | Session + Authz (`VIEW`) | Stream inline preview (supports `Range` & `?watermark=true`) |
| `GET /api/documents/{id}/download` | Session + Authz (`DOWNLOAD`) | Download attachment (blocked for `VIEW`-only shares) |
| `DELETE /api/documents/{id}` | Session + CSRF + Owner | Delete owned document from PostgreSQL & private storage |
| `GET /api/users/search?q=...` | Session | Search registered users for sharing |
| `POST /api/documents/{id}/shares` | Session + CSRF + Owner/Admin | Share document (`VIEW` or `DOWNLOAD`) |
| `POST /api/documents/{id}/shares/{share_id}/revoke` | Session + CSRF + Owner/Admin | Immediately revoke share access |
| `GET /api/documents/{id}/timeline` | Session + Owner/Admin | Dynamic Access Timeline for a document |
| `GET /api/audit/events` | Session (Scoped) | Scoped audit logs + live hash-chain verification |
| `GET /api/audit/verify` | Session | Verify full hash chain and HMAC checkpoints |
| `POST /api/audit/checkpoints` | Session + CSRF + Admin | Create external-key HMAC checkpoint |
| `GET /api/health/ready` | Public | Database connectivity readiness probe |
