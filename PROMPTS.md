# TrustVault — AI-Assisted Development Record (`PROMPTS.md`)

This document maintains a genuine, chronological log of AI-assisted tasks throughout TrustVault's phased development, including review findings, corrections made, and tests verifying each phase.

---

## Phase 1: Architecture and Threat Model

### Task 1.1 — Project Scaffolding, Architecture Specification & Threat Model
- **Prompt Summary:**  
  Full TrustVault project specification defining technology stack (React + Vite, FastAPI, PostgreSQL, SQLAlchemy, Alembic, Argon2, private storage), modules (Authentication, Document Management, Sharing, Centralized Authorization, Immediate Revocation, Tamper-Evident Audit Log, Dashboard, Unique Features), G1–G5 acceptance tests, `THREATS.md`, `PROMPTS.md`, and 12-phase gated workflow.
- **AI Output:**  
  Created project directory `C:\Users\annap\.gemini\antigravity\scratch\trustvault` with:
  - `.gitignore` and `.env.example` (separating `trustvault_owner` migration role and `trustvault_app` runtime role, external `AUDIT_CHECKPOINT_HMAC_KEY`, and `PRIVATE_STORAGE_DIR` outside web root).
  - `docs/ARCHITECTURE.md` defining layered module boundaries, centralized transaction-scoped authorization, linear audit hash-chaining via `audit_chain_head` row locking, and explicit security limitations.
  - `THREATS.md` detailing assets, trust boundaries, attacker profiles, 12 threat scenarios, status tags distinguishing `[DESIGNED / PLANNED]` vs `[IMPLEMENTED]`, and planned automated test mappings.
  - `README.md` with project overview and documentation links.
- **Review & Verification Notes:**  
  - Checked local toolchain (`git 2.46.0` and `node v20.18.0` present; `python` and `psql` not yet installed on local PATH — flagged for environment setup before Phase 2/3 test execution).
  - Verified that `THREATS.md` honestly marks all backend/frontend controls as `[DESIGNED / PLANNED]` during Phase 1 rather than falsely claiming them as already implemented, and explicitly documents DBA and post-download revocation limitations.
- **Manual Changes:**  
  None yet (awaiting user review and approval to proceed to Phase 2).
- **Tests Run:**  
  No application code or database migrations exist yet in Phase 1; automated test execution begins in Phase 2 / Phase 8.

---

## Phase 2: Database Schema and Migrations

### Task 2.1 — SQLAlchemy 2.0 Models, Alembic Migration, Append-Only Audit Triggers & Role Grants
- **Prompt Summary:**  
  Implement Phase 2: PostgreSQL schema, SQLAlchemy 2.0 ORM models (`users`, `sessions`, `login_attempts`, `documents`, `document_shares`, `audit_chain_head`, `audit_events`, `audit_checkpoints`), Alembic migrations, append-only DB triggers, least-privilege role grants, and verification tests.
- **AI Output:**  
  - Created `backend/pyproject.toml`, `backend/requirements.txt`, `backend/app/core/config.py`, and `backend/app/core/database.py`.
  - Created ORM models in `backend/app/models/{enums.py,user.py,document.py,audit.py,__init__.py}`.
  - Created `backend/alembic.ini`, `backend/alembic/env.py`, `backend/alembic/script.py.mako`, `backend/alembic/versions/0001_initial_schema.py`, and `backend/scripts/init_postgres_roles.sql`.
  - Created `backend/tests/test_schema_phase2.py`.
- **Issues Found During Review & Execution:**  
  1. Initial `pip install` pulled `SQLAlchemy 2.1.10`, whose mandatory `_util_cy.pyd` Cython extension was blocked by Windows Application Control policy (`ImportError: DLL load failed while importing _util_cy`). `psycopg_binary`'s bundled `pq` DLL was similarly blocked on this host.
  2. In `0001_initial_schema.py` `downgrade()`, `sa.Enum(name=...).drop(...)` was replaced with `postgresql.ENUM(name=...).drop(...)` for dialect-safe enum teardown.
- **Manual / Corrective Changes:**  
  - Pinned `sqlalchemy>=2.0.36,<2.1.0` in `pyproject.toml` and `requirements.txt` (verified `sqlalchemy==2.0.59` loads cleanly on this Windows host).
  - Added pure-Python `pg8000>=1.31.2,<2.0.0` alongside `psycopg[binary]` so local PostgreSQL connections work even when unsigned native wheels are blocked.
  - Updated `0001_initial_schema.py` `downgrade()` to drop PostgreSQL enums cleanly.
- **Tests Run:**  
  `pytest -v tests\test_schema_phase2.py`: `4 passed, 1 skipped` (`test_postgres_migration_triggers_and_role_grants` skipped because `TEST_MIGRATION_DATABASE_URL` / local PostgreSQL server is not yet provisioned on this host).

---

## Phase 3: Authentication and Sessions

### Task 3.1 — Argon2id Passwords, Server-Side Sessions, CSRF, Brute-Force Lockout & Security Middleware
- **Prompt Summary:**  
  Implement Phase 3: registration, login, Argon2id hashing, server-side sessions (`SHA-256(token)`), `HttpOnly`/`SameSite`/`Secure` cookies, logout & session invalidation, auth dependencies, CSRF protection, session-fixation defense, brute-force lockout, and security tests.
- **AI Output:**  
  - Created `backend/app/schemas/auth.py` (`StrictInputSchema` with `extra="forbid"`).
  - Created `backend/app/security/{passwords.py,rate_limit.py,sessions.py,csrf.py,dependencies.py,middleware.py}`.
  - Created `backend/app/services/auth_service.py`, `backend/app/api/auth.py`, and `backend/app/main.py`.
  - Created `backend/tests/conftest.py` and `backend/tests/test_auth_sessions.py`.
- **Review & Verification Notes:**  
  - Verified raw session tokens are never stored in the database (`sessions.token_hash` stores `SHA-256`).
  - Verified login and registration revoke any prior session cookie presented by the client and mint a fresh 256-bit token + CSRF token (anti-fixation).
  - Verified non-existent user logins run `verify_dummy_password` to mitigate timing-based account enumeration.
  - Verified SQLite test fixture in `conftest.py` is strictly scoped to test overrides when `TEST_DATABASE_URL` is unset, keeping production `app/core/database.py` PostgreSQL-only.
- **Manual Changes:**  
  None required beyond test execution verification.
- **Tests Run:**  
  `pytest -v tests\test_schema_phase2.py tests\test_auth_sessions.py`: `12 passed, 1 skipped` (8 new Phase 3 auth/security tests all passed).

---

## Phase 4: Secure Document Upload and Storage

### Task 4.1 — Private Storage Service, SHA-256 Fingerprinting, Upload Validation & Owner-Only Delete
- **Prompt Summary:**  
  Implement Phase 4: authenticated private document upload, opaque UUID identifiers, SHA-256 fingerprinting, private filesystem storage outside web root, path traversal & magic-byte validation, listing owned documents, and owner-only deletion.
- **AI Output:**  
  - Created `backend/app/schemas/document.py` (`DocumentResponse` omitting `storage_key` and paths).
  - Created `backend/app/services/storage_service.py` (`PrivateStorageService`, `sanitize_display_filename`, magic-byte + UTF-8 verification, streaming chunked writes + SHA-256 digest, `resolve_safe_path`).
  - Created `backend/app/services/document_service.py` and `backend/app/api/documents.py` (`POST /api/documents`, `GET /api/documents/mine`, `GET /api/documents/{document_id}`, `DELETE /api/documents/{document_id}`).
  - Updated `backend/app/main.py` with `documents_router` and safe unhandled exception handler.
  - Created `backend/tests/test_documents_storage.py`.
- **Review & Verification Notes:**  
  - Verified uploaded oversized files (> `MAX_UPLOAD_SIZE_BYTES`) abort during streaming and delete temporary files so `PRIVATE_STORAGE_DIR` remains clean.
  - Verified executable/HTML/SVG payloads disguised with `.pdf`/`.txt` extensions are rejected with `415 Unsupported Media Type`.
  - Verified `storage_key` and `PRIVATE_STORAGE_DIR` are never exposed in API responses or HTTP errors.
- **Manual Changes:**  
  None required beyond verification runs.
- **Tests Run:**  
  `pytest -v` across Phases 2–4: `17 passed, 1 skipped` (5 new Phase 4 storage/upload security tests all passed; live PostgreSQL migration test skipped pending DB provisioning).

---

## Phase 5: Centralized Authorization Service

### Task 5.1 — 8-Step Zero-Trust Authorization Pipeline, Authenticated Streaming, Range Re-Auth & Watermarking
- **Prompt Summary:**  
  Implement Phase 5: centralized backend authorization service enforcing session auth, DB lookup, ownership/active-share checks, `VIEW` vs `DOWNLOAD` enforcement, security event emission before file access, HTTP `Range` re-authorization, authenticated preview, and optional dynamic watermarking.
- **AI Output:**  
  - Created `backend/app/security/audit_hook.py` (security event emission hook ready for Phase 7 hash-chained `AuditService`).
  - Created `backend/app/security/authorization.py` (`DocumentAction`, `AuthorizationDecision`, `authorize_document_access`).
  - Created `backend/app/services/streaming_service.py` (chunked file streaming, strict `Range` parsing, `inline` vs `attachment`, no-store headers, optional dynamic watermark for text/CSV/JSON, PNG/JPEG/WebP, and PDF).
  - Updated `backend/app/schemas/document.py`, `backend/app/services/document_service.py`, and `backend/app/api/documents.py` (`GET /api/documents/{id}/preview` and `/download`).
  - Created `backend/tests/test_authorization_streaming.py`.
- **Review & Verification Notes:**  
  - Verified `authorize_document_access` avoids duplicate `VIEW` events on metadata-only lookups (`record_success_event=False`) while still recording all denials (`ACCESS_DENIED`) and all `/preview`, `/download`, `/upload`, `/delete` events.
  - Verified via monkeypatch test that unauthorized or revoked requests fail BEFORE `PrivateStorageService.resolve_safe_path` is ever invoked.
- **Manual Changes:**  
  None required beyond test verification.
- **Tests Run:**  
  `pytest -v` across Phases 2–5: `21 passed, 1 skipped` (4 new Phase 5 tests covering preview, download, Range, watermarking, and pre-storage denial all passed).

---

## Phase 6: Sharing, Permissions and Revocation

### Task 6.1 — User Search, VIEW/DOWNLOAD Grants, Immediate Revocation & Concurrency Locking
- **Prompt Summary:**  
  Implement Phase 6: user search, sharing with `VIEW` or `DOWNLOAD`, displaying active and revoked permissions, owner/admin-only sharing and revocation, ignoring client-supplied actor IDs, and immediate transactional revocation.
- **AI Output:**  
  - Created `backend/app/schemas/sharing.py`, `backend/app/services/sharing_service.py`, and `backend/app/api/sharing.py`.
  - Registered `sharing_router` before `documents_router` in `backend/app/main.py` so `/api/documents/shared-with-me` resolves ahead of `/api/documents/{document_id}`.
  - Created `backend/tests/test_sharing_revocation.py`.
- **Review & Verification Notes:**  
  - Verified SQL `LIKE`/`ILIKE` wildcards (`%`, `_`, `\`) are escaped before parameterized search queries.
  - Initial test run failed on `test_share_lifecycle_permission_upgrade_and_immediate_revocation` with `sqlite3.IntegrityError: UNIQUE constraint failed` because `DocumentShare`'s partial unique index only declared `postgresql_where=text("status = 'ACTIVE'")`, causing SQLite test DBs to treat it as an unconditional unique index.
  - Added `sqlite_where=text("status = 'ACTIVE'")` on `DocumentShare`'s `uq_active_share_per_doc_recipient` index in `backend/app/models/document.py` so test DB behavior matches PostgreSQL's partial unique index.
- **Manual Changes:**  
  Fixed dialect filter on `uq_active_share_per_doc_recipient` as noted above.
- **Tests Run:**  
  `pytest -v` across Phases 2–6: `25 passed, 1 skipped` (all 4 Phase 6 tests passed).

---

## Phase 7: Tamper-Evident Audit System

### Task 7.1 — Hash-Chained Audit Log, Isolated Denial Persistence, HMAC Checkpoints & Timeline APIs
- **Prompt Summary:**  
  Implement Phase 7: append-only hash-chained audit system covering `LOGIN`, `LOGOUT`, `UPLOAD`, `SHARE`, `REVOKE`, `VIEW`, `DOWNLOAD`, `DELETE`, and denied attempts; prevent application-level update/delete; verify chain & detect tampering; implement external-key HMAC checkpoints; and scope audit access to owners and authorized admins.
- **AI Output:**  
  - Created `backend/app/schemas/audit.py`, `backend/app/services/audit_service.py`, and `backend/app/api/audit.py`.
  - Wired `make_audit_hook_sink(settings)` in `backend/app/main.py` and added audit logging to `backend/app/services/auth_service.py`.
  - Added SQLite `BEFORE UPDATE`/`BEFORE DELETE` mirror triggers and WAL/`BEGIN IMMEDIATE` concurrency settings in `backend/tests/conftest.py`.
  - Created `backend/tests/test_audit_system.py`.
- **Issues Found During Review & Execution:**  
  1. `audit_hook_sink` initially fell back to default `get_settings()` instead of the active FastAPI `Settings` instance, causing HMAC checkpoints created in test runs to fail signature checks against `test_settings.AUDIT_CHECKPOINT_HMAC_KEY`. Fixed by registering `make_audit_hook_sink(settings)` in `create_app(settings)`.
  2. In `test_audit_immutability_and_hash_chain_tamper_detection`, SQLAlchemy's session identity map cached `ev1` across a raw SQL `UPDATE`, masking the simulated DBA rewrite until `db_session.expire_all()` was added.
  3. Under concurrent `ThreadPoolExecutor` tests on SQLite, `test_concurrent_share_and_revoke_consistency` hit `database is locked` when read transactions upgraded to writes, and `test_concurrent_audit_writes_preserve_linear_chain` hit a race before `commit()`. Resolved in `tests/conftest.py` with `WAL` mode, `busy_timeout=30000`, and a SQLite-only request session lock (`sqlite_req_lock`), and updated `test_concurrent_audit_writes_preserve_linear_chain` to use `isolated=True` so commits finish before releasing `_SQLITE_CHAIN_LOCK`.
- **Manual Changes:**  
  Applied all three fixes listed above.
- **Tests Run:**  
  `pytest -v` across Phases 2–7: `29 passed, 1 skipped` (all 4 Phase 7 audit tests and all prior phase tests passed).

---

## Phase 8: Automated Security Tests (G1–G5 & Negative Matrix)

### Task 8.1 — G1–G5 Acceptance Suite & Negative Security Tests
- **Prompt Summary:**  
  Implement Phase 8: mandatory G1–G5 automated security acceptance tests plus negative tests for unauthenticated requests, expired sessions, invalid uploads, duplicate requests, concurrent share/revoke, CSRF, SQLi, path traversal, and guessed IDs.
- **AI Output:**  
  - Created `backend/tests/test_security_g1_unauthorized.py`, `test_security_g2_revocation.py`, `test_security_g3_permissions.py`, `test_security_g4_owner_only.py`, `test_security_g5_audit.py`, and `test_security_negatives.py`.
- **Issues Found During Review & Execution:**  
  - Initial run caught a real information-disclosure bug in `build_document_stream_response()` (`streaming_service.py`): when a stored physical file was missing on disk, `file_path.stat().st_size` raised an unhandled `FileNotFoundError` containing the full filesystem path before reaching FastAPI's HTTP exception layer.
- **Manual / Corrective Changes:**  
  - Wrapped `file_path.stat()` and watermark reads inside `try ... except OSError` in `backend/app/services/streaming_service.py`, raising `HTTPException(status_code=500, detail="Document content is unavailable.")` so internal storage paths are never leaked.
- **Tests Run:**  
  `pytest -v` across Phases 2–8: `49 passed, 1 skipped` (all G1–G5 security acceptance tests and negative security tests passed; `test_postgres_migration_triggers_and_role_grants` skipped pending live PostgreSQL instance).

---

## Phase 9: React Frontend

### Task 9.1 — Enterprise Security Dashboard, Secure Preview, Watermark Toggle & Audit Table
- **Prompt Summary:**  
  Implement Phase 9: React + Vite frontend with dark navy/white/blue security UI, login/registration, My Documents, Shared With Me, Active & Revoked Shares, Recent Activity, Audit History with hash-chain verification, Upload Document, Share/Revoke controls, SHA-256 fingerprint display, Dynamic Access Timeline, Secure Preview, and Dynamic Watermark toggle.
- **AI Output:**  
  - Created `frontend/package.json`, `frontend/vite.config.js`, `frontend/index.html`, `frontend/src/styles/trustvault.css`.
  - Created `frontend/src/api/client.js`, `frontend/src/utils/format.js`, `frontend/src/App.jsx`, `frontend/src/main.jsx`.
  - Created components: `AuthView.jsx`, `OverviewTab.jsx`, `DocumentsTab.jsx`, `SharesTab.jsx`, `AuditTab.jsx`, `DocumentManageModal.jsx`, and `SecurePreviewModal.jsx`.
- **Review & Verification Notes:**  
  - Verified session tokens are never stored in `localStorage`/`sessionStorage`; auth uses `credentials: "include"` (`HttpOnly` cookie) with `X-CSRF-Token` on all mutating requests.
  - Verified `SecurePreviewModal` uses authenticated `fetch` + in-memory `URL.createObjectURL` cleanup on unmount and renders clear Access Denied banners on `403`.
- **Manual Changes:**  
  None required.
- **Tests Run:**  
  `npm run build` in `frontend/`: succeeded cleanly. Backend `pytest -v`: `49 passed, 1 skipped`.

---

## Phase 10: Integration and End-to-End Testing

### Task 10.1 — Multi-User E2E Lifecycle Suite & Live Vite/FastAPI Integration Verification
- **Prompt Summary:**  
  Implement Phase 10: full multi-user end-to-end integration tests and live frontend-to-backend integration verification.
- **AI Output:**  
  - Created `backend/tests/test_e2e_lifecycle.py` exercising full multi-user flow (`register -> upload -> SHA-256 -> user search -> share VIEW -> watermark preview -> denied download -> upgrade DOWNLOAD -> download + Range -> immediate revoke -> denied retry -> timeline -> activity -> audit chain verify -> delete -> logout`).
  - Created `backend/tests/e2e_browser_server.py` (test-only local E2E server launcher for developer verification when PostgreSQL is not installed locally).
- **Review & Verification Notes:**  
  - Attempted to invoke the `browser` subagent against `http://127.0.0.1:5173/`; the subagent reported `chrome_devtools` MCP server is unavailable in this environment (no browser control tools exposed).
  - Verified live full-stack HTTP integration directly against the running Vite server (`127.0.0.1:5173` HTML + `/api` proxy) backed by the running FastAPI server (`127.0.0.1:8000`) using `httpx`: confirmed registration, upload + SHA-256, `VIEW` share, watermarked preview, `403` download rejection, immediate revocation, post-revoke `403`, and `8`-event verified audit chain.
- **Manual Changes:**  
  None required.
- **Tests Run:**  
  `pytest -v` across Phases 2–10: `50 passed, 1 skipped`; live Vite+FastAPI HTTP E2E integration check passed (`8` audit events verified); `npm run build` succeeded.

---

## Phase 11: Deployment

### Task 11.1 — Production Container, Reverse Proxy, Render Blueprint & Config Hardening
- **Prompt Summary:**  
  Implement Phase 11: production deployment packaging for public hosting with persistent PostgreSQL and persistent private file storage, plus comprehensive `README.md` setup and deployment instructions.
- **AI Output:**  
  - Created `Dockerfile`, `.dockerignore`, `deploy/nginx.conf.template`, `deploy/entrypoint.sh`, `render.yaml`, and `docker-compose.yml`.
  - Updated `backend/app/core/config.py` with `normalize_postgres_url()` (`postgres://` / `postgresql://` → `postgresql+psycopg://`), `MIGRATION_DATABASE_URL` PaaS fallback, `RENDER_EXTERNAL_URL` origin sync, and strict production secret validation (`SECRET_KEY` and `AUDIT_CHECKPOINT_HMAC_KEY`).
  - Added `/api/health/ready` PostgreSQL readiness endpoint in `backend/app/main.py`.
  - Created `backend/tests/test_deployment_config.py` and updated `README.md`.
- **Review & Verification Notes:**  
  - Verified `test_production_cookie_sets_secure_flag` in `test_auth_sessions.py` was updated to pass strong >=32-char keys after adding production placeholder guards in `Settings`.
  - Verified Nginx configuration isolates `/usr/share/nginx/html` from `/var/lib/trustvault/private_storage` and explicitly returns `404` for `/private_storage` and dotfiles.
- **Manual Changes:**  
  Updated `test_production_cookie_sets_secure_flag` keys as noted above.
- **Tests Run:**  
  `pytest -v` across Phases 2–11: `54 passed, 1 skipped`; `npm run build`: succeeded (`1.69s`). *(Container runtime / live Render deploy not run on this local host because `docker` is not installed.)*

---

## Phase 12: Final Security Verification and Documentation

### Task 12.1 — Deployed Verification Tooling, Evaluator Demo Guide & Final Audit
- **Prompt Summary:**  
  Implement Phase 12: run all automated tests, verify G1–G5 independently, provide post-deployment verification script (checking private URL isolation, revocation, audit integrity, and post-redeploy persistence), prepare evaluator demo workflow, and prepare concise evaluator architecture summary.
- **AI Output:**  
  - Created `backend/scripts/verify_deployed_security.py` (live HTTP verifier for `/api/health/ready`, `/private_storage` & `/.env` 404 probes, `G1`–`G5`, and `--check-persistence-doc` across redeployments).
  - Created `docs/EVALUATOR_DEMO.md` (concise architecture & security summary + step-by-step authorized/unauthorized evaluator demo).
  - Finalized `README.md`, `THREATS.md`, and `PROMPTS.md`.
- **Review & Verification Notes:**  
  - Verified `verify_deployed_security.py` end-to-end against a live local FastAPI instance (`e2e_browser_server`) and confirmed `DEPLOYED SECURITY VERIFICATION PASSED`.
  - Verified all `G1`–`G5` suites independently and the full `pytest` suite (`54 passed, 1 skipped`), plus `frontend` `npm run build`.
  - Documented honestly that local PostgreSQL (`test_postgres_migration_triggers_and_role_grants`), Chrome DevTools browser automation, and external Render deployment remain for execution against the user's provisioned PostgreSQL / Render environment.
- **Manual Changes:**  
  None required.
- **Tests Run:**  
  - `pytest -v` across all suites: `54 passed, 1 skipped` (`test_postgres_migration_triggers_and_role_grants` skipped pending PostgreSQL server).
  - Independent `G1`–`G5` runs: G1 (`4 passed`), G2 (`1 passed`), G3 (`2 passed`), G4 (`3 passed`), G5 (`4 passed`).
  - `scripts/verify_deployed_security.py` + `--check-persistence-doc` verified against live local FastAPI instance.
  - `frontend` `npm run build` succeeded.
