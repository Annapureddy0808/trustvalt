# TrustVault — System Architecture

## 1. Design Philosophy: Zero-Trust Backend Enforcement

TrustVault enforces **Zero-Trust Document Access Control** at the backend API and database layers. No UI state, client-supplied identifier, cached permission, or static filesystem URL is ever trusted.

Every document request passes through a single centralized authorization service inside a PostgreSQL transaction before any file bytes are touched.

```
[React + Vite UI]
       │  HTTPS + HttpOnly Session Cookie + X-CSRF-Token
       ▼
[FastAPI REST API] ──► [Auth & Session Middleware] ──► [PostgreSQL: sessions]
       │
       ▼
[Centralized Authorization Service]
   1. Validate active server-side session
   2. Fetch Document by opaque UUID (no path/ID trust)
   3. Check ownership OR active share (SELECT FOR SHARE / no stale cache)
   4. Enforce action permission (VIEW vs DOWNLOAD vs OWNER-ONLY)
   5. Atomically append hash-chained Audit Event (success or failure)
       │
       ▼ (only if step 1–5 succeed)
[Private Storage Service] ──► [Private Filesystem / Object Store outside web root]
```

## 2. Technology Stack

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| Frontend | React.js + Vite | Enterprise security dashboard, preview, audit viewer |
| Backend | Python FastAPI | REST API, session/CSRF middleware, centralized authz, streaming |
| Database | PostgreSQL | Relational metadata, server-side sessions, shares, append-only audit log |
| ORM & Migrations | SQLAlchemy 2.x + Alembic | Typed models, explicit transactions, schema & trigger migrations |
| Password Hashing | Argon2id (`argon2-cffi`) | Memory-hard password hashing |
| File Storage | Private filesystem / private object storage | Opaque UUID object keys outside web root; never publicly mounted |
| Testing | `pytest` + `httpx` | Security acceptance tests (G1–G5) & negative security tests |

## 3. Repository & Module Separation

```
trustvault/
├── .env.example
├── .gitignore
├── README.md
├── THREATS.md
├── PROMPTS.md
├── docs/
│   └── ARCHITECTURE.md
├── backend/
│   ├── alembic/                  # Database schema, trigger & role migrations (Phase 2)
│   ├── app/
│   │   ├── api/                  # Thin HTTP route handlers (auth, documents, sharing, audit)
│   │   ├── core/                 # Settings, DB engine/session, least-privilege configuration
│   │   ├── models/               # SQLAlchemy ORM models
│   │   ├── schemas/              # Pydantic request/response validation schemas
│   │   ├── security/             # Argon2, sessions, CSRF, rate limit, authz, audit hash chain
│   │   ├── services/             # Business workflows & private storage abstraction
│   │   └── main.py               # FastAPI app wiring & security headers
│   └── tests/                    # Unit, integration, and G1–G5 security tests
└── frontend/                     # React + Vite SPA (Phase 9)
```

## 4. Core Architectural Components

### 4.1 Authentication & Session Management
- **Passwords**: Hashed with Argon2id; raw passwords are never logged or persisted.
- **Sessions**: Random 256-bit tokens generated with `secrets.token_urlsafe(32)`. Only the **SHA-256 hash** of the session token is stored in `sessions.token_hash`.
- **Cookies**: `HttpOnly`, `SameSite=Lax` (or `Strict`), `Secure` in production.
- **Session Fixation**: Login and registration always mint a new session record and revoke any prior session presented in the request.
- **CSRF**: State-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`) require an `X-CSRF-Token` header matching the session's server-stored CSRF token (delivered via a readable non-session CSRF cookie or `/auth/csrf` endpoint).
- **Brute-Force Protection**: PostgreSQL-backed failed-attempt tracking per IP and per normalized email with sliding-window lockout (`429 Too Many Requests`), avoiding in-memory-only bypasses across multiple workers.

### 4.2 Private Document Storage & Fingerprinting
- Uploaded documents are validated (size limit, allowed MIME/magic-byte validation, filename sanitization for display metadata only).
- Physical files are written to `PRIVATE_STORAGE_DIR` (outside any web server root and never exposed via `StaticFiles`) under an opaque internal object key (`uuid4().hex`), completely decoupled from user-supplied filenames.
- During upload streaming, the backend computes the **SHA-256 fingerprint** of the raw bytes and stores it alongside byte size, MIME type, and `owner_id` in `documents`.

### 4.3 Centralized Authorization & Immediate Revocation
- All document actions (`VIEW`, `DOWNLOAD`, `SHARE`, `REVOKE`, `DELETE`, `AUDIT_VIEW`) call `authorize_document_access(...)`.
- Permission matrix:
  - **Owner**: `VIEW`, `DOWNLOAD`, `SHARE`, `REVOKE`, `DELETE`, `AUDIT_VIEW`.
  - **Active `DOWNLOAD` Share**: `VIEW`, `DOWNLOAD`.
  - **Active `VIEW` Share**: `VIEW` only (streaming preview with `Content-Disposition: inline`; `/download` strictly denied with `403`).
  - **Revoked Share / Non-recipient**: Denied (`403` or non-disclosing `404` on unknown/unauthorized document lookup as designed per endpoint).
- **No Stale Cache / No Bearer Links**: Authorization reads live PostgreSQL rows inside the active transaction on every request, including repeated requests and HTTP `Range` requests.
- **Concurrency Safety**: Share updates and revocations acquire row-level locks (`SELECT ... FOR UPDATE`) on `document_shares` (and/or `documents`). Concurrent readers check committed share status before streaming bytes.
- **Important Security Limitation**: Immediate revocation blocks all future server-authorized access (views, previews, downloads, range requests), but **cannot** delete or recall file copies already downloaded or screen-captured by a previously authorized recipient.

### 4.4 Tamper-Evident Audit System & Checkpointing
- Every security-relevant event (`LOGIN`, `LOGOUT`, `UPLOAD`, `SHARE`, `REVOKE`, `VIEW`, `DOWNLOAD`, `DELETE`, and denied attempts) writes **exactly one** row to `audit_events`.
- **Linear Hash Chain Under Concurrency**: Before inserting an audit event, the transaction locks a single-row `audit_chain_head` row (`SELECT ... FOR UPDATE`), reads `last_seq` and `last_hash`, computes `event_hash = SHA256(canonical_payload || prev_hash)`, inserts into `audit_events`, and advances `audit_chain_head`. This serializes chain linkage without permitting chain forks.
- **Denied-Event Persistence**: When an authorization check denies access, the denial audit event is committed in an isolated audit transaction before returning `403`/`404`, ensuring failed attempts are never lost to request rollback.
- **Database Enforcement**: PostgreSQL `BEFORE UPDATE OR DELETE` triggers block modifications on `audit_events`, and the runtime role (`trustvault_app`) holds only `SELECT, INSERT` privileges on `audit_events`.
- **Independent Checkpoint Mechanism**: Every $N$ events (or on demand/schedule), the backend computes an HMAC-SHA256 checkpoint `(seq_num, event_hash, created_at, hmac_signature)` using `AUDIT_CHECKPOINT_HMAC_KEY` (kept outside PostgreSQL) and writes it to `audit_checkpoints` / optional external append-only log sink.
- **Threat Model Honesty**: Hash chains + DB triggers detect tampering by application bugs or compromised `trustvault_app` credentials, but a fully privileged PostgreSQL DBA with host access could disable triggers and rewrite the entire chain from genesis. Externalizing HMAC-signed checkpoints mitigates undetected history rewrites by a DBA who lacks the external key.

### 4.5 Differentiating Features (Secondary to Security Guarantees)
1. **SHA-256 Document Fingerprinting** displayed in document details.
2. **Dynamic Access Timeline** reconstructed from share/revoke and audit events per document.
3. **Security Activity Dashboard** summarizing logins, denials, shares, and downloads.
4. **Secure Authenticated Preview** (e.g., PDF/image/text inline streaming via backend endpoint).
5. **Visible Access Status** (`VIEW`, `DOWNLOAD`, `REVOKED`) computed directly from current DB state.
6. **Optional Dynamic Watermark** rendered server-side onto supported previews (viewer email + UTC timestamp); explicitly documented as a visual deterrent, never an access-control boundary.
