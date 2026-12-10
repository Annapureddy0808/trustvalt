# TrustVault — Evaluator Demo Workflow & Architecture Summary

## 1. Concise Architecture & Security Explanation (For Live Evaluators)

TrustVault enforces **Zero-Trust Document Access Control** at the backend API and PostgreSQL database layers—never in frontend UI state:

1. **Authentication & Session Defense:** Passwords are hashed with **Argon2id**. Login and registration generate fresh 256-bit server-side session tokens (persisted only as `SHA-256` digests in PostgreSQL `sessions`), revoking any prior cookie to defeat session fixation. Cookies carry `HttpOnly`, `SameSite`, and `Secure` (production) flags. All state-changing routes verify a session-bound `X-CSRF-Token` in constant time, and a PostgreSQL-backed sliding-window rate limiter blocks brute-force logins (`429`).
2. **Private Storage Isolation:** Uploaded documents are validated by magic bytes / UTF-8 integrity, fingerprinted with **SHA-256**, and written to `PRIVATE_STORAGE_DIR` outside the web root under opaque 32-hex `uuid4().hex` keys. Physical storage paths and permanent/presigned URLs are never exposed.
3. **Centralized 8-Step Authorization (`authorize_document_access`):** Every document operation authenticates the server session, loads the document from PostgreSQL, checks ownership or live `document_shares` (`SELECT ... FOR SHARE`, zero caching), enforces `VIEW` (inline preview only) vs `DOWNLOAD` vs `OWNER`-only `DELETE`, records the audit event, and only then streams bytes—re-checking every repeated and HTTP `Range` request.
4. **Immediate Transactional Revocation:** Revoking a share updates PostgreSQL under a row-level lock (`SELECT ... FOR UPDATE`). Every subsequent preview, download, and `Range` request fails immediately (`403`). *(Explicit limitation: server-side revocation blocks all future server access, but cannot recall copies already downloaded or screen-captured prior to revocation.)*
5. **Tamper-Evident Audit Chain + External HMAC Checkpoints:** Every operation (`REGISTER`, `LOGIN`, `LOGIN_FAILED`, `LOGOUT`, `UPLOAD`, `SHARE`, `REVOKE`, `VIEW`, `DOWNLOAD`, `DELETE`, and denied attempts) writes exactly one record into `audit_events` serialized via `audit_chain_head`. PostgreSQL `BEFORE UPDATE OR DELETE` / `BEFORE TRUNCATE` triggers and `trustvault_app` `SELECT, INSERT` grants block runtime tampering, while externalized `AUDIT_CHECKPOINT_HMAC_KEY` checkpoints detect silent full-chain rewrites by a privileged DBA who lacks host secrets.

---

## 2. Live Demo Workflow (Authorized & Unauthorized Access)

### Step A — Setup Two Accounts
1. Open the TrustVault web UI and register **User A** (`alice@company.com`, "Alice Owner").
2. Sign out and register **User B** (`bob@company.com`, "Bob Reviewer"), then sign out.

### Step B — Private Upload & SHA-256 Fingerprinting (User A)
1. Sign in as **User A** (`alice@company.com`).
2. Under **My Documents**, upload a confidential PDF or text file (`confidential_brief.txt`).
3. Observe the generated **SHA-256 Fingerprint**, `OWNER` badge, and private status.
4. Click **Preview** with **Dynamic Watermark** enabled: observe `alice@company.com` and the UTC timestamp stamped onto the preview.

### Step C — Unauthorized Access Check (G1)
1. Sign out and sign in as **User B** (`bob@company.com`).
2. **Shared With Me** is empty.
3. Attempting to access User A's document directly (`GET /api/documents/{doc_id}/preview` or `/download`) or probing `/private_storage/...` fails with HTTP `403`/`404`, and logs `ACCESS_DENIED` in User A's audit trail.

### Step D — Controlled `VIEW` Sharing & Download Prevention (G3)
1. Sign in as **User A**, open **Share & Timeline** on the document, search for `bob@company.com`, select **VIEW (Preview Only)**, and click **Grant**.
2. Sign in as **User B** and open **Shared With Me**.
3. User B sees the `VIEW` badge (no Download button) and can open **Preview** (showing User B's dynamic watermark).
4. Demonstrate backend enforcement (even bypassing UI buttons): calling `GET /api/documents/{doc_id}/download` as User B returns `403 Forbidden`, and logs `ACCESS_DENIED`.

### Step E — Owner-Only Controls (G4)
1. As **User B**, attempt to share, revoke, or delete User A's document via API (`POST /shares`, `POST /revoke`, `DELETE /api/documents/{doc_id}`) -> all fail with `403 Forbidden`.

### Step F — Immediate Revocation (G2)
1. Sign in as **User A**, open **Active & Revoked Shares**, and click **Revoke** on User B's share.
2. User B's entry immediately moves to **Revoked Shares** with a `REVOKED` badge and UTC timestamp.
3. Switch to **User B**: **Shared With Me** is empty, and retrying the previously working `/preview` or `/download` URL (including `Range` requests) immediately returns `403 Forbidden`.

### Step G — Tamper-Evident Audit History & Dynamic Timeline (G5)
1. Sign in as **User A** and open **Share & Timeline** on the document to inspect the chronological **Dynamic Access Timeline** (`UPLOAD`, `SHARE`, `VIEW`, `ACCESS_DENIED`, `REVOKE`).
2. Open **Audit History** to inspect the sequential hash chain (`seq_num`, `prev_hash`, `event_hash`) and confirm the **Cryptographic Hash Chain & HMAC Checkpoints Intact** verification banner.
