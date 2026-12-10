"""Negative Security Test Matrix: Unauthenticated, Expired Sessions, CSRF, SQLi, Path Traversal, Invalid Uploads, Concurrency."""

import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.user import UserSession
from app.security.sessions import hash_session_token
from app.services.storage_service import PrivateStorageService


def _register(app, email: str) -> tuple[TestClient, str, uuid.UUID]:
    client = TestClient(app)
    res = client.post(
        "/api/auth/register",
        json={
            "email": email,
            "full_name": email.split("@")[0].title(),
            "password": "Sup3rStrong!Pass99",
        },
    )
    assert res.status_code == 201, res.text
    body = res.json()
    return client, body["csrf_token"], uuid.UUID(body["user"]["id"])


def test_unauthenticated_and_expired_sessions_blocked_everywhere(
    app, db_session: Session, test_settings: Settings
) -> None:
    anon = TestClient(app)
    random_doc = str(uuid.uuid4())
    random_share = str(uuid.uuid4())

    with anon:
        for method, path in [
            ("GET", "/api/auth/me"),
            ("GET", "/api/auth/csrf"),
            ("POST", "/api/auth/logout"),
            ("GET", "/api/documents/mine"),
            ("GET", "/api/documents/shared-with-me"),
            ("POST", "/api/documents"),
            ("GET", f"/api/documents/{random_doc}"),
            ("GET", f"/api/documents/{random_doc}/preview"),
            ("GET", f"/api/documents/{random_doc}/download"),
            ("DELETE", f"/api/documents/{random_doc}"),
            ("GET", f"/api/documents/{random_doc}/shares"),
            ("POST", f"/api/documents/{random_doc}/shares"),
            ("POST", f"/api/documents/{random_doc}/shares/{random_share}/revoke"),
            ("GET", "/api/users/search?q=a"),
            ("GET", "/api/audit/events"),
            ("GET", "/api/audit/verify"),
            ("GET", "/api/audit/activity"),
        ]:
            assert anon.request(method, path).status_code == 401

    # Expired session rejected across endpoints
    authed, _, _ = _register(app, "neg_exp@example.com")
    with authed:
        raw_cookie = authed.cookies.get(test_settings.SESSION_COOKIE_NAME)
        assert raw_cookie is not None
        sess = db_session.scalar(
            select(UserSession).where(
                UserSession.token_hash == hash_session_token(raw_cookie)
            )
        )
        assert sess is not None
        sess.expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
        db_session.commit()

        assert authed.get("/api/documents/mine").status_code == 401
        assert authed.get("/api/audit/events").status_code == 401


def test_csrf_missing_or_invalid_token_rejected_across_mutations(
    app, test_settings: Settings
) -> None:
    alice, csrf_a, _ = _register(app, "neg_csrf_a@example.com")
    bob, _, bob_id = _register(app, "neg_csrf_b@example.com")

    with alice, bob:
        up = alice.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf_a},
            files={"file": ("csrf.txt", b"csrf test", "text/plain")},
        )
        doc_id = up.json()["id"]
        sh = alice.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": csrf_a},
            json={"recipient_id": str(bob_id), "permission": "VIEW"},
        )
        share_id = sh.json()["id"]

        # Every mutating endpoint without X-CSRF-Token -> 403
        assert (
            alice.post(
                "/api/documents",
                files={"file": ("no_csrf.txt", b"data", "text/plain")},
            ).status_code
            == 403
        )
        assert (
            alice.post(
                f"/api/documents/{doc_id}/shares",
                json={"recipient_id": str(bob_id), "permission": "DOWNLOAD"},
            ).status_code
            == 403
        )
        assert (
            alice.post(f"/api/documents/{doc_id}/shares/{share_id}/revoke").status_code
            == 403
        )
        assert alice.delete(f"/api/documents/{doc_id}").status_code == 403
        assert alice.post("/api/auth/logout").status_code == 403

        # Wrong X-CSRF-Token -> 403
        assert (
            alice.delete(
                f"/api/documents/{doc_id}",
                headers={"X-CSRF-Token": "forged-csrf-token"},
            ).status_code
            == 403
        )


def test_invalid_uploads_and_duplicate_requests_handled_safely(
    app, test_settings: Settings
) -> None:
    alice, csrf_a, _ = _register(app, "neg_up@example.com")
    bob, _, bob_id = _register(app, "neg_up_b@example.com")

    with alice, bob:
        # Duplicate email registration -> 409
        dup_reg = TestClient(app).post(
            "/api/auth/register",
            json={
                "email": "neg_up@example.com",
                "full_name": "Dup",
                "password": "Sup3rStrong!Pass99",
            },
        )
        assert dup_reg.status_code == 409

        # Invalid uploads: empty, malformed JSON, fake PDF, oversized
        assert (
            alice.post(
                "/api/documents",
                headers={"X-CSRF-Token": csrf_a},
                files={"file": ("empty.txt", b"", "text/plain")},
            ).status_code
            == 400
        )
        assert (
            alice.post(
                "/api/documents",
                headers={"X-CSRF-Token": csrf_a},
                files={"file": ("bad.json", b"{not-json", "application/json")},
            ).status_code
            == 415
        )
        assert (
            alice.post(
                "/api/documents",
                headers={"X-CSRF-Token": csrf_a},
                files={"file": ("evil.pdf", b"#!/bin/sh\nrm -rf /", "application/pdf")},
            ).status_code
            == 415
        )
        assert (
            alice.post(
                "/api/documents",
                headers={"X-CSRF-Token": csrf_a},
                files={
                    "file": (
                        "huge.txt",
                        b"x" * (test_settings.MAX_UPLOAD_SIZE_BYTES + 1),
                        "text/plain",
                    )
                },
            ).status_code
            == 413
        )

        # Duplicate identical share succeeds idempotently without creating duplicate rows
        up = alice.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf_a},
            files={"file": ("ok.txt", b"valid bytes", "text/plain")},
        )
        doc_id = up.json()["id"]
        s1 = alice.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": csrf_a},
            json={"recipient_id": str(bob_id), "permission": "VIEW"},
        )
        s2 = alice.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": csrf_a},
            json={"recipient_id": str(bob_id), "permission": "VIEW"},
        )
        assert s1.status_code == 201
        assert s2.status_code == 201
        assert s1.json()["id"] == s2.json()["id"]


def test_sql_injection_payloads_safely_handled(app) -> None:
    alice, csrf_a, _ = _register(app, "neg_sqli@example.com")
    with alice:
        sqli_payloads = [
            "' OR '1'='1",
            "1; DROP TABLE users; --",
            "' UNION SELECT id, password_hash FROM users --",
        ]
        for payload in sqli_payloads:
            # User search
            search = alice.get("/api/users/search", params={"q": payload})
            assert search.status_code == 200
            assert search.json()["items"] == []

            # Document UUID path parameter rejects non-UUID SQLi with 422
            doc_res = alice.get(f"/api/documents/{payload}")
            assert doc_res.status_code in (404, 422)

            # Audit action filter safely returns empty list
            aud_res = alice.get("/api/audit/events", params={"action": payload})
            assert aud_res.status_code == 200
            assert aud_res.json()["items"] == []

        # Login email SQLi rejected safely
        login_sqli = TestClient(app).post(
            "/api/auth/login",
            json={"email": "' OR 1=1 --@example.com", "password": "x"},
        )
        assert login_sqli.status_code in (401, 422)


def test_path_traversal_upload_and_request_blocked(
    app, test_settings: Settings
) -> None:
    alice, csrf_a, _ = _register(app, "neg_trav@example.com")
    with alice:
        # Malicious upload filename sanitized; never traverses PRIVATE_STORAGE_DIR
        up = alice.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf_a},
            files={
                "file": (
                    "../../../../Windows/System32/drivers/etc/hosts.txt",
                    b"harmless text",
                    "text/plain",
                )
            },
        )
        assert up.status_code == 201
        assert up.json()["original_filename"] == "hosts.txt"

        # URL path traversal requests never expose host files
        for probe in [
            "/api/documents/..%2F..%2F.env",
            "/api/documents/..%2F..%2F.env/download",
            "/api/documents/../../etc/passwd/preview",
        ]:
            res = alice.get(probe)
            assert res.status_code in (404, 422)

    storage = PrivateStorageService(test_settings)
    for bad_key in ("../.env", "..\\..\\secret", "a" * 31, "g" * 32):
        with pytest.raises(HTTPException) as exc_info:
            storage.resolve_safe_path(bad_key)
        assert exc_info.value.status_code == 400


def test_concurrent_share_and_revoke_consistency(app) -> None:
    alice, csrf_a, _ = _register(app, "neg_conc_a@example.com")
    bob, _, bob_id = _register(app, "neg_conc_b@example.com")

    with alice, bob:
        up = alice.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf_a},
            files={"file": ("race.txt", b"Race condition test", "text/plain")},
        )
        doc_id = up.json()["id"]
        sh = alice.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": csrf_a},
            json={"recipient_id": str(bob_id), "permission": "DOWNLOAD"},
        )
        share_id = sh.json()["id"]

        def _revoke():
            return alice.post(
                f"/api/documents/{doc_id}/shares/{share_id}/revoke",
                headers={"X-CSRF-Token": csrf_a},
            ).status_code

        def _read():
            return bob.get(f"/api/documents/{doc_id}/download").status_code

        with ThreadPoolExecutor(max_workers=4) as pool:
            rev_futs = [pool.submit(_revoke), pool.submit(_revoke)]
            read_futs = [pool.submit(_read), pool.submit(_read)]

        assert 200 in {f.result() for f in rev_futs}
        assert {f.result() for f in read_futs}.issubset({200, 403})
        assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403
