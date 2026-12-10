"""Phase 4 tests for private document upload, SHA-256 fingerprinting, path traversal, and owner-only deletion."""

import hashlib
import uuid

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.document import Document
from app.services.storage_service import PrivateStorageService


def _create_authed_client(app, email: str) -> tuple[TestClient, str, str]:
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
    data = res.json()
    return client, data["csrf_token"], data["user"]["id"]


def test_upload_computes_sha256_hides_storage_path_and_lists_mine(
    app, db_session: Session, test_settings: Settings
) -> None:
    with _create_authed_client(app, "owner@example.com")[0] as owner_client:
        me = owner_client.get("/api/auth/me").json()
        csrf = owner_client.get("/api/auth/csrf").json()["csrf_token"]

        payload = b"%PDF-1.4\n%TrustVault Sample Confidential PDF\n"
        expected_sha256 = hashlib.sha256(payload).hexdigest()

        # Upload without CSRF must be rejected
        no_csrf = owner_client.post(
            "/api/documents",
            files={"file": ("secret_plan.pdf", payload, "application/pdf")},
        )
        assert no_csrf.status_code == 403

        # Authorized upload
        up_res = owner_client.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf},
            data={"title": "Q4 Security Architecture"},
            files={"file": ("secret_plan.pdf", payload, "application/pdf")},
        )
        assert up_res.status_code == 201, up_res.text
        body = up_res.json()
        assert body["owner_id"] == me["id"]
        assert body["title"] == "Q4 Security Architecture"
        assert body["original_filename"] == "secret_plan.pdf"
        assert body["mime_type"] == "application/pdf"
        assert body["size_bytes"] == len(payload)
        assert body["sha256_fingerprint"] == expected_sha256
        assert "storage_key" not in body
        assert str(test_settings.PRIVATE_STORAGE_DIR) not in up_res.text

        doc = db_session.get(Document, uuid.UUID(body["id"]))
        assert doc is not None
        stored_file = test_settings.PRIVATE_STORAGE_DIR / doc.storage_key
        assert stored_file.exists()
        assert stored_file.read_bytes() == payload

        # List owned documents
        mine_res = owner_client.get("/api/documents/mine")
        assert mine_res.status_code == 200
        assert len(mine_res.json()["items"]) == 1
        assert mine_res.json()["items"][0]["id"] == body["id"]


def test_documents_private_by_default_and_non_owner_blocked(
    app, test_settings: Settings
) -> None:
    client_a, csrf_a, _ = _create_authed_client(app, "alice_doc@example.com")
    client_b, csrf_b, _ = _create_authed_client(app, "bob_doc@example.com")
    with client_a, client_b:
        payload = b"Confidential notes for Alice only."
        up_res = client_a.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf_a},
            files={"file": ("notes.txt", payload, "text/plain")},
        )
        assert up_res.status_code == 201
        doc_id = up_res.json()["id"]

        # Bob's /mine list must not include Alice's document
        assert client_b.get("/api/documents/mine").json()["items"] == []

        # Bob cannot view metadata or delete Alice's document
        assert client_b.get(f"/api/documents/{doc_id}").status_code == 403
        assert (
            client_b.delete(
                f"/api/documents/{doc_id}",
                headers={"X-CSRF-Token": csrf_b},
            ).status_code
            == 403
        )

        # Raw storage paths are never mounted or reachable over HTTP
        assert client_b.get("/private_storage").status_code == 404
        assert (
            client_b.get(f"/{test_settings.PRIVATE_STORAGE_DIR.name}").status_code
            == 404
        )


def test_invalid_file_uploads_rejected_and_oversized_cleaned_up(
    app, test_settings: Settings
) -> None:
    client, csrf, _ = _create_authed_client(app, "uploader@example.com")
    with client:
        # 1. Empty file rejected
        empty_res = client.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf},
            files={"file": ("empty.txt", b"", "text/plain")},
        )
        assert empty_res.status_code == 400

        # 2. Fake PDF (Windows PE executable header claiming application/pdf) rejected
        fake_pdf = client.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf},
            files={"file": ("malware.pdf", b"MZ\x90\x00\x03\x00\x00\x00", "application/pdf")},
        )
        assert fake_pdf.status_code == 415

        # 3. HTML/script payload disguised as text/plain rejected
        xss_txt = client.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf},
            files={"file": ("page.txt", b"<!DOCTYPE html><script>alert(1)</script>", "text/plain")},
        )
        assert xss_txt.status_code == 415

        # 4. Oversized file rejected and no file left in PRIVATE_STORAGE_DIR
        oversized = b"A" * (test_settings.MAX_UPLOAD_SIZE_BYTES + 1024)
        big_res = client.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf},
            files={"file": ("huge.txt", oversized, "text/plain")},
        )
        assert big_res.status_code == 413
        assert list(test_settings.PRIVATE_STORAGE_DIR.iterdir()) == []


def test_path_traversal_sanitization_and_storage_boundary(
    app, test_settings: Settings
) -> None:
    client, csrf, _ = _create_authed_client(app, "trav@example.com")
    with client:
        up_res = client.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf},
            files={"file": ("../../etc/passwd.txt", b"safe text content", "text/plain")},
        )
        assert up_res.status_code == 201
        body = up_res.json()
        assert ".." not in body["original_filename"]
        assert "/" not in body["original_filename"]
        assert "\\" not in body["original_filename"]
        assert body["original_filename"] == "passwd.txt"

    storage = PrivateStorageService(test_settings)
    for bad_key in ("../etc/passwd", "..\\secret", "abc", "../../.env", "z" * 32):
        with pytest.raises(HTTPException) as exc_info:
            storage.resolve_safe_path(bad_key)
        assert exc_info.value.status_code == 400


def test_owner_delete_removes_metadata_and_private_file(
    app, db_session: Session, test_settings: Settings
) -> None:
    client, csrf, _ = _create_authed_client(app, "del_owner@example.com")
    with client:
        up_res = client.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf},
            files={"file": ("delete_me.txt", b"temporary secret", "text/plain")},
        )
        assert up_res.status_code == 201
        doc_id = up_res.json()["id"]

        doc = db_session.get(Document, uuid.UUID(doc_id))
        assert doc is not None
        file_path = test_settings.PRIVATE_STORAGE_DIR / doc.storage_key
        assert file_path.exists()

        del_res = client.delete(
            f"/api/documents/{doc_id}",
            headers={"X-CSRF-Token": csrf},
        )
        assert del_res.status_code == 200
        assert not file_path.exists()

        db_session.expire_all()
        assert db_session.get(Document, uuid.UUID(doc_id)) is None
        assert client.get(f"/api/documents/{doc_id}").status_code == 404
