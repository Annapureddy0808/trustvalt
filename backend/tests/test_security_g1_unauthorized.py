"""G1 — Mandatory Security Acceptance Tests: Unauthorized Access & IDOR Prevention."""

import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.audit import AuditEvent
from app.models.document import Document
from app.models.enums import AuditAction, AuditOutcome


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


def test_g1_idor_guessed_and_swapped_document_ids(
    app, db_session: Session
) -> None:
    user_a, csrf_a, _ = _register(app, "g1_alice@example.com")
    user_b, csrf_b, user_b_id = _register(app, "g1_bob@example.com")

    with user_a, user_b:
        up = user_a.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf_a},
            data={"title": "Top Secret Acquisition Plan"},
            files={"file": ("acquisition.txt", b"Merger target: Acme Corp", "text/plain")},
        )
        assert up.status_code == 201
        doc_a_id = up.json()["id"]

        # User B attempts to access User A's private document across every endpoint
        for method, path, headers in [
            ("GET", f"/api/documents/{doc_a_id}", {}),
            ("GET", f"/api/documents/{doc_a_id}/preview", {}),
            ("GET", f"/api/documents/{doc_a_id}/download", {}),
            ("GET", f"/api/documents/{doc_a_id}/shares", {}),
            ("GET", f"/api/documents/{doc_a_id}/timeline", {}),
            ("DELETE", f"/api/documents/{doc_a_id}", {"X-CSRF-Token": csrf_b}),
        ]:
            resp = user_b.request(method, path, headers=headers)
            assert resp.status_code in (403, 404)
            # Non-disclosing error must never leak title, filename, or content
            assert "Acquisition" not in resp.text
            assert "acquisition.txt" not in resp.text
            assert "Acme Corp" not in resp.text

        # User B swaps/guesses random UUIDs
        guessed_id = str(uuid.uuid4())
        assert user_b.get(f"/api/documents/{guessed_id}").status_code == 404
        assert user_b.get(f"/api/documents/{guessed_id}/preview").status_code == 404
        assert user_b.get(f"/api/documents/{guessed_id}/download").status_code == 404

        # Verify denied attempts were recorded for User B
        denials = list(
            db_session.scalars(
                select(AuditEvent).where(
                    AuditEvent.actor_id == user_b_id,
                    AuditEvent.outcome == AuditOutcome.FAILURE,
                )
            )
        )
        assert len(denials) >= 6
        assert any(d.action == AuditAction.ACCESS_DENIED.value for d in denials)


def test_g1_untrusted_client_user_id_ignored(app, db_session: Session) -> None:
    user_a, csrf_a, user_a_id = _register(app, "g1_owner@example.com")
    user_b, csrf_b, user_b_id = _register(app, "g1_spoof@example.com")

    with user_a, user_b:
        # User B uploads a doc while trying to pass owner_id/user_id query or form fields;
        # ownership must strictly derive from User B's session, never User A's ID.
        up_b = user_b.post(
            f"/api/documents?owner_id={user_a_id}&user_id={user_a_id}",
            headers={"X-CSRF-Token": csrf_b},
            data={"title": "Spoof Test", "owner_id": str(user_a_id)},
            files={"file": ("spoof.txt", b"User B content", "text/plain")},
        )
        assert up_b.status_code == 201
        assert up_b.json()["owner_id"] == str(user_b_id)

        # User A uploads a doc; User B cannot spoof user_id query param to read it
        up_a = user_a.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf_a},
            files={"file": ("alice_only.txt", b"Alice Secret", "text/plain")},
        )
        doc_a_id = up_a.json()["id"]
        spoof_get = user_b.get(
            f"/api/documents/{doc_a_id}/download",
            params={"user_id": str(user_a_id), "actor_id": str(user_a_id)},
        )
        assert spoof_get.status_code == 403


def test_g1_raw_storage_path_unreachable(
    app, db_session: Session, test_settings: Settings
) -> None:
    user_a, csrf_a, _ = _register(app, "g1_stor_a@example.com")
    user_b, _, _ = _register(app, "g1_stor_b@example.com")

    with user_a, user_b:
        up = user_a.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf_a},
            files={"file": ("vault.txt", b"Raw storage secret", "text/plain")},
        )
        assert up.status_code == 201
        doc_id = uuid.UUID(up.json()["id"])
        doc = db_session.get(Document, doc_id)
        assert doc is not None

        # Attempting to hit physical storage directory or storage_key directly via HTTP fails
        for probe in [
            f"/private_storage/{doc.storage_key}",
            f"/{test_settings.PRIVATE_STORAGE_DIR.name}/{doc.storage_key}",
            f"/static/{doc.storage_key}",
            f"/uploads/{doc.storage_key}",
            f"/api/documents/{doc.storage_key}",
        ]:
            res = user_b.get(probe)
            assert res.status_code in (404, 422)
            assert b"Raw storage secret" not in res.content


def test_g1_errors_never_leak_storage_paths(
    app, db_session: Session, test_settings: Settings
) -> None:
    user_a, csrf_a, _ = _register(app, "g1_leak_a@example.com")
    user_b, _, _ = _register(app, "g1_leak_b@example.com")

    with user_a, user_b:
        up = user_a.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf_a},
            files={"file": ("leak.txt", b"No path leak", "text/plain")},
        )
        doc_id = up.json()["id"]
        doc = db_session.get(Document, uuid.UUID(doc_id))
        assert doc is not None

        # Even if underlying file were missing on disk, authorized error must not leak full path
        stored = test_settings.PRIVATE_STORAGE_DIR / doc.storage_key
        stored.unlink()

        err_res = user_a.get(f"/api/documents/{doc_id}/download")
        assert err_res.status_code == 500
        assert str(test_settings.PRIVATE_STORAGE_DIR) not in err_res.text
        assert doc.storage_key not in err_res.text

        # Unauthorized check never leaks path either
        deny_res = user_b.get(f"/api/documents/{doc_id}/download")
        assert deny_res.status_code == 403
        assert str(test_settings.PRIVATE_STORAGE_DIR) not in deny_res.text
        assert doc.storage_key not in deny_res.text
