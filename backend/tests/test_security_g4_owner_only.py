"""G4 — Mandatory Security Acceptance Tests: Owner-Only Operations & Privilege Escalation."""

import uuid

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.document import Document
from app.models.enums import ShareStatus, UserRole
from app.models.user import User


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


def test_g4_non_owner_cannot_share_revoke_or_delete(
    app, db_session: Session, test_settings: Settings
) -> None:
    user_a, csrf_a, _ = _register(app, "g4_a@example.com")
    user_b, csrf_b, user_b_id = _register(app, "g4_b@example.com")
    user_c, _, user_c_id = _register(app, "g4_c@example.com")

    with user_a, user_b, user_c:
        up = user_a.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf_a},
            files={"file": ("owner_doc.txt", b"Owner protected bytes", "text/plain")},
        )
        assert up.status_code == 201
        doc_id = up.json()["id"]

        # Share with User C and User B (DOWNLOAD)
        share_c = user_a.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": csrf_a},
            json={"recipient_id": str(user_c_id), "permission": "VIEW"},
        )
        assert share_c.status_code == 201
        share_c_id = share_c.json()["id"]

        user_a.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": csrf_a},
            json={"recipient_id": str(user_b_id), "permission": "DOWNLOAD"},
        )

        # 1. User B attempts to share User A's document -> 403
        assert (
            user_b.post(
                f"/api/documents/{doc_id}/shares",
                headers={"X-CSRF-Token": csrf_b},
                json={"recipient_id": str(user_c_id), "permission": "DOWNLOAD"},
            ).status_code
            == 403
        )

        # 2. User B attempts to revoke User C's access -> 403
        assert (
            user_b.post(
                f"/api/documents/{doc_id}/shares/{share_c_id}/revoke",
                headers={"X-CSRF-Token": csrf_b},
            ).status_code
            == 403
        )

        # 3. User B attempts to delete User A's document -> 403
        assert (
            user_b.delete(
                f"/api/documents/{doc_id}",
                headers={"X-CSRF-Token": csrf_b},
            ).status_code
            == 403
        )

        # 4. User B attempts to read User A's document audit timeline -> 403
        assert user_b.get(f"/api/documents/{doc_id}/timeline").status_code == 403

        # Verify document, private storage file, and User C's share remain intact
        doc = db_session.get(Document, uuid.UUID(doc_id))
        assert doc is not None
        assert (test_settings.PRIVATE_STORAGE_DIR / doc.storage_key).exists()
        shares = user_a.get(f"/api/documents/{doc_id}/shares").json()["items"]
        c_share = next(s for s in shares if s["id"] == share_c_id)
        assert c_share["status"] == ShareStatus.ACTIVE.value


def test_g4_mass_assignment_role_escalation_blocked(
    app, db_session: Session
) -> None:
    client = TestClient(app)
    with client:
        res = client.post(
            "/api/auth/register",
            json={
                "email": "g4_escalate@example.com",
                "full_name": "Escalator",
                "password": "Sup3rStrong!Pass99",
                "role": "ADMIN",
            },
        )
        assert res.status_code == 422

        # Legitimate registration always assigns standard USER role
        ok = client.post(
            "/api/auth/register",
            json={
                "email": "g4_normal@example.com",
                "full_name": "Normal User",
                "password": "Sup3rStrong!Pass99",
            },
        )
        assert ok.status_code == 201
        user = db_session.get(User, uuid.UUID(ok.json()["user"]["id"]))
        assert user is not None
        assert user.role == UserRole.USER


def test_g4_non_owner_cannot_grant_self_access(app) -> None:
    user_a, csrf_a, _ = _register(app, "g4_self_a@example.com")
    user_b, csrf_b, user_b_id = _register(app, "g4_self_b@example.com")

    with user_a, user_b:
        up = user_a.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf_a},
            files={"file": ("private.txt", b"Keep private", "text/plain")},
        )
        doc_id = up.json()["id"]

        res = user_b.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": csrf_b},
            json={"recipient_id": str(user_b_id), "permission": "DOWNLOAD"},
        )
        assert res.status_code == 403
        assert user_b.get(f"/api/documents/{doc_id}/download").status_code == 403
