"""G2 — Mandatory Security Acceptance Tests: Immediate Revocation."""

import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.audit import AuditEvent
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


def test_g2_immediate_revocation_blocks_subsequent_views_downloads_and_ranges(
    app, db_session: Session
) -> None:
    user_a, csrf_a, _ = _register(app, "g2_alice@example.com")
    user_b, _, user_b_id = _register(app, "g2_bob@example.com")

    with user_a, user_b:
        payload = b"Sensitive Contract Clause 1 - Confidential 2026"
        up = user_a.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf_a},
            data={"title": "NDA Contract"},
            files={"file": ("nda.txt", payload, "text/plain")},
        )
        assert up.status_code == 201
        doc_id = up.json()["id"]

        # Step 1: User A shares document (DOWNLOAD) with User B
        share_res = user_a.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": csrf_a},
            json={"recipient_id": str(user_b_id), "permission": "DOWNLOAD"},
        )
        assert share_res.status_code == 201
        share_id = share_res.json()["id"]

        # Step 2: User B successfully views, downloads, and fetches Range
        preview_url = f"/api/documents/{doc_id}/preview"
        download_url = f"/api/documents/{doc_id}/download"
        meta_url = f"/api/documents/{doc_id}"

        assert user_b.get(meta_url).status_code == 200
        assert user_b.get(preview_url).status_code == 200
        assert user_b.get(download_url).content == payload
        assert (
            user_b.get(download_url, headers={"Range": "bytes=0-8"}).status_code == 206
        )

        # Step 3: User A immediately revokes access
        rev_res = user_a.post(
            f"/api/documents/{doc_id}/shares/{share_id}/revoke",
            headers={"X-CSRF-Token": csrf_a},
        )
        assert rev_res.status_code == 200
        assert rev_res.json()["status"] == "REVOKED"

        # Step 4: User B retries old URLs, document ID, download, and Range requests -> ALL FAIL
        assert user_b.get("/api/documents/shared-with-me").json()["items"] == []
        assert user_b.get(meta_url).status_code == 403
        assert user_b.get(preview_url).status_code == 403
        assert user_b.get(f"{preview_url}?watermark=true").status_code == 403
        assert user_b.get(preview_url, headers={"Range": "bytes=0-8"}).status_code == 403
        assert user_b.get(download_url).status_code == 403
        assert user_b.get(download_url, headers={"Range": "bytes=0-8"}).status_code == 403

        # Verify REVOKE event and post-revocation ACCESS_DENIED events exist
        rev_events = list(
            db_session.scalars(
                select(AuditEvent).where(
                    AuditEvent.document_id == uuid.UUID(doc_id),
                    AuditEvent.action == AuditAction.REVOKE.value,
                    AuditEvent.outcome == AuditOutcome.SUCCESS,
                )
            )
        )
        assert len(rev_events) == 1

        denied_events = list(
            db_session.scalars(
                select(AuditEvent).where(
                    AuditEvent.document_id == uuid.UUID(doc_id),
                    AuditEvent.actor_id == user_b_id,
                    AuditEvent.action == AuditAction.ACCESS_DENIED.value,
                    AuditEvent.outcome == AuditOutcome.FAILURE,
                )
            )
        )
        assert len(denied_events) >= 6
