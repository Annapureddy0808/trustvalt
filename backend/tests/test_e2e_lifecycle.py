"""Phase 10 End-to-End Lifecycle Integration Tests across Auth, Storage, Authz, Sharing, Revocation, and Audit."""

import hashlib
import uuid

from fastapi.testclient import TestClient


def test_full_trustvault_multi_user_e2e_lifecycle(app) -> None:
    """
    Exercise complete TrustVault workflow end-to-end across two users:
    Register -> Login -> Upload + SHA-256 -> Search -> Share VIEW -> Preview + Watermark
    -> Denied Download -> Upgrade DOWNLOAD -> Download + Range -> Immediate Revoke
    -> Denied Retry -> Timeline & Activity -> Audit Chain Verify -> Delete -> Logout.
    """
    alice = TestClient(app)
    bob = TestClient(app)

    with alice, bob:
        # 1. Register Alice and Bob
        reg_a = alice.post(
            "/api/auth/register",
            json={
                "email": "e2e_alice@example.com",
                "full_name": "Alice E2E",
                "password": "Sup3rStrong!Pass99",
            },
        )
        assert reg_a.status_code == 201
        csrf_a = reg_a.json()["csrf_token"]

        reg_b = bob.post(
            "/api/auth/register",
            json={
                "email": "e2e_bob@example.com",
                "full_name": "Bob E2E",
                "password": "Sup3rStrong!Pass99",
            },
        )
        assert reg_b.status_code == 201
        bob_id = reg_b.json()["user"]["id"]
        csrf_b = reg_b.json()["csrf_token"]

        # 2. Alice uploads confidential document
        content = b"TrustVault E2E Secret Specification v1.0"
        expected_sha256 = hashlib.sha256(content).hexdigest()
        up = alice.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf_a},
            data={"title": "E2E Spec"},
            files={"file": ("e2e_spec.txt", content, "text/plain")},
        )
        assert up.status_code == 201
        doc = up.json()
        doc_id = doc["id"]
        assert doc["sha256_fingerprint"] == expected_sha256

        # 3. Alice searches for Bob and grants VIEW share
        search = alice.get("/api/users/search", params={"q": "e2e_bob"})
        assert search.status_code == 200
        assert any(u["id"] == bob_id for u in search.json()["items"])

        sh_view = alice.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": csrf_a},
            json={"recipient_id": bob_id, "permission": "VIEW"},
        )
        assert sh_view.status_code == 201

        # 4. Bob sees document in Shared With Me, previews with watermark, fails download
        swm = bob.get("/api/documents/shared-with-me").json()["items"]
        assert len(swm) == 1
        assert swm[0]["my_permission"] == "VIEW"

        wm_prev = bob.get(f"/api/documents/{doc_id}/preview?watermark=true")
        assert wm_prev.status_code == 200
        assert b"e2e_bob@example.com" in wm_prev.content
        assert content in wm_prev.content
        assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403

        # 5. Alice upgrades Bob to DOWNLOAD -> Bob downloads + Range
        sh_dl = alice.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": csrf_a},
            json={"recipient_id": bob_id, "permission": "DOWNLOAD"},
        )
        assert sh_dl.status_code == 201
        dl_share_id = sh_dl.json()["id"]

        assert bob.get(f"/api/documents/{doc_id}/download").content == content
        assert (
            bob.get(
                f"/api/documents/{doc_id}/download", headers={"Range": "bytes=0-9"}
            ).content
            == content[:10]
        )

        # 6. Alice revokes immediately -> Bob blocked everywhere
        rev = alice.post(
            f"/api/documents/{doc_id}/shares/{dl_share_id}/revoke",
            headers={"X-CSRF-Token": csrf_a},
        )
        assert rev.status_code == 200
        assert bob.get("/api/documents/shared-with-me").json()["items"] == []
        assert bob.get(f"/api/documents/{doc_id}/preview").status_code == 403
        assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403

        # 7. Alice inspects Dynamic Access Timeline, Outgoing Shares, Activity, and Audit Integrity
        timeline = alice.get(f"/api/documents/{doc_id}/timeline")
        assert timeline.status_code == 200
        actions = [ev["action"] for ev in timeline.json()]
        assert "UPLOAD" in actions
        assert "SHARE" in actions
        assert "VIEW" in actions
        assert "DOWNLOAD" in actions
        assert "REVOKE" in actions
        assert "ACCESS_DENIED" in actions

        outgoing = alice.get("/api/shares/outgoing").json()["items"]
        assert len(outgoing) == 2
        assert all(s["status"] == "REVOKED" for s in outgoing)

        activity = alice.get("/api/audit/activity")
        assert activity.status_code == 200
        assert activity.json()["denied_access_attempts"] >= 3

        audit = alice.get("/api/audit/events")
        assert audit.status_code == 200
        assert audit.json()["integrity"]["is_valid"] is True

        # 8. Alice deletes document and logs out; old session cannot be reused
        assert (
            alice.delete(
                f"/api/documents/{doc_id}", headers={"X-CSRF-Token": csrf_a}
            ).status_code
            == 200
        )
        assert (
            alice.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_a}).status_code
            == 200
        )
        assert (
            bob.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_b}).status_code
            == 200
        )
        assert alice.get("/api/documents/mine").status_code == 401
        assert bob.get("/api/auth/me").status_code == 401
