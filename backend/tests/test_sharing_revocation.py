"""Phase 6 tests for user search, sharing permissions, immediate revocation, and concurrency."""

import uuid
from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models.enums import SharePermission, ShareStatus, UserRole
from app.models.user import User


def _register_user(app, email: str, full_name: str) -> tuple[TestClient, str, uuid.UUID]:
    client = TestClient(app)
    res = client.post(
        "/api/auth/register",
        json={
            "email": email,
            "full_name": full_name,
            "password": "Sup3rStrong!Pass99",
        },
    )
    assert res.status_code == 201, res.text
    data = res.json()
    return client, data["csrf_token"], uuid.UUID(data["user"]["id"])


def test_user_search_and_like_wildcard_sqli_safety(app) -> None:
    alice, _, _ = _register_user(app, "alice.search@example.com", "Alice Search")
    bob, _, bob_id = _register_user(app, "bob.target@example.com", "Bob Target")
    with alice, bob:
        res = alice.get("/api/users/search", params={"q": "bob.target"})
        assert res.status_code == 200
        items = res.json()["items"]
        assert len(items) == 1
        assert items[0]["id"] == str(bob_id)
        assert items[0]["email"] == "bob.target@example.com"

        # Searching for '%' must NOT match everyone as an unescaped SQL wildcard
        pct = alice.get("/api/users/search", params={"q": "%"})
        assert pct.status_code == 200
        assert pct.json()["items"] == []

        # SQL injection string returns empty list cleanly
        sqli = alice.get("/api/users/search", params={"q": "' OR '1'='1"})
        assert sqli.status_code == 200
        assert sqli.json()["items"] == []


def test_share_lifecycle_permission_upgrade_and_immediate_revocation(app) -> None:
    alice, alice_csrf, alice_id = _register_user(app, "s_alice@example.com", "Alice")
    bob, _, bob_id = _register_user(app, "s_bob@example.com", "Bob")

    with alice, bob:
        up = alice.post(
            "/api/documents",
            headers={"X-CSRF-Token": alice_csrf},
            data={"title": "Board Memo"},
            files={"file": ("memo.txt", b"Confidential Board Memo", "text/plain")},
        )
        assert up.status_code == 201
        doc_id = up.json()["id"]

        # Share VIEW with Bob
        share_view = alice.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": alice_csrf},
            json={"recipient_id": str(bob_id), "permission": "VIEW"},
        )
        assert share_view.status_code == 201, share_view.text
        assert share_view.json()["permission"] == "VIEW"
        assert share_view.json()["status"] == "ACTIVE"

        # Shared With Me shows document with VIEW
        swm = bob.get("/api/documents/shared-with-me")
        assert swm.status_code == 200
        assert len(swm.json()["items"]) == 1
        assert swm.json()["items"][0]["my_permission"] == "VIEW"

        # Bob can preview, cannot download
        assert bob.get(f"/api/documents/{doc_id}/preview").status_code == 200
        assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403

        # Upgrade Bob to DOWNLOAD (archives prior VIEW share as REVOKED, creates active DOWNLOAD)
        share_dl = alice.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": alice_csrf},
            json={"recipient_id": str(bob_id), "permission": "DOWNLOAD"},
        )
        assert share_dl.status_code == 201
        dl_share_id = share_dl.json()["id"]
        assert bob.get(f"/api/documents/{doc_id}/download").status_code == 200

        # Owner sees both ACTIVE and REVOKED shares in history
        hist = alice.get(f"/api/documents/{doc_id}/shares").json()["items"]
        assert len(hist) == 2
        statuses = {h["status"] for h in hist}
        assert statuses == {"ACTIVE", "REVOKED"}

        # Outgoing shares dashboard endpoint lists shares
        outgoing = alice.get("/api/shares/outgoing").json()["items"]
        assert len(outgoing) == 2

        # Immediately revoke Bob's active DOWNLOAD share
        rev = alice.post(
            f"/api/documents/{doc_id}/shares/{dl_share_id}/revoke",
            headers={"X-CSRF-Token": alice_csrf},
        )
        assert rev.status_code == 200
        assert rev.json()["status"] == "REVOKED"
        assert rev.json()["revoked_at"] is not None

        # Re-revoking returns 409 Conflict (no duplicate revocation)
        assert (
            alice.post(
                f"/api/documents/{doc_id}/shares/{dl_share_id}/revoke",
                headers={"X-CSRF-Token": alice_csrf},
            ).status_code
            == 409
        )

        # Every subsequent attempt by Bob fails immediately
        assert bob.get("/api/documents/shared-with-me").json()["items"] == []
        assert bob.get(f"/api/documents/{doc_id}").status_code == 403
        assert bob.get(f"/api/documents/{doc_id}/preview").status_code == 403
        assert (
            bob.get(
                f"/api/documents/{doc_id}/preview",
                headers={"Range": "bytes=0-4"},
            ).status_code
            == 403
        )
        assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403

        # Owner cannot share with self
        self_share = alice.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": alice_csrf},
            json={"recipient_id": str(alice_id), "permission": "VIEW"},
        )
        assert self_share.status_code == 400


def test_non_owner_cannot_share_or_revoke_and_extra_fields_rejected(
    app, db_session: Session
) -> None:
    alice, alice_csrf, _ = _register_user(app, "g4_alice@example.com", "Alice")
    bob, bob_csrf, bob_id = _register_user(app, "g4_bob@example.com", "Bob")
    carol, _, carol_id = _register_user(app, "g4_carol@example.com", "Carol")

    with alice, bob, carol:
        up = alice.post(
            "/api/documents",
            headers={"X-CSRF-Token": alice_csrf},
            files={"file": ("secret.txt", b"Owner only control", "text/plain")},
        )
        doc_id = up.json()["id"]

        # Alice shares DOWNLOAD with Bob and VIEW with Carol
        alice.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": alice_csrf},
            json={"recipient_id": str(bob_id), "permission": "DOWNLOAD"},
        )
        carol_share = alice.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": alice_csrf},
            json={"recipient_id": str(carol_id), "permission": "VIEW"},
        )
        carol_share_id = carol_share.json()["id"]

        # Bob (even with DOWNLOAD share) cannot view share list, share with others, or revoke Carol
        assert bob.get(f"/api/documents/{doc_id}/shares").status_code == 403
        assert (
            bob.post(
                f"/api/documents/{doc_id}/shares",
                headers={"X-CSRF-Token": bob_csrf},
                json={"recipient_id": str(carol_id), "permission": "DOWNLOAD"},
            ).status_code
            == 403
        )
        assert (
            bob.post(
                f"/api/documents/{doc_id}/shares/{carol_share_id}/revoke",
                headers={"X-CSRF-Token": bob_csrf},
            ).status_code
            == 403
        )

        # Client-supplied granted_by_id / owner_id rejected by StrictInputSchema (422)
        tampered = alice.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": alice_csrf},
            json={
                "recipient_id": str(bob_id),
                "permission": "VIEW",
                "granted_by_id": str(bob_id),
            },
        )
        assert tampered.status_code == 422

        # Explicitly authorized server-side ADMIN can revoke access
        admin_user = db_session.get(User, bob_id)
        assert admin_user is not None
        admin_user.role = UserRole.ADMIN
        db_session.commit()

        admin_rev = bob.post(
            f"/api/documents/{doc_id}/shares/{carol_share_id}/revoke",
            headers={"X-CSRF-Token": bob_csrf},
        )
        assert admin_rev.status_code == 200
        assert admin_rev.json()["status"] == "REVOKED"


def test_concurrent_share_and_revoke_consistency(app) -> None:
    alice, alice_csrf, _ = _register_user(app, "conc_alice@example.com", "Alice")
    bob, _, bob_id = _register_user(app, "conc_bob@example.com", "Bob")

    with alice, bob:
        up = alice.post(
            "/api/documents",
            headers={"X-CSRF-Token": alice_csrf},
            files={"file": ("conc.txt", b"Concurrency check", "text/plain")},
        )
        doc_id = up.json()["id"]

        # Create initial share
        s = alice.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": alice_csrf},
            json={"recipient_id": str(bob_id), "permission": "DOWNLOAD"},
        )
        assert s.status_code == 201
        share_id = s.json()["id"]

        def _do_revoke():
            return alice.post(
                f"/api/documents/{doc_id}/shares/{share_id}/revoke",
                headers={"X-CSRF-Token": alice_csrf},
            ).status_code

        def _do_download():
            return bob.get(f"/api/documents/{doc_id}/download").status_code

        with ThreadPoolExecutor(max_workers=4) as pool:
            f_rev1 = pool.submit(_do_revoke)
            f_rev2 = pool.submit(_do_revoke)
            f_dl1 = pool.submit(_do_download)
            f_dl2 = pool.submit(_do_download)

        rev_codes = {f_rev1.result(), f_rev2.result()}
        dl_codes = {f_dl1.result(), f_dl2.result()}
        assert 200 in rev_codes
        assert dl_codes.issubset({200, 403})

        # After revocation finishes, all subsequent downloads must fail 403
        assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403
