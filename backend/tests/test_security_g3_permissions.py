"""G3 — Mandatory Security Acceptance Tests: VIEW vs DOWNLOAD Permission Enforcement."""

import uuid

from fastapi.testclient import TestClient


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


def test_g3_view_user_cannot_download(app) -> None:
    owner, owner_csrf, _ = _register(app, "g3_owner1@example.com")
    viewer, viewer_csrf, viewer_id = _register(app, "g3_viewer1@example.com")
    third, _, third_id = _register(app, "g3_third1@example.com")

    with owner, viewer, third:
        up = owner.post(
            "/api/documents",
            headers={"X-CSRF-Token": owner_csrf},
            files={"file": ("policy.txt", b"View-only policy text", "text/plain")},
        )
        doc_id = up.json()["id"]

        # Grant VIEW access
        sh = owner.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": owner_csrf},
            json={"recipient_id": str(viewer_id), "permission": "VIEW"},
        )
        assert sh.status_code == 201

        # Viewing succeeds with inline Content-Disposition (even if ?download=1 is passed)
        prev = viewer.get(f"/api/documents/{doc_id}/preview?download=1")
        assert prev.status_code == 200
        assert prev.headers["content-disposition"].startswith("inline;")

        # Downloading fails strictly with 403
        assert viewer.get(f"/api/documents/{doc_id}/download").status_code == 403
        assert (
            viewer.get(
                f"/api/documents/{doc_id}/download",
                headers={"Range": "bytes=0-4"},
            ).status_code
            == 403
        )

        # VIEW user cannot modify sharing permissions (e.g. self-upgrade to DOWNLOAD or share with third)
        assert (
            viewer.post(
                f"/api/documents/{doc_id}/shares",
                headers={"X-CSRF-Token": viewer_csrf},
                json={"recipient_id": str(viewer_id), "permission": "DOWNLOAD"},
            ).status_code
            == 403
        )
        assert (
            viewer.post(
                f"/api/documents/{doc_id}/shares",
                headers={"X-CSRF-Token": viewer_csrf},
                json={"recipient_id": str(third_id), "permission": "VIEW"},
            ).status_code
            == 403
        )


def test_g3_download_user_can_view_and_download(app) -> None:
    owner, owner_csrf, _ = _register(app, "g3_owner2@example.com")
    dl_user, dl_csrf, dl_id = _register(app, "g3_dl2@example.com")
    third, _, third_id = _register(app, "g3_third2@example.com")

    with owner, dl_user, third:
        content = b"Downloadable compliance manual"
        up = owner.post(
            "/api/documents",
            headers={"X-CSRF-Token": owner_csrf},
            files={"file": ("manual.txt", content, "text/plain")},
        )
        doc_id = up.json()["id"]

        sh = owner.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": owner_csrf},
            json={"recipient_id": str(dl_id), "permission": "DOWNLOAD"},
        )
        assert sh.status_code == 201
        share_id = sh.json()["id"]

        # Both viewing and downloading succeed
        prev = dl_user.get(f"/api/documents/{doc_id}/preview")
        assert prev.status_code == 200
        assert prev.content == content

        dl = dl_user.get(f"/api/documents/{doc_id}/download")
        assert dl.status_code == 200
        assert dl.content == content
        assert dl.headers["content-disposition"].startswith("attachment;")

        # Even DOWNLOAD user cannot modify sharing permissions or revoke
        assert (
            dl_user.post(
                f"/api/documents/{doc_id}/shares",
                headers={"X-CSRF-Token": dl_csrf},
                json={"recipient_id": str(third_id), "permission": "VIEW"},
            ).status_code
            == 403
        )
        assert (
            dl_user.post(
                f"/api/documents/{doc_id}/shares/{share_id}/revoke",
                headers={"X-CSRF-Token": dl_csrf},
            ).status_code
            == 403
        )
