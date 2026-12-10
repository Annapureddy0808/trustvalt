"""Phase 5 tests for centralized authorization, VIEW vs DOWNLOAD enforcement, Range re-auth, and preview watermarking."""

import io
import uuid
from datetime import datetime, timezone

from fastapi.testclient import TestClient
from PIL import Image
from pypdf import PdfReader
from reportlab.pdfgen import canvas
from sqlalchemy.orm import Session

from app.models.document import DocumentShare
from app.models.enums import AuditOutcome, SharePermission, ShareStatus
from app.security import audit_hook
from app.services.storage_service import PrivateStorageService


def _register_client(app, email: str) -> tuple[TestClient, str, uuid.UUID]:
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
    return client, data["csrf_token"], uuid.UUID(data["user"]["id"])


def _make_sample_png() -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", (320, 120), color=(240, 245, 255))
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_sample_pdf() -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf)
    c.drawString(72, 720, "TrustVault Confidential Test PDF")
    c.save()
    return buf.getvalue()


def test_owner_preview_download_range_and_watermark(app) -> None:
    owner_client, owner_csrf, _ = _register_client(app, "authz_owner@example.com")
    with owner_client:
        content = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        up = owner_client.post(
            "/api/documents",
            headers={"X-CSRF-Token": owner_csrf},
            files={"file": ("alpha.txt", content, "text/plain")},
        )
        assert up.status_code == 201
        doc_id = up.json()["id"]

        # Preview inline
        prev = owner_client.get(f"/api/documents/{doc_id}/preview")
        assert prev.status_code == 200
        assert prev.content == content
        assert prev.headers["content-disposition"].startswith("inline;")
        assert "no-store" in prev.headers["cache-control"]
        assert prev.headers["x-content-type-options"] == "nosniff"

        # Preview with dynamic watermark
        wm = owner_client.get(f"/api/documents/{doc_id}/preview?watermark=true")
        assert wm.status_code == 200
        assert wm.headers.get("x-trustvault-watermarked") == "true"
        assert b"authz_owner@example.com" in wm.content
        assert content in wm.content

        # Download attachment
        dl = owner_client.get(f"/api/documents/{doc_id}/download")
        assert dl.status_code == 200
        assert dl.content == content
        assert dl.headers["content-disposition"].startswith("attachment;")

        # HTTP Range request on preview and download
        r_prev = owner_client.get(
            f"/api/documents/{doc_id}/preview", headers={"Range": "bytes=0-9"}
        )
        assert r_prev.status_code == 206
        assert r_prev.content == b"0123456789"
        assert r_prev.headers["content-range"] == f"bytes 0-9/{len(content)}"

        r_dl = owner_client.get(
            f"/api/documents/{doc_id}/download", headers={"Range": "bytes=10-14"}
        )
        assert r_dl.status_code == 206
        assert r_dl.content == b"ABCDE"

        # Invalid/unsatisfiable range -> 416
        bad_range = owner_client.get(
            f"/api/documents/{doc_id}/preview", headers={"Range": "bytes=99999-"}
        )
        assert bad_range.status_code == 416


def test_view_permission_allows_preview_and_watermarks_but_blocks_download(
    app, db_session: Session
) -> None:
    owner_client, owner_csrf, owner_id = _register_client(app, "v_owner@example.com")
    viewer_client, _, viewer_id = _register_client(app, "v_viewer@example.com")

    with owner_client, viewer_client:
        png_bytes = _make_sample_png()
        pdf_bytes = _make_sample_pdf()

        up_png = owner_client.post(
            "/api/documents",
            headers={"X-CSRF-Token": owner_csrf},
            files={"file": ("diagram.png", png_bytes, "image/png")},
        )
        up_pdf = owner_client.post(
            "/api/documents",
            headers={"X-CSRF-Token": owner_csrf},
            files={"file": ("brief.pdf", pdf_bytes, "application/pdf")},
        )
        assert up_png.status_code == 201
        assert up_pdf.status_code == 201
        png_id = uuid.UUID(up_png.json()["id"])
        pdf_id = uuid.UUID(up_pdf.json()["id"])

        for did in (png_id, pdf_id):
            db_session.add(
                DocumentShare(
                    document_id=did,
                    recipient_id=viewer_id,
                    granted_by_id=owner_id,
                    permission=SharePermission.VIEW,
                    status=ShareStatus.ACTIVE,
                )
            )
        db_session.commit()

        # Metadata shows effective VIEW permission
        meta = viewer_client.get(f"/api/documents/{png_id}")
        assert meta.status_code == 200
        assert meta.json()["my_permission"] == "VIEW"

        # Preview succeeds (PNG & PDF, with and without watermark)
        assert viewer_client.get(f"/api/documents/{png_id}/preview").status_code == 200
        wm_png = viewer_client.get(f"/api/documents/{png_id}/preview?watermark=true")
        assert wm_png.status_code == 200
        assert wm_png.headers.get("x-trustvault-watermarked") == "true"

        wm_pdf = viewer_client.get(f"/api/documents/{pdf_id}/preview?watermark=true")
        assert wm_pdf.status_code == 200
        assert wm_pdf.headers.get("x-trustvault-watermarked") == "true"
        assert len(PdfReader(io.BytesIO(wm_pdf.content)).pages) == 1

        # Download MUST strictly fail with 403 for VIEW-only share (including Range requests)
        assert viewer_client.get(f"/api/documents/{png_id}/download").status_code == 403
        assert (
            viewer_client.get(
                f"/api/documents/{pdf_id}/download",
                headers={"Range": "bytes=0-10"},
            ).status_code
            == 403
        )


def test_download_permission_allows_view_and_download_but_blocks_delete(
    app, db_session: Session
) -> None:
    owner_client, owner_csrf, owner_id = _register_client(app, "d_owner@example.com")
    dl_client, dl_csrf, dl_id = _register_client(app, "d_recip@example.com")

    with owner_client, dl_client:
        up = owner_client.post(
            "/api/documents",
            headers={"X-CSRF-Token": owner_csrf},
            files={"file": ("report.txt", b"Downloadable report", "text/plain")},
        )
        assert up.status_code == 201
        doc_id = uuid.UUID(up.json()["id"])

        db_session.add(
            DocumentShare(
                document_id=doc_id,
                recipient_id=dl_id,
                granted_by_id=owner_id,
                permission=SharePermission.DOWNLOAD,
                status=ShareStatus.ACTIVE,
            )
        )
        db_session.commit()

        assert dl_client.get(f"/api/documents/{doc_id}/preview").status_code == 200
        dl_res = dl_client.get(f"/api/documents/{doc_id}/download")
        assert dl_res.status_code == 200
        assert dl_res.content == b"Downloadable report"

        # Recipient with DOWNLOAD share still cannot delete owner's document
        assert (
            dl_client.delete(
                f"/api/documents/{doc_id}", headers={"X-CSRF-Token": dl_csrf}
            ).status_code
            == 403
        )


def test_unauthorized_and_revoked_requests_reject_before_file_access_and_emit_events(
    app, db_session: Session, monkeypatch
) -> None:
    owner_client, owner_csrf, owner_id = _register_client(app, "r_owner@example.com")
    user_b, _, user_b_id = _register_client(app, "r_userb@example.com")
    unauth_client = TestClient(app)

    recorded_events: list[tuple[str, AuditOutcome]] = []

    def _capture_sink(
        _db,
        _actor_id,
        action,
        outcome,
        _document_id,
        _target_user_id,
        _ip_address,
        _details,
    ) -> None:
        recorded_events.append((action, outcome))

    previous_sink = audit_hook.get_audit_sink()
    audit_hook.register_audit_sink(_capture_sink)
    try:
        with owner_client, user_b, unauth_client:
            up = owner_client.post(
                "/api/documents",
                headers={"X-CSRF-Token": owner_csrf},
                files={"file": ("secret.txt", b"Top Secret Data", "text/plain")},
            )
            assert up.status_code == 201
            doc_id = uuid.UUID(up.json()["id"])

            # Unauthenticated requests fail with 401
            assert unauth_client.get(f"/api/documents/{doc_id}/preview").status_code == 401
            assert unauth_client.get(f"/api/documents/{doc_id}/download").status_code == 401

            # Grant then revoke share
            share = DocumentShare(
                document_id=doc_id,
                recipient_id=user_b_id,
                granted_by_id=owner_id,
                permission=SharePermission.DOWNLOAD,
                status=ShareStatus.ACTIVE,
            )
            db_session.add(share)
            db_session.commit()

            assert user_b.get(f"/api/documents/{doc_id}/preview").status_code == 200

            # Revoke in DB
            share.status = ShareStatus.REVOKED
            share.revoked_at = datetime.now(timezone.utc)
            share.revoked_by_id = owner_id
            db_session.commit()

            # Spy on PrivateStorageService.resolve_safe_path to guarantee file is never touched on denial
            def _fail_if_touched(*args, **kwargs):
                raise AssertionError("Private storage was accessed for an unauthorized request!")

            monkeypatch.setattr(PrivateStorageService, "resolve_safe_path", _fail_if_touched)

            assert user_b.get(f"/api/documents/{doc_id}/preview").status_code == 403
            assert (
                user_b.get(
                    f"/api/documents/{doc_id}/preview",
                    headers={"Range": "bytes=0-3"},
                ).status_code
                == 403
            )
            assert user_b.get(f"/api/documents/{doc_id}/download").status_code == 403

            # Guessed nonexistent document ID -> 404 without touching storage
            assert (
                user_b.get(f"/api/documents/{uuid.uuid4()}/download").status_code == 404
            )

        assert ("ACCESS_DENIED", AuditOutcome.FAILURE) in recorded_events
        assert ("VIEW", AuditOutcome.SUCCESS) in recorded_events
    finally:
        audit_hook.register_audit_sink(previous_sink)
