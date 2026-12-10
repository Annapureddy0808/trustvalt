"""G5 — Mandatory Security Acceptance Tests: Audit Log Integrity & Tamper Detection."""

import os
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import asc, create_engine, select, text
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.audit import AuditEvent
from app.models.enums import AuditAction, AuditOutcome
from app.services.audit_service import append_audit_event, verify_audit_chain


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


def test_g5_every_required_operation_logs_exact_single_event(
    app, db_session: Session, test_settings: Settings
) -> None:
    alice, csrf_a, alice_id = _register(app, "g5_alice@example.com")
    bob, _, bob_id = _register(app, "g5_bob@example.com")

    with alice, bob:
        # Login
        login = alice.post(
            "/api/auth/login",
            json={"email": "g5_alice@example.com", "password": "Sup3rStrong!Pass99"},
        )
        assert login.status_code == 200
        csrf_a = login.json()["csrf_token"]

        # Upload
        up = alice.post(
            "/api/documents",
            headers={"X-CSRF-Token": csrf_a},
            files={"file": ("g5.txt", b"Audit integrity payload", "text/plain")},
        )
        assert up.status_code == 201
        doc_id = up.json()["id"]

        # Share
        sh = alice.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": csrf_a},
            json={"recipient_id": str(bob_id), "permission": "VIEW"},
        )
        assert sh.status_code == 201
        share_id = sh.json()["id"]

        # View (success) + Download (denied)
        assert bob.get(f"/api/documents/{doc_id}/preview").status_code == 200
        assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403

        # Revoke + Owner Download + Delete + Logout
        assert (
            alice.post(
                f"/api/documents/{doc_id}/shares/{share_id}/revoke",
                headers={"X-CSRF-Token": csrf_a},
            ).status_code
            == 200
        )
        assert alice.get(f"/api/documents/{doc_id}/download").status_code == 200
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

    events = list(db_session.scalars(select(AuditEvent).order_by(asc(AuditEvent.seq_num))))
    assert [(e.action, e.outcome) for e in events] == [
        (AuditAction.REGISTER.value, AuditOutcome.SUCCESS),
        (AuditAction.REGISTER.value, AuditOutcome.SUCCESS),
        (AuditAction.LOGIN.value, AuditOutcome.SUCCESS),
        (AuditAction.UPLOAD.value, AuditOutcome.SUCCESS),
        (AuditAction.SHARE.value, AuditOutcome.SUCCESS),
        (AuditAction.VIEW.value, AuditOutcome.SUCCESS),
        (AuditAction.ACCESS_DENIED.value, AuditOutcome.FAILURE),
        (AuditAction.REVOKE.value, AuditOutcome.SUCCESS),
        (AuditAction.DOWNLOAD.value, AuditOutcome.SUCCESS),
        (AuditAction.DELETE.value, AuditOutcome.SUCCESS),
        (AuditAction.LOGOUT.value, AuditOutcome.SUCCESS),
    ]

    # Verify actor, document, target_user, UTC timestamp, and hash linkage
    share_ev = next(e for e in events if e.action == AuditAction.SHARE.value)
    assert share_ev.actor_id == alice_id
    assert share_ev.document_id == uuid.UUID(doc_id)
    assert share_ev.target_user_id == bob_id
    assert share_ev.occurred_at is not None

    # Verify API verification endpoint passes
    with bob:
        verify_res = bob.get("/api/audit/verify")
        assert verify_res.status_code == 200
        assert verify_res.json()["is_valid"] is True


def test_g5_app_role_cannot_update_or_delete_audit(
    app, db_session: Session
) -> None:
    alice, _, _ = _register(app, "g5_imm@example.com")
    with alice:
        # Application API exposes zero mutation methods on audit logs
        assert alice.put("/api/audit/events").status_code == 405
        assert alice.patch("/api/audit/events").status_code == 405
        assert alice.delete("/api/audit/events").status_code == 405

    # Direct DB mutation via application DB session is blocked by trigger
    with pytest.raises(DBAPIError):
        db_session.execute(
            text("UPDATE audit_events SET action = 'TAMPERED' WHERE seq_num = 1")
        )
    db_session.rollback()

    with pytest.raises(DBAPIError):
        db_session.execute(text("DELETE FROM audit_events WHERE seq_num = 1"))
    db_session.rollback()

    # If live PostgreSQL app role URL is configured, verify least-privilege role denial too
    pg_app_url = os.getenv("TEST_DATABASE_URL")
    if pg_app_url and pg_app_url.startswith("postgresql"):
        app_engine = create_engine(pg_app_url, future=True)
        with app_engine.begin() as conn:
            with pytest.raises((ProgrammingError, DBAPIError)):
                conn.execute(text("DELETE FROM audit_events WHERE seq_num = 1"))
        app_engine.dispose()


def test_g5_hash_chain_detects_tampering_and_reordering(
    app, db_session: Session, test_settings: Settings
) -> None:
    alice, csrf_a, _ = _register(app, "g5_chain@example.com")
    with alice:
        for idx in range(3):
            alice.post(
                "/api/documents",
                headers={"X-CSRF-Token": csrf_a},
                files={"file": (f"c{idx}.txt", b"data", "text/plain")},
            )

    assert verify_audit_chain(db_session, test_settings).is_valid is True

    # Simulate trigger bypass to test hash-chain detection of alteration, reordering, and deletion
    db_session.execute(text("DROP TRIGGER IF EXISTS trg_sqlite_audit_no_update"))
    db_session.execute(text("DROP TRIGGER IF EXISTS trg_sqlite_audit_no_delete"))
    db_session.commit()

    # 1. Reorder seq_num 2 and 3 (temporarily using seq 999 to satisfy unique constraint)
    db_session.execute(text("UPDATE audit_events SET seq_num = 999 WHERE seq_num = 2"))
    db_session.execute(text("UPDATE audit_events SET seq_num = 2 WHERE seq_num = 3"))
    db_session.execute(text("UPDATE audit_events SET seq_num = 3 WHERE seq_num = 999"))
    db_session.commit()
    db_session.expire_all()
    reordered = verify_audit_chain(db_session, test_settings)
    assert reordered.is_valid is False

    # Restore order
    db_session.execute(text("UPDATE audit_events SET seq_num = 999 WHERE seq_num = 2"))
    db_session.execute(text("UPDATE audit_events SET seq_num = 2 WHERE seq_num = 3"))
    db_session.execute(text("UPDATE audit_events SET seq_num = 3 WHERE seq_num = 999"))
    db_session.commit()
    db_session.expire_all()
    assert verify_audit_chain(db_session, test_settings).is_valid is True

    # 2. Alter payload field
    db_session.execute(
        text("UPDATE audit_events SET outcome = 'FAILURE' WHERE seq_num = 2")
    )
    db_session.commit()
    db_session.expire_all()
    altered = verify_audit_chain(db_session, test_settings)
    assert altered.is_valid is False
    assert altered.corrupted_seq_num == 2

    # Restore outcome and test deleted entry detection
    db_session.execute(
        text("UPDATE audit_events SET outcome = 'SUCCESS' WHERE seq_num = 2")
    )
    db_session.execute(text("DELETE FROM audit_events WHERE seq_num = 3"))
    db_session.commit()
    db_session.expire_all()
    deleted = verify_audit_chain(db_session, test_settings)
    assert deleted.is_valid is False


def test_g5_concurrent_audit_writes_preserve_linear_chain(
    db_session_factory, test_settings: Settings
) -> None:
    def _worker(idx: int) -> None:
        db = db_session_factory()
        try:
            append_audit_event(
                db,
                actor_id=None,
                action=AuditAction.LOGIN_FAILED.value,
                outcome=AuditOutcome.FAILURE,
                details={"worker": idx},
                settings=test_settings,
                isolated=True,
            )
        finally:
            db.close()

    with ThreadPoolExecutor(max_workers=6) as pool:
        for fut in [pool.submit(_worker, i) for i in range(12)]:
            fut.result()

    db = db_session_factory()
    try:
        report = verify_audit_chain(db, test_settings)
        assert report.is_valid is True
        assert report.total_events == 12
    finally:
        db.close()
