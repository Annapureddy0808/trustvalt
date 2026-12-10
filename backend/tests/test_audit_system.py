"""Phase 7 tests for append-only hash-chained audit logging, HMAC checkpoints, and tamper detection."""

import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import asc, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.audit import AuditChainHead, AuditCheckpoint, AuditEvent
from app.models.enums import AuditAction, AuditOutcome, UserRole
from app.models.user import User
from app.services.audit_service import (
    append_audit_event,
    compute_event_hash,
    verify_audit_chain,
)


def _register_user(app, email: str) -> tuple[TestClient, str, uuid.UUID]:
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


def test_every_security_operation_creates_exactly_one_valid_audit_event(
    app, db_session: Session, test_settings: Settings
) -> None:
    alice, alice_csrf, alice_id = _register_user(app, "aud_alice@example.com")
    bob, bob_csrf, bob_id = _register_user(app, "aud_bob@example.com")

    with alice, bob:
        # Failed login + successful login
        bad_login = alice.post(
            "/api/auth/login",
            json={"email": "aud_alice@example.com", "password": "WrongPassword123!"},
        )
        assert bad_login.status_code == 401
        ok_login = alice.post(
            "/api/auth/login",
            json={"email": "aud_alice@example.com", "password": "Sup3rStrong!Pass99"},
        )
        assert ok_login.status_code == 200
        alice_csrf = ok_login.json()["csrf_token"]

        # Upload
        up = alice.post(
            "/api/documents",
            headers={"X-CSRF-Token": alice_csrf},
            files={"file": ("audit_doc.txt", b"Audited bytes", "text/plain")},
        )
        assert up.status_code == 201
        doc_id = up.json()["id"]

        # Share VIEW with Bob
        share = alice.post(
            f"/api/documents/{doc_id}/shares",
            headers={"X-CSRF-Token": alice_csrf},
            json={"recipient_id": str(bob_id), "permission": "VIEW"},
        )
        assert share.status_code == 201
        share_id = share.json()["id"]

        # Bob previews (VIEW success) and attempts download (ACCESS_DENIED failure)
        assert bob.get(f"/api/documents/{doc_id}/preview").status_code == 200
        assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403

        # Bob attempts share & delete (SHARE_DENIED & DELETE_DENIED)
        assert (
            bob.post(
                f"/api/documents/{doc_id}/shares",
                headers={"X-CSRF-Token": bob_csrf},
                json={"recipient_id": str(alice_id), "permission": "VIEW"},
            ).status_code
            == 403
        )
        assert (
            bob.delete(
                f"/api/documents/{doc_id}", headers={"X-CSRF-Token": bob_csrf}
            ).status_code
            == 403
        )

        # Alice revokes, downloads, deletes, and logs out
        assert (
            alice.post(
                f"/api/documents/{doc_id}/shares/{share_id}/revoke",
                headers={"X-CSRF-Token": alice_csrf},
            ).status_code
            == 200
        )
        assert alice.get(f"/api/documents/{doc_id}/download").status_code == 200
        assert (
            alice.delete(
                f"/api/documents/{doc_id}", headers={"X-CSRF-Token": alice_csrf}
            ).status_code
            == 200
        )
        assert (
            alice.post("/api/auth/logout", headers={"X-CSRF-Token": alice_csrf}).status_code
            == 200
        )

    events = list(db_session.scalars(select(AuditEvent).order_by(asc(AuditEvent.seq_num))))
    action_outcomes = [(e.action, e.outcome) for e in events]

    expected_sequence = [
        (AuditAction.REGISTER.value, AuditOutcome.SUCCESS),
        (AuditAction.REGISTER.value, AuditOutcome.SUCCESS),
        (AuditAction.LOGIN_FAILED.value, AuditOutcome.FAILURE),
        (AuditAction.LOGIN.value, AuditOutcome.SUCCESS),
        (AuditAction.UPLOAD.value, AuditOutcome.SUCCESS),
        (AuditAction.SHARE.value, AuditOutcome.SUCCESS),
        (AuditAction.VIEW.value, AuditOutcome.SUCCESS),
        (AuditAction.ACCESS_DENIED.value, AuditOutcome.FAILURE),
        (AuditAction.SHARE_DENIED.value, AuditOutcome.FAILURE),
        (AuditAction.DELETE_DENIED.value, AuditOutcome.FAILURE),
        (AuditAction.REVOKE.value, AuditOutcome.SUCCESS),
        (AuditAction.DOWNLOAD.value, AuditOutcome.SUCCESS),
        (AuditAction.DELETE.value, AuditOutcome.SUCCESS),
        (AuditAction.LOGOUT.value, AuditOutcome.SUCCESS),
    ]
    assert action_outcomes == expected_sequence

    # Verify automatic checkpoint was generated at event #10
    cps = list(db_session.scalars(select(AuditCheckpoint)))
    assert len(cps) == 1
    assert cps[0].seq_num == 10

    # Full chain and checkpoint verification passes
    report = verify_audit_chain(db_session, test_settings)
    assert report.is_valid is True
    assert report.total_events == len(expected_sequence)
    assert report.verified_checkpoints == 1


def test_audit_immutability_and_hash_chain_tamper_detection(
    app, db_session: Session, test_settings: Settings
) -> None:
    alice, alice_csrf, alice_id = _register_user(app, "tamper_alice@example.com")
    with alice:
        # No application-level mutation routes exist for audit logs
        assert alice.delete("/api/audit/events").status_code == 405
        assert alice.put("/api/audit/events").status_code == 405

        for idx in range(3):
            alice.post(
                "/api/documents",
                headers={"X-CSRF-Token": alice_csrf},
                files={"file": (f"f{idx}.txt", b"payload", "text/plain")},
            )

        # Promote Alice to ADMIN to create a manual checkpoint
        user = db_session.get(User, alice_id)
        assert user is not None
        user.role = UserRole.ADMIN
        db_session.commit()

        cp_res = alice.post(
            "/api/audit/checkpoints", headers={"X-CSRF-Token": alice_csrf}
        )
        assert cp_res.status_code == 201

    # DB triggers block direct UPDATE / DELETE
    with pytest.raises(DBAPIError):
        db_session.execute(
            text("UPDATE audit_events SET action = 'FORGED' WHERE seq_num = 1")
        )
    db_session.rollback()

    with pytest.raises(DBAPIError):
        db_session.execute(text("DELETE FROM audit_events WHERE seq_num = 2"))
    db_session.rollback()

    # Simulate privileged DBA bypassing triggers: field tampering must be detected
    db_session.execute(text("DROP TRIGGER IF EXISTS trg_sqlite_audit_no_update"))
    db_session.execute(text("DROP TRIGGER IF EXISTS trg_sqlite_audit_no_delete"))
    db_session.commit()

    # 1. Alter event field -> hash verification fails at seq 1
    db_session.execute(
        text("UPDATE audit_events SET action = 'FORGED' WHERE seq_num = 1")
    )
    db_session.commit()
    db_session.expire_all()
    report_altered = verify_audit_chain(db_session, test_settings)
    assert report_altered.is_valid is False
    assert report_altered.corrupted_seq_num == 1
    assert "tampering" in (report_altered.failure_reason or "").lower()

    # Restore seq 1 action and verify chain is valid again
    db_session.execute(
        text("UPDATE audit_events SET action = 'REGISTER' WHERE seq_num = 1")
    )
    db_session.commit()
    db_session.expire_all()
    assert verify_audit_chain(db_session, test_settings).is_valid is True

    # 2. Simulate full-chain rewrite by a DBA without AUDIT_CHECKPOINT_HMAC_KEY
    ev1 = db_session.scalar(select(AuditEvent).where(AuditEvent.seq_num == 1))
    assert ev1 is not None
    db_session.execute(
        text("UPDATE audit_events SET action = 'FORGED' WHERE seq_num = 1")
    )
    db_session.commit()
    db_session.expire_all()
    # Recompute hashes from seq 1..N as a DBA might try to do
    events = list(db_session.scalars(select(AuditEvent).order_by(asc(AuditEvent.seq_num))))
    prev = "0" * 64
    for ev in events:
        new_hash = compute_event_hash(
            event_id=ev.id,
            seq_num=ev.seq_num,
            actor_id=ev.actor_id,
            action=ev.action,
            document_id=ev.document_id,
            target_user_id=ev.target_user_id,
            outcome=ev.outcome,
            details=ev.details or {},
            ip_address=ev.ip_address,
            occurred_at=ev.occurred_at,
            prev_hash=prev,
        )
        db_session.execute(
            text(
                "UPDATE audit_events SET prev_hash = :p, event_hash = :h WHERE seq_num = :s"
            ),
            {"p": prev, "h": new_hash, "s": ev.seq_num},
        )
        prev = new_hash
    db_session.execute(
        text("UPDATE audit_chain_head SET last_hash = :h WHERE id = 1"),
        {"h": prev},
    )
    db_session.commit()
    db_session.expire_all()

    # External-key HMAC checkpoint catches the full-chain rewrite!
    report_rewritten = verify_audit_chain(db_session, test_settings)
    assert report_rewritten.is_valid is False
    assert "checkpoint" in (report_rewritten.failure_reason or "").lower()

    # 3. Sequence gap (deleted middle row) detected
    db_session.execute(text("DELETE FROM audit_events WHERE seq_num = 2"))
    db_session.commit()
    report_gap = verify_audit_chain(db_session, test_settings)
    assert report_gap.is_valid is False
    assert "gap" in (report_gap.failure_reason or "").lower()


def test_audit_scoping_timeline_and_activity_dashboard(app) -> None:
    alice, alice_csrf, _ = _register_user(app, "scope_alice@example.com")
    bob, _, bob_id = _register_user(app, "scope_bob@example.com")

    with alice, bob:
        up = alice.post(
            "/api/documents",
            headers={"X-CSRF-Token": alice_csrf},
            data={"title": "Scoped Ledger"},
            files={"file": ("ledger.txt", b"Private ledger", "text/plain")},
        )
        doc_id = up.json()["id"]

        # Bob attempts unauthorized view -> recorded as ACCESS_DENIED
        assert bob.get(f"/api/documents/{doc_id}/preview").status_code == 403

        # Bob cannot view Alice's document timeline (403)
        assert bob.get(f"/api/documents/{doc_id}/timeline").status_code == 403

        # Alice can view her document's timeline and sees UPLOAD + Bob's ACCESS_DENIED + AUDIT_DENIED
        tl = alice.get(f"/api/documents/{doc_id}/timeline")
        assert tl.status_code == 200
        tl_actions = [e["action"] for e in tl.json()]
        assert "UPLOAD" in tl_actions
        assert "ACCESS_DENIED" in tl_actions
        assert "AUDIT_DENIED" in tl_actions

        # Bob's /api/audit/events must NOT contain Alice's UPLOAD event
        bob_audit = bob.get("/api/audit/events")
        assert bob_audit.status_code == 200
        assert bob_audit.json()["integrity"]["is_valid"] is True
        bob_actions = [
            (e["action"], e["document_id"]) for e in bob_audit.json()["items"]
        ]
        assert ("UPLOAD", doc_id) not in bob_actions

        # Activity summary endpoint works for owner
        act = alice.get("/api/audit/activity")
        assert act.status_code == 200
        assert act.json()["denied_access_attempts"] >= 2


def test_concurrent_audit_writes_preserve_linear_chain(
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
        futures = [pool.submit(_worker, i) for i in range(12)]
        for f in futures:
            f.result()

    db = db_session_factory()
    try:
        report = verify_audit_chain(db, test_settings)
        assert report.is_valid is True
        assert report.total_events == 12
        assert report.verified_checkpoints == 1
    finally:
        db.close()
