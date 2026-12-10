"""Append-only, SHA-256 hash-chained audit system with external-key HMAC checkpoints."""

import hashlib
import hmac
import json
import threading
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import asc, desc, or_, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.models.audit import (
    GENESIS_HASH,
    AuditChainHead,
    AuditCheckpoint,
    AuditEvent,
)
from app.models.document import Document
from app.models.enums import AuditAction, AuditOutcome, UserRole
from app.models.user import User
from app.schemas.audit import AuditEventResponse, AuditIntegrityReport
from app.security.authorization import DocumentAction, authorize_document_access
from app.security.rate_limit import ensure_utc

CHECKPOINT_INTERVAL = 10
_SQLITE_CHAIN_LOCK = threading.Lock()


def _format_utc_canonical(dt: datetime) -> str:
    return ensure_utc(dt).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def compute_event_hash(
    *,
    event_id: uuid.UUID,
    seq_num: int,
    actor_id: uuid.UUID | None,
    action: str,
    document_id: uuid.UUID | None,
    target_user_id: uuid.UUID | None,
    outcome: AuditOutcome,
    details: dict[str, Any],
    ip_address: str | None,
    occurred_at: datetime,
    prev_hash: str,
) -> str:
    """Compute canonical SHA-256 hash linking an audit record to prev_hash."""
    canonical_payload = {
        "id": str(event_id),
        "seq_num": seq_num,
        "actor_id": str(actor_id) if actor_id else None,
        "action": action,
        "document_id": str(document_id) if document_id else None,
        "target_user_id": str(target_user_id) if target_user_id else None,
        "outcome": outcome.value,
        "details": details,
        "ip_address": ip_address,
        "occurred_at": _format_utc_canonical(occurred_at),
        "prev_hash": prev_hash,
    }
    encoded = json.dumps(
        canonical_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compute_checkpoint_hmac(
    seq_num: int, event_hash: str, hmac_key: str
) -> str:
    """Compute HMAC-SHA256 over (seq_num, event_hash) using external key."""
    msg = f"{seq_num}:{event_hash}".encode("utf-8")
    return hmac.new(
        hmac_key.encode("utf-8"), msg, hashlib.sha256
    ).hexdigest()


def _sanitize_details(details: dict[str, Any] | None) -> dict[str, Any]:
    """Ensure sensitive secrets/tokens/paths are never recorded in audit details."""
    if not details:
        return {}
    blocked_keys = {"password", "password_hash", "token", "csrf_token", "storage_key", "path"}
    return {
        str(k): v
        for k, v in details.items()
        if str(k).lower() not in blocked_keys
    }


def _append_event_in_session(
    db: Session,
    *,
    actor_id: uuid.UUID | None,
    action: str,
    outcome: AuditOutcome,
    document_id: uuid.UUID | None,
    target_user_id: uuid.UUID | None,
    ip_address: str | None,
    details: dict[str, Any] | None,
    settings: Settings,
) -> AuditEvent:
    head_stmt = select(AuditChainHead).where(AuditChainHead.id == 1)
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        head_stmt = head_stmt.with_for_update()

    head = db.scalar(head_stmt)
    if head is None:
        head = AuditChainHead(id=1, last_seq=0, last_hash=GENESIS_HASH)
        db.add(head)
        db.flush()

    next_seq = head.last_seq + 1
    prev_hash = head.last_hash
    event_id = uuid.uuid4()
    now = datetime.now(timezone.utc)
    safe_details = _sanitize_details(details)

    event_hash = compute_event_hash(
        event_id=event_id,
        seq_num=next_seq,
        actor_id=actor_id,
        action=action,
        document_id=document_id,
        target_user_id=target_user_id,
        outcome=outcome,
        details=safe_details,
        ip_address=ip_address,
        occurred_at=now,
        prev_hash=prev_hash,
    )

    event = AuditEvent(
        id=event_id,
        seq_num=next_seq,
        actor_id=actor_id,
        action=action,
        document_id=document_id,
        target_user_id=target_user_id,
        outcome=outcome,
        details=safe_details,
        ip_address=ip_address[:64] if ip_address else None,
        occurred_at=now,
        prev_hash=prev_hash,
        event_hash=event_hash,
    )
    db.add(event)

    head.last_seq = next_seq
    head.last_hash = event_hash
    head.updated_at = now

    if next_seq % CHECKPOINT_INTERVAL == 0:
        checkpoint = AuditCheckpoint(
            seq_num=next_seq,
            event_hash=event_hash,
            hmac_signature=compute_checkpoint_hmac(
                next_seq, event_hash, settings.AUDIT_CHECKPOINT_HMAC_KEY
            ),
            created_at=now,
        )
        db.add(checkpoint)

    db.flush()
    return event


def append_audit_event(
    db: Session,
    *,
    actor_id: uuid.UUID | None,
    action: str,
    outcome: AuditOutcome,
    document_id: uuid.UUID | None = None,
    target_user_id: uuid.UUID | None = None,
    ip_address: str | None = None,
    details: dict[str, Any] | None = None,
    settings: Settings | None = None,
    isolated: bool = False,
) -> AuditEvent:
    """
    Append exactly one hash-chained audit event.
    - For normal business operations (`isolated=False`), appends within `db` so the
      audit log and business state commit atomically together.
    - For denial events before raising HTTPException (`isolated=True`), commits in an
      isolated session so request rollback never erases denied security attempts.
    """
    cfg = settings or get_settings()
    is_sqlite = db.bind is not None and db.bind.dialect.name == "sqlite"

    def _run(target_db: Session) -> AuditEvent:
        return _append_event_in_session(
            target_db,
            actor_id=actor_id,
            action=action,
            outcome=outcome,
            document_id=document_id,
            target_user_id=target_user_id,
            ip_address=ip_address,
            details=details,
            settings=cfg,
        )

    if isolated:
        bind = db.get_bind()
        factory = sessionmaker(
            bind=bind, autoflush=False, autocommit=False, expire_on_commit=False
        )
        if is_sqlite:
            with _SQLITE_CHAIN_LOCK:
                iso_db = factory()
                try:
                    ev = _run(iso_db)
                    iso_db.commit()
                    return ev
                except Exception:
                    iso_db.rollback()
                    raise
                finally:
                    iso_db.close()
        iso_db = factory()
        try:
            ev = _run(iso_db)
            iso_db.commit()
            return ev
        except Exception:
            iso_db.rollback()
            raise
        finally:
            iso_db.close()

    if is_sqlite:
        with _SQLITE_CHAIN_LOCK:
            return _run(db)
    return _run(db)


def make_audit_hook_sink(settings: Settings):
    """Build a settings-bound audit hook sink for FastAPI app wiring."""

    def _sink(
        db: Session,
        actor_id: uuid.UUID | None,
        action: str,
        outcome: AuditOutcome,
        document_id: uuid.UUID | None,
        target_user_id: uuid.UUID | None,
        ip_address: str | None,
        details: dict[str, Any] | None,
    ) -> None:
        isolated = outcome == AuditOutcome.FAILURE and action in {
            AuditAction.ACCESS_DENIED.value,
            AuditAction.SHARE_DENIED.value,
            AuditAction.REVOKE_DENIED.value,
            AuditAction.DELETE_DENIED.value,
            AuditAction.AUDIT_DENIED.value,
        }
        append_audit_event(
            db,
            actor_id=actor_id,
            action=action,
            outcome=outcome,
            document_id=document_id,
            target_user_id=target_user_id,
            ip_address=ip_address,
            details=details,
            settings=settings,
            isolated=isolated,
        )
        # For authorized VIEW / DOWNLOAD streaming, commit the audit event before streaming begins
        if outcome == AuditOutcome.SUCCESS and action in {
            AuditAction.VIEW.value,
            AuditAction.DOWNLOAD.value,
        }:
            db.commit()

    return _sink


def audit_hook_sink(
    db: Session,
    actor_id: uuid.UUID | None,
    action: str,
    outcome: AuditOutcome,
    document_id: uuid.UUID | None,
    target_user_id: uuid.UUID | None,
    ip_address: str | None,
    details: dict[str, Any] | None,
) -> None:
    """Default settings audit hook sink."""
    make_audit_hook_sink(get_settings())(
        db,
        actor_id,
        action,
        outcome,
        document_id,
        target_user_id,
        ip_address,
        details,
    )


def create_manual_checkpoint(
    db: Session,
    settings: Settings | None = None,
) -> AuditCheckpoint | None:
    """Create an HMAC-signed checkpoint for the latest audit chain head."""
    cfg = settings or get_settings()
    head = db.get(AuditChainHead, 1)
    if head is None or head.last_seq == 0:
        return None

    existing = db.scalar(
        select(AuditCheckpoint).where(AuditCheckpoint.seq_num == head.last_seq)
    )
    if existing is not None:
        return existing

    cp = AuditCheckpoint(
        seq_num=head.last_seq,
        event_hash=head.last_hash,
        hmac_signature=compute_checkpoint_hmac(
            head.last_seq, head.last_hash, cfg.AUDIT_CHECKPOINT_HMAC_KEY
        ),
    )
    db.add(cp)
    db.commit()
    db.refresh(cp)
    return cp


def verify_audit_chain(
    db: Session,
    settings: Settings | None = None,
) -> AuditIntegrityReport:
    """
    Verify cryptographic integrity of the entire audit chain and HMAC checkpoints:
    - Continuous sequence numbers 1..N (detects deletions/gaps/reordering)
    - prev_hash == prior event_hash (detects chain breaks/reordering)
    - Recomputed SHA-256 == stored event_hash (detects field tampering)
    - audit_chain_head matches final sequence and hash
    - Every HMAC checkpoint matches event_hash and external-key HMAC signature
    """
    cfg = settings or get_settings()
    events = list(db.scalars(select(AuditEvent).order_by(asc(AuditEvent.seq_num))))
    checkpoints = list(
        db.scalars(select(AuditCheckpoint).order_by(asc(AuditCheckpoint.seq_num)))
    )
    head = db.get(AuditChainHead, 1)

    expected_seq = 1
    expected_prev_hash = GENESIS_HASH
    events_by_seq: dict[int, AuditEvent] = {}

    for ev in events:
        if ev.seq_num != expected_seq:
            return AuditIntegrityReport(
                is_valid=False,
                total_events=len(events),
                latest_seq=head.last_seq if head else 0,
                latest_hash=head.last_hash if head else GENESIS_HASH,
                verified_checkpoints=0,
                failure_reason=f"Sequence gap or reordering detected: expected seq {expected_seq}, got {ev.seq_num}.",
                corrupted_seq_num=ev.seq_num,
            )

        if ev.prev_hash != expected_prev_hash:
            return AuditIntegrityReport(
                is_valid=False,
                total_events=len(events),
                latest_seq=head.last_seq if head else 0,
                latest_hash=head.last_hash if head else GENESIS_HASH,
                verified_checkpoints=0,
                failure_reason=f"Hash chain break at seq {ev.seq_num}: prev_hash mismatch.",
                corrupted_seq_num=ev.seq_num,
            )

        recomputed = compute_event_hash(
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
            prev_hash=ev.prev_hash,
        )
        if not hmac.compare_digest(recomputed, ev.event_hash):
            return AuditIntegrityReport(
                is_valid=False,
                total_events=len(events),
                latest_seq=head.last_seq if head else 0,
                latest_hash=head.last_hash if head else GENESIS_HASH,
                verified_checkpoints=0,
                failure_reason=f"Payload tampering detected at seq {ev.seq_num}: event_hash mismatch.",
                corrupted_seq_num=ev.seq_num,
            )

        events_by_seq[ev.seq_num] = ev
        expected_prev_hash = ev.event_hash
        expected_seq += 1

    if head is not None:
        if head.last_seq != len(events) or head.last_hash != expected_prev_hash:
            return AuditIntegrityReport(
                is_valid=False,
                total_events=len(events),
                latest_seq=head.last_seq,
                latest_hash=head.last_hash,
                verified_checkpoints=0,
                failure_reason="Audit chain head does not match stored events (possible tail truncation).",
                corrupted_seq_num=head.last_seq,
            )

    verified_cp_count = 0
    for cp in checkpoints:
        expected_sig = compute_checkpoint_hmac(
            cp.seq_num, cp.event_hash, cfg.AUDIT_CHECKPOINT_HMAC_KEY
        )
        if not hmac.compare_digest(expected_sig, cp.hmac_signature):
            return AuditIntegrityReport(
                is_valid=False,
                total_events=len(events),
                latest_seq=head.last_seq if head else 0,
                latest_hash=head.last_hash if head else GENESIS_HASH,
                verified_checkpoints=verified_cp_count,
                failure_reason=f"Checkpoint HMAC signature invalid at seq {cp.seq_num}.",
                corrupted_seq_num=cp.seq_num,
            )
        matched_event = events_by_seq.get(cp.seq_num)
        if matched_event is None or not hmac.compare_digest(
            matched_event.event_hash, cp.event_hash
        ):
            return AuditIntegrityReport(
                is_valid=False,
                total_events=len(events),
                latest_seq=head.last_seq if head else 0,
                latest_hash=head.last_hash if head else GENESIS_HASH,
                verified_checkpoints=verified_cp_count,
                failure_reason=f"Checkpoint hash mismatch at seq {cp.seq_num} (possible full-chain rewrite).",
                corrupted_seq_num=cp.seq_num,
            )
        verified_cp_count += 1

    return AuditIntegrityReport(
        is_valid=True,
        total_events=len(events),
        latest_seq=len(events),
        latest_hash=expected_prev_hash,
        verified_checkpoints=verified_cp_count,
        failure_reason=None,
        corrupted_seq_num=None,
    )


def _enrich_events(
    db: Session, events: list[AuditEvent]
) -> list[AuditEventResponse]:
    user_ids = {
        uid
        for ev in events
        for uid in (ev.actor_id, ev.target_user_id)
        if uid is not None
    }
    doc_ids = {ev.document_id for ev in events if ev.document_id is not None}

    user_emails: dict[uuid.UUID, str] = {}
    if user_ids:
        for uid, email in db.execute(
            select(User.id, User.email).where(User.id.in_(user_ids))
        ):
            user_emails[uid] = email

    doc_titles: dict[uuid.UUID, str] = {}
    if doc_ids:
        for did, title in db.execute(
            select(Document.id, Document.title).where(Document.id.in_(doc_ids))
        ):
            doc_titles[did] = title

    return [
        AuditEventResponse(
            id=ev.id,
            seq_num=ev.seq_num,
            actor_id=ev.actor_id,
            actor_email=user_emails.get(ev.actor_id) if ev.actor_id else None,
            action=ev.action,
            document_id=ev.document_id,
            document_title=doc_titles.get(ev.document_id) if ev.document_id else None,
            target_user_id=ev.target_user_id,
            target_user_email=user_emails.get(ev.target_user_id)
            if ev.target_user_id
            else None,
            outcome=ev.outcome,
            details=ev.details or {},
            ip_address=ev.ip_address,
            occurred_at=ev.occurred_at,
            prev_hash=ev.prev_hash,
            event_hash=ev.event_hash,
        )
        for ev in events
    ]


def list_scoped_audit_events(
    db: Session,
    *,
    current_user: User,
    document_id: uuid.UUID | None = None,
    action: str | None = None,
    outcome: AuditOutcome | None = None,
    limit: int = 100,
) -> list[AuditEventResponse]:
    """
    List audit events strictly scoped to the caller's authorized visibility:
    - ADMIN sees all matching events.
    - Standard USER sees events for documents they own OR events where they are the actor.
    """
    stmt = select(AuditEvent)

    if current_user.role != UserRole.ADMIN:
        owned_doc_ids = select(Document.id).where(Document.owner_id == current_user.id)
        stmt = stmt.where(
            or_(
                AuditEvent.document_id.in_(owned_doc_ids),
                AuditEvent.actor_id == current_user.id,
            )
        )

    if document_id is not None:
        stmt = stmt.where(AuditEvent.document_id == document_id)
    if action:
        stmt = stmt.where(AuditEvent.action == action.strip().upper())
    if outcome is not None:
        stmt = stmt.where(AuditEvent.outcome == outcome)

    events = list(
        db.scalars(
            stmt.order_by(desc(AuditEvent.seq_num)).limit(min(limit, 500))
        )
    )
    return _enrich_events(db, events)


def list_document_timeline(
    db: Session,
    *,
    document_id: uuid.UUID,
    current_user: User,
    ip_address: str | None = None,
) -> list[AuditEventResponse]:
    """Return chronological Dynamic Access Timeline for an owned/admin-accessible document."""
    authorize_document_access(
        db,
        document_id=document_id,
        actor=current_user,
        action=DocumentAction.AUDIT_VIEW,
        ip_address=ip_address,
        record_success_event=False,
    )
    events = list(
        db.scalars(
            select(AuditEvent)
            .where(AuditEvent.document_id == document_id)
            .order_by(asc(AuditEvent.seq_num))
        )
    )
    return _enrich_events(db, events)
