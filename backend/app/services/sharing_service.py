"""Document sharing, user lookup, and transactional immediate revocation service."""

import uuid
from datetime import datetime, timezone

from fastapi import HTTPException, status
from sqlalchemy import desc, or_, select
from sqlalchemy.orm import Session, joinedload

from app.models.document import Document, DocumentShare
from app.models.enums import AuditAction, AuditOutcome, SharePermission, ShareStatus
from app.models.user import User
from app.security.audit_hook import record_security_event
from app.security.authorization import DocumentAction, authorize_document_access


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _escape_like_pattern(raw: str) -> str:
    """Escape SQL LIKE wildcards before parameterized ILIKE matching."""
    return raw.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def search_registered_users(
    db: Session,
    *,
    query: str,
    current_user: User,
    limit: int = 20,
) -> list[User]:
    """Search active registered users by email or full name, excluding the requester."""
    cleaned = query.strip()
    if not cleaned:
        return []
    pattern = f"%{_escape_like_pattern(cleaned)}%"
    stmt = (
        select(User)
        .where(
            User.is_active.is_(True),
            User.id != current_user.id,
            or_(
                User.email.ilike(pattern, escape="\\"),
                User.full_name.ilike(pattern, escape="\\"),
            ),
        )
        .order_by(User.email.asc())
        .limit(min(limit, 50))
    )
    return list(db.scalars(stmt))


def _lock_document_for_share_mutation(db: Session, document_id: uuid.UUID) -> None:
    """Acquire row lock on parent document on PostgreSQL to serialize share/revoke mutations."""
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            select(Document.id).where(Document.id == document_id).with_for_update()
        ).first()


def grant_document_share(
    db: Session,
    *,
    document_id: uuid.UUID,
    actor: User,
    recipient_id: uuid.UUID,
    permission: SharePermission,
    ip_address: str | None = None,
) -> DocumentShare:
    """
    Grant VIEW or DOWNLOAD access to a registered user on an owned (or admin-authorized)
    document, enforcing transactional consistency and immediate permission state updates.
    """
    decision = authorize_document_access(
        db,
        document_id=document_id,
        actor=actor,
        action=DocumentAction.SHARE,
        ip_address=ip_address,
        record_success_event=False,
    )
    document = decision.document

    _lock_document_for_share_mutation(db, document.id)

    if recipient_id == document.owner_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Document owner already has full access.",
        )

    recipient = db.scalar(
        select(User).where(User.id == recipient_id, User.is_active.is_(True))
    )
    if recipient is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Recipient user not found.",
        )

    active_stmt = select(DocumentShare).where(
        DocumentShare.document_id == document.id,
        DocumentShare.recipient_id == recipient.id,
        DocumentShare.status == ShareStatus.ACTIVE,
        DocumentShare.revoked_at.is_(None),
    )
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        active_stmt = active_stmt.with_for_update()
    existing_active = db.scalar(active_stmt)

    now = _utcnow()
    if existing_active is not None:
        if existing_active.permission == permission:
            db.refresh(existing_active, attribute_names=["recipient"])
            return existing_active
        existing_active.status = ShareStatus.REVOKED
        existing_active.revoked_at = now
        existing_active.revoked_by_id = actor.id
        db.flush()

    share = DocumentShare(
        document_id=document.id,
        recipient_id=recipient.id,
        granted_by_id=actor.id,
        permission=permission,
        status=ShareStatus.ACTIVE,
        created_at=now,
        updated_at=now,
        revoked_at=None,
        revoked_by_id=None,
    )
    db.add(share)
    db.flush()

    record_security_event(
        db,
        actor_id=actor.id,
        action=AuditAction.SHARE.value,
        outcome=AuditOutcome.SUCCESS,
        document_id=document.id,
        target_user_id=recipient.id,
        ip_address=ip_address,
        details={
            "permission": permission.value,
            "share_id": str(share.id),
        },
    )
    db.commit()
    return db.scalar(
        select(DocumentShare)
        .options(
            joinedload(DocumentShare.recipient),
            joinedload(DocumentShare.document),
        )
        .where(DocumentShare.id == share.id)
    )


def revoke_document_share(
    db: Session,
    *,
    document_id: uuid.UUID,
    share_id: uuid.UUID,
    actor: User,
    ip_address: str | None = None,
) -> DocumentShare:
    """
    Immediately revoke an active share permission inside a database transaction.
    Subsequent view, preview, download, and range requests fail immediately.
    """
    decision = authorize_document_access(
        db,
        document_id=document_id,
        actor=actor,
        action=DocumentAction.REVOKE,
        ip_address=ip_address,
        record_success_event=False,
    )
    document = decision.document

    _lock_document_for_share_mutation(db, document.id)

    share_stmt = (
        select(DocumentShare)
        .options(
            joinedload(DocumentShare.recipient),
            joinedload(DocumentShare.document),
        )
        .where(
            DocumentShare.id == share_id,
            DocumentShare.document_id == document.id,
        )
    )
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        share_stmt = share_stmt.with_for_update()

    share = db.scalar(share_stmt)
    if share is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Share record not found.",
        )

    if share.status == ShareStatus.REVOKED:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Share access is already revoked.",
        )

    now = _utcnow()
    share.status = ShareStatus.REVOKED
    share.revoked_at = now
    share.revoked_by_id = actor.id
    share.updated_at = now
    db.flush()

    record_security_event(
        db,
        actor_id=actor.id,
        action=AuditAction.REVOKE.value,
        outcome=AuditOutcome.SUCCESS,
        document_id=document.id,
        target_user_id=share.recipient_id,
        ip_address=ip_address,
        details={
            "share_id": str(share.id),
            "previous_permission": share.permission.value,
        },
    )
    db.commit()
    db.refresh(share)
    return share


def list_document_shares(
    db: Session,
    *,
    document_id: uuid.UUID,
    actor: User,
    ip_address: str | None = None,
) -> list[DocumentShare]:
    """Return active and revoked shares for a document (owner or admin only)."""
    authorize_document_access(
        db,
        document_id=document_id,
        actor=actor,
        action=DocumentAction.SHARE,
        ip_address=ip_address,
        record_success_event=False,
    )
    stmt = (
        select(DocumentShare)
        .options(
            joinedload(DocumentShare.recipient),
            joinedload(DocumentShare.document),
        )
        .where(DocumentShare.document_id == document_id)
        .order_by(desc(DocumentShare.created_at))
    )
    return list(db.scalars(stmt))


def list_shared_with_me(
    db: Session,
    *,
    user: User,
) -> list[DocumentShare]:
    """Return documents with active sharing permissions granted to the current user."""
    stmt = (
        select(DocumentShare)
        .options(
            joinedload(DocumentShare.document).joinedload(Document.owner),
        )
        .where(
            DocumentShare.recipient_id == user.id,
            DocumentShare.status == ShareStatus.ACTIVE,
            DocumentShare.revoked_at.is_(None),
        )
        .order_by(desc(DocumentShare.created_at))
    )
    return list(db.scalars(stmt))


def list_outgoing_shares(
    db: Session,
    *,
    owner: User,
) -> list[DocumentShare]:
    """Return all active and revoked shares for documents owned by the current user."""
    stmt = (
        select(DocumentShare)
        .join(Document, DocumentShare.document_id == Document.id)
        .options(
            joinedload(DocumentShare.recipient),
            joinedload(DocumentShare.document),
        )
        .where(Document.owner_id == owner.id)
        .order_by(desc(DocumentShare.created_at))
    )
    return list(db.scalars(stmt))
