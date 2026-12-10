"""Centralized Zero-Trust document authorization service."""

import enum
import uuid
from dataclasses import dataclass
from typing import Literal

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.document import Document, DocumentShare
from app.models.enums import (
    AuditAction,
    AuditOutcome,
    SharePermission,
    ShareStatus,
    UserRole,
)
from app.models.user import User
from app.security.audit_hook import record_security_event


class DocumentAction(str, enum.Enum):
    """Supported operations guarded by centralized document authorization."""

    METADATA = "METADATA"
    VIEW = "VIEW"
    DOWNLOAD = "DOWNLOAD"
    SHARE = "SHARE"
    REVOKE = "REVOKE"
    DELETE = "DELETE"
    AUDIT_VIEW = "AUDIT_VIEW"


@dataclass(frozen=True)
class AuthorizationDecision:
    """Verified authorization context returned only after checks and event logging pass."""

    document: Document
    is_owner: bool
    share: DocumentShare | None
    effective_permission: Literal["OWNER", "ADMIN", "VIEW", "DOWNLOAD"]


def _denial_audit_action(action: DocumentAction) -> str:
    mapping = {
        DocumentAction.SHARE: AuditAction.SHARE_DENIED.value,
        DocumentAction.REVOKE: AuditAction.REVOKE_DENIED.value,
        DocumentAction.DELETE: AuditAction.DELETE_DENIED.value,
        DocumentAction.AUDIT_VIEW: AuditAction.AUDIT_DENIED.value,
    }
    return mapping.get(action, AuditAction.ACCESS_DENIED.value)


def _success_audit_action(action: DocumentAction) -> str:
    mapping = {
        DocumentAction.METADATA: AuditAction.VIEW.value,
        DocumentAction.VIEW: AuditAction.VIEW.value,
        DocumentAction.DOWNLOAD: AuditAction.DOWNLOAD.value,
        DocumentAction.SHARE: AuditAction.SHARE.value,
        DocumentAction.REVOKE: AuditAction.REVOKE.value,
        DocumentAction.DELETE: AuditAction.DELETE.value,
        DocumentAction.AUDIT_VIEW: AuditAction.AUDIT_VIEW.value,
    }
    return mapping[action]


def authorize_document_access(
    db: Session,
    *,
    document_id: uuid.UUID,
    actor: User,
    action: DocumentAction,
    ip_address: str | None = None,
    record_success_event: bool = True,
) -> AuthorizationDecision:
    """
    Centralized backend authorization pipeline executed before any document bytes
    or privileged mutations are accessed:

    1. Actor is already derived from authenticated server-side session.
    2. Retrieve the document from the database.
    3. Check whether the requester is the owner.
    4. If not the owner, check live active sharing permission (no stale cache).
    5. Check whether the requested operation is allowed by the permission level.
    6. Reject unauthorized requests before accessing file contents.
    7. Record the security event (success or denial).
    8. Return decision only after authorization succeeds.
    """
    # Step 2: Retrieve the document from the database
    document = db.get(Document, document_id)
    if document is None:
        record_security_event(
            db,
            actor_id=actor.id,
            action=_denial_audit_action(action),
            outcome=AuditOutcome.FAILURE,
            document_id=document_id,
            ip_address=ip_address,
            details={"requested_action": action.value, "reason": "not_found"},
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found.",
        )

    # Step 3: Check ownership
    is_owner = document.owner_id == actor.id
    if is_owner:
        effective_permission: Literal["OWNER", "ADMIN", "VIEW", "DOWNLOAD"] = "OWNER"
        share: DocumentShare | None = None
        allowed = True
    else:
        # Step 4: Check live active share in DB (no caching)
        share_stmt = select(DocumentShare).where(
            DocumentShare.document_id == document.id,
            DocumentShare.recipient_id == actor.id,
            DocumentShare.status == ShareStatus.ACTIVE,
            DocumentShare.revoked_at.is_(None),
        )
        if db.bind is not None and db.bind.dialect.name == "postgresql":
            share_stmt = share_stmt.with_for_share()
        share = db.scalar(share_stmt)

        # Step 5: Evaluate permission matrix for requested action
        if action == DocumentAction.DELETE:
            # Deletion is strictly owner-only
            allowed = False
            effective_permission = "VIEW"
        elif action in {
            DocumentAction.SHARE,
            DocumentAction.REVOKE,
            DocumentAction.AUDIT_VIEW,
        }:
            # Owners or explicitly authorized ADMINs may manage shares/audits
            if actor.role == UserRole.ADMIN:
                allowed = True
                effective_permission = "ADMIN"
            else:
                allowed = False
                effective_permission = "VIEW"
        elif action in {DocumentAction.METADATA, DocumentAction.VIEW}:
            if share is not None:
                allowed = True
                effective_permission = (
                    "DOWNLOAD"
                    if share.permission == SharePermission.DOWNLOAD
                    else "VIEW"
                )
            else:
                allowed = False
                effective_permission = "VIEW"
        elif action == DocumentAction.DOWNLOAD:
            if share is not None and share.permission == SharePermission.DOWNLOAD:
                allowed = True
                effective_permission = "DOWNLOAD"
            else:
                # VIEW-only shares and non-recipients are strictly blocked from downloading
                allowed = False
                effective_permission = "VIEW"
        else:
            allowed = False
            effective_permission = "VIEW"

    # Step 6 & 7: Reject unauthorized requests BEFORE accessing file bytes, and record event
    if not allowed:
        record_security_event(
            db,
            actor_id=actor.id,
            action=_denial_audit_action(action),
            outcome=AuditOutcome.FAILURE,
            document_id=document.id,
            ip_address=ip_address,
            details={
                "requested_action": action.value,
                "reason": "insufficient_permission",
            },
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied.",
        )

    # Step 7: Record successful authorization event before serving content
    if record_success_event:
        record_security_event(
            db,
            actor_id=actor.id,
            action=_success_audit_action(action),
            outcome=AuditOutcome.SUCCESS,
            document_id=document.id,
            ip_address=ip_address,
            details={"effective_permission": effective_permission},
        )

    # Step 8: Return decision
    return AuthorizationDecision(
        document=document,
        is_owner=is_owner,
        share=share,
        effective_permission=effective_permission,
    )
