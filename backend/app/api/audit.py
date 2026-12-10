"""Tamper-evident audit log, integrity verification, timeline, and security activity endpoints."""

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.models.enums import AuditAction, AuditOutcome
from app.models.user import User
from app.schemas.audit import (
    AuditCheckpointResponse,
    AuditEventResponse,
    AuditIntegrityReport,
    AuditLogListResponse,
    SecurityActivitySummary,
)
from app.security.dependencies import (
    get_client_ip,
    get_current_user,
    require_admin,
    require_csrf_session,
)
from app.services.audit_service import (
    create_manual_checkpoint,
    list_document_timeline,
    list_scoped_audit_events,
    verify_audit_chain,
)

router = APIRouter(tags=["Audit"])


@router.get("/api/audit/events", response_model=AuditLogListResponse)
def get_audit_events(
    document_id: uuid.UUID | None = Query(default=None),
    action: str | None = Query(default=None, max_length=64),
    outcome: AuditOutcome | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuditLogListResponse:
    """
    Return scoped audit events and verify hash-chain + HMAC checkpoint integrity.
    Non-admin users only see events for documents they own or their own actor events.
    """
    integrity = verify_audit_chain(db, settings)
    items = list_scoped_audit_events(
        db,
        current_user=current_user,
        document_id=document_id,
        action=action,
        outcome=outcome,
        limit=limit,
    )
    return AuditLogListResponse(integrity=integrity, items=items)


@router.get("/api/audit/verify", response_model=AuditIntegrityReport)
def verify_audit_integrity(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuditIntegrityReport:
    """Verify full SHA-256 hash-chain continuity and HMAC checkpoints."""
    return verify_audit_chain(db, settings)


@router.post(
    "/api/audit/checkpoints",
    response_model=AuditCheckpointResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_checkpoint(
    _csrf=Depends(require_csrf_session),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuditCheckpointResponse:
    """Create an HMAC-SHA256 checkpoint at the current audit chain head (ADMIN only)."""
    cp = create_manual_checkpoint(db, settings)
    if cp is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No audit events exist yet to checkpoint.",
        )
    return AuditCheckpointResponse.model_validate(cp)


@router.get("/api/audit/activity", response_model=SecurityActivitySummary)
def get_security_activity_summary(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SecurityActivitySummary:
    """Summarize recent logins, denied attempts, shares, revokes, and downloads."""
    events = list_scoped_audit_events(db, current_user=current_user, limit=250)
    return SecurityActivitySummary(
        total_logins=sum(1 for e in events if e.action == AuditAction.LOGIN.value),
        failed_logins=sum(
            1 for e in events if e.action == AuditAction.LOGIN_FAILED.value
        ),
        denied_access_attempts=sum(
            1
            for e in events
            if e.outcome == AuditOutcome.FAILURE
            and e.action != AuditAction.LOGIN_FAILED.value
        ),
        share_events=sum(1 for e in events if e.action == AuditAction.SHARE.value),
        revoke_events=sum(1 for e in events if e.action == AuditAction.REVOKE.value),
        download_events=sum(
            1 for e in events if e.action == AuditAction.DOWNLOAD.value
        ),
        recent_events=events[:30],
    )


@router.get(
    "/api/documents/{document_id}/timeline",
    response_model=list[AuditEventResponse],
)
def get_document_access_timeline(
    document_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[AuditEventResponse]:
    """Return chronological access & sharing timeline for an owned/admin document."""
    return list_document_timeline(
        db,
        document_id=document_id,
        current_user=current_user,
        ip_address=get_client_ip(request),
    )
