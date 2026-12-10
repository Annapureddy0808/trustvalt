"""User search, document sharing, and immediate revocation REST endpoints."""

import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.document import DocumentShare
from app.models.user import User
from app.schemas.sharing import (
    ShareCreateRequest,
    SharedDocumentItem,
    SharedWithMeResponse,
    ShareListResponse,
    ShareResponse,
    UserSearchItem,
    UserSearchResponse,
)
from app.security.dependencies import (
    get_client_ip,
    get_current_user,
    require_csrf_user,
)
from app.services.sharing_service import (
    grant_document_share,
    list_document_shares,
    list_outgoing_shares,
    list_shared_with_me,
    revoke_document_share,
    search_registered_users,
)

router = APIRouter(tags=["Sharing"])


def _to_share_response(share: DocumentShare) -> ShareResponse:
    return ShareResponse(
        id=share.id,
        document_id=share.document_id,
        document_title=share.document.title if share.document else None,
        recipient_id=share.recipient_id,
        recipient_email=share.recipient.email,
        recipient_name=share.recipient.full_name,
        granted_by_id=share.granted_by_id,
        permission=share.permission,
        status=share.status,
        created_at=share.created_at,
        revoked_at=share.revoked_at,
    )


@router.get("/api/users/search", response_model=UserSearchResponse)
def search_users(
    q: str = Query(min_length=1, max_length=120),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UserSearchResponse:
    """Search active registered users by email or name for document sharing."""
    users = search_registered_users(db, query=q, current_user=current_user)
    return UserSearchResponse(
        items=[UserSearchItem.model_validate(u) for u in users]
    )


@router.get("/api/documents/shared-with-me", response_model=SharedWithMeResponse)
def get_shared_with_me(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SharedWithMeResponse:
    """List documents currently shared with the authenticated user."""
    shares = list_shared_with_me(db, user=current_user)
    items = [
        SharedDocumentItem(
            id=s.document.id,
            owner_id=s.document.owner_id,
            owner_email=s.document.owner.email,
            owner_name=s.document.owner.full_name,
            title=s.document.title,
            original_filename=s.document.original_filename,
            mime_type=s.document.mime_type,
            size_bytes=s.document.size_bytes,
            sha256_fingerprint=s.document.sha256_fingerprint,
            my_permission=s.permission,
            shared_at=s.created_at,
            created_at=s.document.created_at,
        )
        for s in shares
    ]
    return SharedWithMeResponse(items=items)


@router.get("/api/shares/outgoing", response_model=ShareListResponse)
def get_outgoing_shares(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ShareListResponse:
    """List all active and revoked shares across documents owned by current user."""
    shares = list_outgoing_shares(db, owner=current_user)
    return ShareListResponse(items=[_to_share_response(s) for s in shares])


@router.get("/api/documents/{document_id}/shares", response_model=ShareListResponse)
def get_document_shares(
    document_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ShareListResponse:
    """List active and revoked shares for a specific document (owner or admin only)."""
    shares = list_document_shares(
        db,
        document_id=document_id,
        actor=current_user,
        ip_address=get_client_ip(request),
    )
    return ShareListResponse(items=[_to_share_response(s) for s in shares])


@router.post(
    "/api/documents/{document_id}/shares",
    response_model=ShareResponse,
    status_code=status.HTTP_201_CREATED,
)
def share_document(
    document_id: uuid.UUID,
    payload: ShareCreateRequest,
    request: Request,
    current_user: User = Depends(require_csrf_user),
    db: Session = Depends(get_db),
) -> ShareResponse:
    """Share a document with a specific registered user under VIEW or DOWNLOAD."""
    share = grant_document_share(
        db,
        document_id=document_id,
        actor=current_user,
        recipient_id=payload.recipient_id,
        permission=payload.permission,
        ip_address=get_client_ip(request),
    )
    return _to_share_response(share)


@router.post(
    "/api/documents/{document_id}/shares/{share_id}/revoke",
    response_model=ShareResponse,
)
def revoke_share(
    document_id: uuid.UUID,
    share_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(require_csrf_user),
    db: Session = Depends(get_db),
) -> ShareResponse:
    """Immediately revoke an active share permission."""
    share = revoke_document_share(
        db,
        document_id=document_id,
        share_id=share_id,
        actor=current_user,
        ip_address=get_client_ip(request),
    )
    return _to_share_response(share)
