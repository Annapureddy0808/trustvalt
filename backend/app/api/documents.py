"""Document upload, listing, metadata, preview/download streaming, and deletion REST endpoints."""

import uuid

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile, status
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.models.user import User
from app.schemas.document import (
    DocumentDeleteResponse,
    DocumentListResponse,
    DocumentResponse,
)
from app.security.authorization import DocumentAction
from app.security.dependencies import (
    get_client_ip,
    get_current_user,
    require_csrf_user,
)
from app.services.document_service import (
    create_document,
    delete_authorized_document,
    get_authorized_document_details,
    list_my_documents,
    stream_authorized_document,
)
from app.services.storage_service import PrivateStorageService

router = APIRouter(prefix="/api/documents", tags=["Documents"])


def get_storage_service(
    settings: Settings = Depends(get_settings),
) -> PrivateStorageService:
    """Provide configured private storage service."""
    return PrivateStorageService(settings)


def _to_document_response(doc, my_permission: str | None = None) -> DocumentResponse:
    base = DocumentResponse.model_validate(doc)
    return base.model_copy(update={"my_permission": my_permission})


@router.post(
    "",
    response_model=DocumentResponse,
    status_code=status.HTTP_201_CREATED,
)
def upload_document(
    request: Request,
    file: UploadFile = File(...),
    title: str | None = Form(default=None, max_length=255),
    current_user: User = Depends(require_csrf_user),
    db: Session = Depends(get_db),
    storage: PrivateStorageService = Depends(get_storage_service),
) -> DocumentResponse:
    """Upload a private document owned by the authenticated user."""
    doc = create_document(
        db=db,
        owner=current_user,
        upload_file=file,
        title=title,
        storage=storage,
        ip_address=get_client_ip(request),
    )
    return _to_document_response(doc, my_permission="OWNER")


@router.get("/mine", response_model=DocumentListResponse)
def list_mine(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DocumentListResponse:
    """List documents owned by the currently authenticated user."""
    docs = list_my_documents(db, current_user)
    return DocumentListResponse(
        items=[_to_document_response(d, my_permission="OWNER") for d in docs]
    )


@router.get("/{document_id}", response_model=DocumentResponse)
def get_document_details(
    document_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DocumentResponse:
    """Return safe metadata for an authorized owner or active share recipient."""
    decision = get_authorized_document_details(
        db,
        document_id=document_id,
        current_user=current_user,
        ip_address=get_client_ip(request),
    )
    return _to_document_response(
        decision.document, my_permission=decision.effective_permission
    )


@router.get("/{document_id}/preview")
def preview_document(
    document_id: uuid.UUID,
    request: Request,
    watermark: bool = Query(default=False),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: PrivateStorageService = Depends(get_storage_service),
) -> Response:
    """
    Stream supported document inline after centralized VIEW authorization.
    Requires VIEW, DOWNLOAD, or OWNER permission; never forces attachment download.
    """
    return stream_authorized_document(
        db,
        document_id=document_id,
        current_user=current_user,
        action=DocumentAction.VIEW,
        storage=storage,
        range_header=request.headers.get("Range"),
        watermark=watermark,
        ip_address=get_client_ip(request),
    )


@router.get("/{document_id}/download")
def download_document(
    document_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: PrivateStorageService = Depends(get_storage_service),
) -> Response:
    """
    Stream raw document as attachment after centralized DOWNLOAD authorization.
    Strictly denies VIEW-only recipients with HTTP 403 before accessing file bytes.
    """
    return stream_authorized_document(
        db,
        document_id=document_id,
        current_user=current_user,
        action=DocumentAction.DOWNLOAD,
        storage=storage,
        range_header=request.headers.get("Range"),
        watermark=False,
        ip_address=get_client_ip(request),
    )


@router.delete("/{document_id}", response_model=DocumentDeleteResponse)
def delete_document(
    document_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(require_csrf_user),
    db: Session = Depends(get_db),
    storage: PrivateStorageService = Depends(get_storage_service),
) -> DocumentDeleteResponse:
    """Delete an owned document from PostgreSQL and private storage."""
    delete_authorized_document(
        db,
        document_id=document_id,
        current_user=current_user,
        storage=storage,
        ip_address=get_client_ip(request),
    )
    return DocumentDeleteResponse(detail="Document deleted successfully.")
