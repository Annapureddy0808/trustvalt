"""Document management workflows routed through centralized authorization."""

import uuid

from fastapi import UploadFile
from fastapi.responses import Response
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.models.document import Document
from app.models.enums import AuditAction, AuditOutcome
from app.models.user import User
from app.security.audit_hook import record_security_event
from app.security.authorization import (
    AuthorizationDecision,
    DocumentAction,
    authorize_document_access,
)
from app.services.storage_service import PrivateStorageService
from app.services.streaming_service import build_document_stream_response


def create_document(
    db: Session,
    owner: User,
    upload_file: UploadFile,
    title: str | None,
    storage: PrivateStorageService,
    ip_address: str | None = None,
) -> Document:
    """
    Validate and store an uploaded document in private storage and persist
    its metadata + SHA-256 fingerprint under the authenticated owner.
    """
    stored = storage.save_upload(upload_file)
    clean_title = (title or "").strip()[:255] or stored.sanitized_filename

    document = Document(
        owner_id=owner.id,
        title=clean_title,
        original_filename=stored.sanitized_filename,
        storage_key=stored.storage_key,
        mime_type=stored.mime_type,
        size_bytes=stored.size_bytes,
        sha256_fingerprint=stored.sha256_fingerprint,
    )
    try:
        db.add(document)
        db.flush()
        record_security_event(
            db,
            actor_id=owner.id,
            action=AuditAction.UPLOAD.value,
            outcome=AuditOutcome.SUCCESS,
            document_id=document.id,
            ip_address=ip_address,
            details={
                "mime_type": document.mime_type,
                "size_bytes": document.size_bytes,
            },
        )
        db.commit()
        db.refresh(document)
    except Exception:
        db.rollback()
        storage.delete_file(stored.storage_key)
        raise
    return document


def list_my_documents(db: Session, owner: User) -> list[Document]:
    """Return only documents owned by the authenticated user."""
    return list(
        db.scalars(
            select(Document)
            .where(Document.owner_id == owner.id)
            .order_by(desc(Document.created_at))
        )
    )


def get_authorized_document_details(
    db: Session,
    document_id: uuid.UUID,
    current_user: User,
    ip_address: str | None = None,
) -> AuthorizationDecision:
    """Authorize METADATA access via centralized authorization service."""
    return authorize_document_access(
        db,
        document_id=document_id,
        actor=current_user,
        action=DocumentAction.METADATA,
        ip_address=ip_address,
        record_success_event=False,
    )


def stream_authorized_document(
    db: Session,
    *,
    document_id: uuid.UUID,
    current_user: User,
    action: DocumentAction,
    storage: PrivateStorageService,
    range_header: str | None = None,
    watermark: bool = False,
    ip_address: str | None = None,
) -> Response:
    """
    Execute centralized authorization (steps 1-7) before resolving private storage
    or streaming any bytes (step 8).
    """
    decision = authorize_document_access(
        db,
        document_id=document_id,
        actor=current_user,
        action=action,
        ip_address=ip_address,
        record_success_event=True,
    )
    file_path = storage.resolve_safe_path(decision.document.storage_key)
    disposition = "attachment" if action == DocumentAction.DOWNLOAD else "inline"
    return build_document_stream_response(
        document=decision.document,
        file_path=file_path,
        disposition=disposition,
        range_header=range_header,
        watermark=watermark and disposition == "inline",
        viewer=current_user,
    )


def delete_authorized_document(
    db: Session,
    document_id: uuid.UUID,
    current_user: User,
    storage: PrivateStorageService,
    ip_address: str | None = None,
) -> None:
    """Authorize owner-only DELETE via centralized authorization and remove DB + private file."""
    decision = authorize_document_access(
        db,
        document_id=document_id,
        actor=current_user,
        action=DocumentAction.DELETE,
        ip_address=ip_address,
        record_success_event=True,
    )
    storage_key = decision.document.storage_key
    db.delete(decision.document)
    db.commit()
    storage.delete_file(storage_key)
