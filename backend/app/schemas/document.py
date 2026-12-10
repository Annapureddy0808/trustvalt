"""Document metadata schemas (physical storage keys and paths are never exposed)."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class DocumentResponse(BaseModel):
    """Safe document metadata returned to authorized users."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    owner_id: uuid.UUID
    title: str
    original_filename: str
    mime_type: str
    size_bytes: int
    sha256_fingerprint: str
    created_at: datetime
    updated_at: datetime
    my_permission: str | None = None


class DocumentListResponse(BaseModel):
    """List of documents visible to the authenticated user."""

    items: list[DocumentResponse]


class DocumentDeleteResponse(BaseModel):
    """Confirmation returned after authorized document deletion."""

    detail: str
