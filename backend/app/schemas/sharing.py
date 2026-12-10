"""Schemas for user search, document sharing, and immediate revocation."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict

from app.models.enums import SharePermission, ShareStatus
from app.schemas.auth import StrictInputSchema


class ShareCreateRequest(StrictInputSchema):
    """Share grant payload; actor/owner IDs are never accepted from client input."""

    recipient_id: uuid.UUID
    permission: SharePermission


class UserSearchItem(BaseModel):
    """Minimal safe user record returned when searching recipients to share with."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    full_name: str


class UserSearchResponse(BaseModel):
    """List of matching registered users."""

    items: list[UserSearchItem]


class ShareResponse(BaseModel):
    """Active or revoked share entry for owner/admin inspection."""

    id: uuid.UUID
    document_id: uuid.UUID
    document_title: str | None = None
    recipient_id: uuid.UUID
    recipient_email: str
    recipient_name: str
    granted_by_id: uuid.UUID
    permission: SharePermission
    status: ShareStatus
    created_at: datetime
    revoked_at: datetime | None = None


class ShareListResponse(BaseModel):
    """List of active and revoked share entries."""

    items: list[ShareResponse]


class SharedDocumentItem(BaseModel):
    """Document shared with the current user under an active permission."""

    id: uuid.UUID
    owner_id: uuid.UUID
    owner_email: str
    owner_name: str
    title: str
    original_filename: str
    mime_type: str
    size_bytes: int
    sha256_fingerprint: str
    my_permission: SharePermission
    shared_at: datetime
    created_at: datetime


class SharedWithMeResponse(BaseModel):
    """List of documents actively shared with the authenticated user."""

    items: list[SharedDocumentItem]
