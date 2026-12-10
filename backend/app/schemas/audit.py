"""Schemas for tamper-evident audit logs, verification, timelines, and security activity."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from app.models.enums import AuditOutcome


class AuditEventResponse(BaseModel):
    """Read-only audit event record including hash-chain linkage."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    seq_num: int
    actor_id: uuid.UUID | None
    actor_email: str | None = None
    action: str
    document_id: uuid.UUID | None
    document_title: str | None = None
    target_user_id: uuid.UUID | None
    target_user_email: str | None = None
    outcome: AuditOutcome
    details: dict[str, Any]
    ip_address: str | None
    occurred_at: datetime
    prev_hash: str
    event_hash: str


class AuditIntegrityReport(BaseModel):
    """Result of full hash-chain and HMAC checkpoint verification."""

    is_valid: bool
    total_events: int
    latest_seq: int
    latest_hash: str
    verified_checkpoints: int
    failure_reason: str | None = None
    corrupted_seq_num: int | None = None


class AuditLogListResponse(BaseModel):
    """Scoped audit log records paired with live hash-chain integrity status."""

    integrity: AuditIntegrityReport
    items: list[AuditEventResponse]


class AuditCheckpointResponse(BaseModel):
    """Signed HMAC checkpoint anchoring audit history up to seq_num."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    seq_num: int
    event_hash: str
    hmac_signature: str
    created_at: datetime


class SecurityActivitySummary(BaseModel):
    """Summary metrics and recent events for the Security Activity Dashboard."""

    total_logins: int
    failed_logins: int
    denied_access_attempts: int
    share_events: int
    revoke_events: int
    download_events: int
    recent_events: list[AuditEventResponse]
