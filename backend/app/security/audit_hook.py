"""Centralized security event recording hook (wired to hash-chained AuditService in Phase 7)."""

import logging
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models.enums import AuditOutcome

security_logger = logging.getLogger("trustvault.security")

AuditSinkFn = Callable[
    [
        Session,
        uuid.UUID | None,
        str,
        AuditOutcome,
        uuid.UUID | None,
        uuid.UUID | None,
        str | None,
        dict[str, Any] | None,
    ],
    None,
]

_audit_sink: AuditSinkFn | None = None


def register_audit_sink(sink: AuditSinkFn | None) -> None:
    """Register the persistent tamper-evident audit sink (configured in Phase 7)."""
    global _audit_sink
    _audit_sink = sink


def get_audit_sink() -> AuditSinkFn | None:
    """Return currently registered persistent audit sink."""
    return _audit_sink


def record_security_event(
    db: Session,
    *,
    actor_id: uuid.UUID | None,
    action: str,
    outcome: AuditOutcome,
    document_id: uuid.UUID | None = None,
    target_user_id: uuid.UUID | None = None,
    ip_address: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """
    Record a security-relevant event before returning protected data or raising denial.
    In Phase 5 this emits structured security telemetry; Phase 7 attaches the
    transactional hash-chained PostgreSQL audit writer.
    """
    safe_details = details or {}
    security_logger.info(
        "security_event action=%s outcome=%s actor_id=%s document_id=%s target_user_id=%s ts=%s details=%s",
        action,
        outcome.value,
        str(actor_id) if actor_id else None,
        str(document_id) if document_id else None,
        str(target_user_id) if target_user_id else None,
        datetime.now(timezone.utc).isoformat(),
        safe_details,
    )
    if _audit_sink is not None:
        _audit_sink(
            db,
            actor_id,
            action,
            outcome,
            document_id,
            target_user_id,
            ip_address,
            safe_details,
        )
