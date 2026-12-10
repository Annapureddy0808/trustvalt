"""Server-side session lifecycle, token hashing, and secure cookie management."""

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import Response
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.core.config import Settings
from app.models.user import User, UserSession
from app.security.rate_limit import ensure_utc


def utcnow() -> datetime:
    """Return current UTC timestamp."""
    return datetime.now(timezone.utc)


def hash_session_token(raw_token: str) -> str:
    """Return SHA-256 hex digest of a raw session token (raw tokens are never stored)."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def revoke_session_by_raw_token(db: Session, raw_token: str | None) -> None:
    """Invalidate any existing server-side session matching the supplied cookie token."""
    if not raw_token:
        return
    token_hash = hash_session_token(raw_token)
    existing = db.scalar(
        select(UserSession).where(
            UserSession.token_hash == token_hash,
            UserSession.revoked_at.is_(None),
        )
    )
    if existing is not None:
        existing.revoked_at = utcnow()


def create_server_session(
    db: Session,
    user: User,
    settings: Settings,
    ip_address: str | None = None,
    user_agent: str | None = None,
    existing_raw_token: str | None = None,
) -> tuple[UserSession, str]:
    """
    Create a fresh server-side session and revoke any prior session token.
    This guarantees session rotation on authentication to defeat session fixation.
    """
    revoke_session_by_raw_token(db, existing_raw_token)

    now = utcnow()
    raw_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)

    session = UserSession(
        user_id=user.id,
        token_hash=hash_session_token(raw_token),
        csrf_token=csrf_token,
        ip_address=ip_address[:64] if ip_address else None,
        user_agent=user_agent[:512] if user_agent else None,
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(minutes=settings.SESSION_TTL_MINUTES),
        revoked_at=None,
    )
    db.add(session)
    db.flush()
    return session, raw_token


def get_active_session(db: Session, raw_token: str | None) -> UserSession | None:
    """Look up an active, non-expired, non-revoked server session by raw cookie token."""
    if not raw_token or len(raw_token) < 16:
        return None

    token_hash = hash_session_token(raw_token)
    session = db.scalar(
        select(UserSession)
        .options(joinedload(UserSession.user))
        .where(
            UserSession.token_hash == token_hash,
            UserSession.revoked_at.is_(None),
        )
    )
    if session is None:
        return None

    now = utcnow()
    if ensure_utc(session.expires_at) <= now:
        return None

    if not session.user or not session.user.is_active:
        return None

    if (now - ensure_utc(session.last_seen_at)) > timedelta(seconds=60):
        session.last_seen_at = now
        db.commit()

    return session


def revoke_session(db: Session, session: UserSession) -> None:
    """Immediately invalidate a server-side session."""
    if session.revoked_at is None:
        session.revoked_at = utcnow()


def set_auth_cookies(
    response: Response,
    raw_token: str,
    csrf_token: str,
    settings: Settings,
) -> None:
    """Set HttpOnly session cookie and readable session-bound CSRF cookie."""
    max_age = settings.SESSION_TTL_MINUTES * 60
    response.set_cookie(
        key=settings.SESSION_COOKIE_NAME,
        value=raw_token,
        max_age=max_age,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
    )
    response.set_cookie(
        key=settings.CSRF_COOKIE_NAME,
        value=csrf_token,
        max_age=max_age,
        httponly=False,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
    )


def clear_auth_cookies(response: Response, settings: Settings) -> None:
    """Clear session and CSRF cookies from the client."""
    response.delete_cookie(
        key=settings.SESSION_COOKIE_NAME,
        path="/",
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
    )
    response.delete_cookie(
        key=settings.CSRF_COOKIE_NAME,
        path="/",
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
    )
