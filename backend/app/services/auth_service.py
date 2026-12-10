"""Authentication workflow service: registration, login, lockout, logout, and audit logging."""

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.enums import AuditAction, AuditOutcome, UserRole
from app.models.user import User, UserSession
from app.schemas.auth import LoginRequest, RegisterRequest
from app.security.audit_hook import record_security_event
from app.security.passwords import (
    hash_password,
    needs_rehash,
    verify_dummy_password,
    verify_password,
)
from app.security.rate_limit import (
    check_login_rate_limit,
    normalize_email,
    record_login_attempt,
)
from app.security.sessions import create_server_session, revoke_session


def register_user(
    db: Session,
    payload: RegisterRequest,
    settings: Settings,
    ip_address: str,
    user_agent: str | None,
    existing_raw_token: str | None,
) -> tuple[User, UserSession, str]:
    """
    Register a standard USER account, hash password with Argon2id,
    mint a fresh server-side session, and append a REGISTER audit event.
    """
    normalized_email = normalize_email(payload.email)
    existing = db.scalar(select(User).where(User.email == normalized_email))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Unable to register with the provided email address.",
        )

    user = User(
        email=normalized_email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role=UserRole.USER,
        is_active=True,
    )
    db.add(user)
    db.flush()

    session, raw_token = create_server_session(
        db=db,
        user=user,
        settings=settings,
        ip_address=ip_address,
        user_agent=user_agent,
        existing_raw_token=existing_raw_token,
    )
    record_security_event(
        db,
        actor_id=user.id,
        action=AuditAction.REGISTER.value,
        outcome=AuditOutcome.SUCCESS,
        ip_address=ip_address,
        details={"role": user.role.value},
    )
    db.commit()
    db.refresh(user)
    db.refresh(session)
    return user, session, raw_token


def authenticate_user(
    db: Session,
    payload: LoginRequest,
    settings: Settings,
    ip_address: str,
    user_agent: str | None,
    existing_raw_token: str | None,
) -> tuple[User, UserSession, str]:
    """
    Authenticate user credentials against Argon2id hash with PostgreSQL brute-force
    rate limiting, strict session rotation, and audit logging.
    """
    normalized_email = normalize_email(payload.email)
    retry_after = check_login_rate_limit(
        db=db,
        email=payload.email,
        ip_address=ip_address,
        settings=settings,
    )
    if retry_after is not None:
        record_security_event(
            db,
            actor_id=None,
            action=AuditAction.LOGIN_FAILED.value,
            outcome=AuditOutcome.FAILURE,
            ip_address=ip_address,
            details={"reason": "rate_limited"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    user = db.scalar(select(User).where(User.email == normalized_email))

    if user is None:
        verify_dummy_password(payload.password)
        record_login_attempt(db, normalized_email, ip_address, succeeded=False)
        record_security_event(
            db,
            actor_id=None,
            action=AuditAction.LOGIN_FAILED.value,
            outcome=AuditOutcome.FAILURE,
            ip_address=ip_address,
            details={"reason": "invalid_credentials"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    password_ok = verify_password(user.password_hash, payload.password)
    if not password_ok or not user.is_active:
        record_login_attempt(db, normalized_email, ip_address, succeeded=False)
        record_security_event(
            db,
            actor_id=user.id,
            action=AuditAction.LOGIN_FAILED.value,
            outcome=AuditOutcome.FAILURE,
            ip_address=ip_address,
            details={"reason": "invalid_credentials"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)

    record_login_attempt(db, normalized_email, ip_address, succeeded=True)
    session, raw_token = create_server_session(
        db=db,
        user=user,
        settings=settings,
        ip_address=ip_address,
        user_agent=user_agent,
        existing_raw_token=existing_raw_token,
    )
    record_security_event(
        db,
        actor_id=user.id,
        action=AuditAction.LOGIN.value,
        outcome=AuditOutcome.SUCCESS,
        ip_address=ip_address,
        details={"session_id": str(session.id)},
    )
    db.commit()
    db.refresh(user)
    db.refresh(session)
    return user, session, raw_token


def logout_session(
    db: Session,
    session: UserSession,
    ip_address: str | None = None,
) -> None:
    """Revoke the current server-side session and record a LOGOUT audit event."""
    revoke_session(db, session)
    record_security_event(
        db,
        actor_id=session.user_id,
        action=AuditAction.LOGOUT.value,
        outcome=AuditOutcome.SUCCESS,
        ip_address=ip_address,
        details={"session_id": str(session.id)},
    )
    db.commit()
