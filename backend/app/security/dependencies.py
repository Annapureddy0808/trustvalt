"""FastAPI authentication, CSRF, and role-based dependencies."""

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.models.enums import UserRole
from app.models.user import User, UserSession
from app.security.csrf import verify_csrf_for_session
from app.security.sessions import get_active_session


def get_client_ip(request: Request) -> str:
    """Return the direct client host IP safely without trusting spoofable headers."""
    if request.client and request.client.host:
        return request.client.host[:64]
    return "unknown"


def get_current_session(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> UserSession:
    """Authenticate request from the HttpOnly server-side session cookie."""
    raw_token = request.cookies.get(settings.SESSION_COOKIE_NAME)
    session = get_active_session(db, raw_token)
    if session is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    request.state.user_id = session.user_id
    request.state.session_id = session.id
    return session


def get_current_user(
    session: UserSession = Depends(get_current_session),
) -> User:
    """Return the authenticated user derived strictly from the server session."""
    return session.user


def require_csrf_session(
    request: Request,
    session: UserSession = Depends(get_current_session),
    settings: Settings = Depends(get_settings),
) -> UserSession:
    """Authenticate session AND enforce session-bound CSRF token verification."""
    verify_csrf_for_session(request, session, settings)
    return session


def require_csrf_user(
    session: UserSession = Depends(require_csrf_session),
) -> User:
    """Return authenticated user after CSRF verification."""
    return session.user


def require_admin(
    current_user: User = Depends(get_current_user),
) -> User:
    """Restrict access to explicitly authorized ADMIN accounts."""
    if current_user.role != UserRole.ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required.",
        )
    return current_user
