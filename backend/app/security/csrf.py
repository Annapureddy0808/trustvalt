"""Session-bound CSRF validation for state-changing requests."""

import hmac

from fastapi import HTTPException, Request, status

from app.core.config import Settings
from app.models.user import UserSession

CSRF_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def verify_csrf_for_session(
    request: Request,
    session: UserSession,
    settings: Settings,
) -> None:
    """
    Validate X-CSRF-Token against the server-stored session CSRF token
    (and the CSRF cookie if present) using constant-time comparison.
    """
    if request.method.upper() in CSRF_SAFE_METHODS:
        return

    header_token = request.headers.get("X-CSRF-Token")
    if not header_token or not hmac.compare_digest(header_token, session.csrf_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token.",
        )

    cookie_token = request.cookies.get(settings.CSRF_COOKIE_NAME)
    if cookie_token is not None and not hmac.compare_digest(
        cookie_token, session.csrf_token
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF cookie mismatch.",
        )
