"""Authentication and session REST endpoints."""

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.models.user import User, UserSession
from app.schemas.auth import (
    AuthResponse,
    CsrfTokenResponse,
    LoginRequest,
    LogoutResponse,
    RegisterRequest,
    UserPublicResponse,
)
from app.security.dependencies import (
    get_client_ip,
    get_current_session,
    get_current_user,
    require_csrf_session,
)
from app.security.sessions import clear_auth_cookies, set_auth_cookies
from app.services.auth_service import authenticate_user, logout_session, register_user

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post(
    "/register",
    response_model=AuthResponse,
    status_code=status.HTTP_201_CREATED,
)
def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthResponse:
    """Register a new standard user account and establish a fresh session."""
    user, session, raw_token = register_user(
        db=db,
        payload=payload,
        settings=settings,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
        existing_raw_token=request.cookies.get(settings.SESSION_COOKIE_NAME),
    )
    set_auth_cookies(response, raw_token, session.csrf_token, settings)
    return AuthResponse(
        user=UserPublicResponse.model_validate(user),
        csrf_token=session.csrf_token,
    )


@router.post("/login", response_model=AuthResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthResponse:
    """Authenticate credentials and rotate the server-side session."""
    user, session, raw_token = authenticate_user(
        db=db,
        payload=payload,
        settings=settings,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
        existing_raw_token=request.cookies.get(settings.SESSION_COOKIE_NAME),
    )
    set_auth_cookies(response, raw_token, session.csrf_token, settings)
    return AuthResponse(
        user=UserPublicResponse.model_validate(user),
        csrf_token=session.csrf_token,
    )


@router.post("/logout", response_model=LogoutResponse)
def logout(
    request: Request,
    response: Response,
    session: UserSession = Depends(require_csrf_session),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> LogoutResponse:
    """Invalidate the current server-side session and clear auth cookies."""
    logout_session(db, session, ip_address=get_client_ip(request))
    clear_auth_cookies(response, settings)
    return LogoutResponse(detail="Logged out successfully.")


@router.get("/me", response_model=UserPublicResponse)
def me(current_user: User = Depends(get_current_user)) -> UserPublicResponse:
    """Return the currently authenticated user profile."""
    return UserPublicResponse.model_validate(current_user)


@router.get("/csrf", response_model=CsrfTokenResponse)
def get_csrf_token(
    response: Response,
    session: UserSession = Depends(get_current_session),
    settings: Settings = Depends(get_settings),
) -> CsrfTokenResponse:
    """Return and refresh the session-bound CSRF token."""
    response.set_cookie(
        key=settings.CSRF_COOKIE_NAME,
        value=session.csrf_token,
        max_age=settings.SESSION_TTL_MINUTES * 60,
        httponly=False,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
    )
    return CsrfTokenResponse(csrf_token=session.csrf_token)
