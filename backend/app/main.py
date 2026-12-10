"""TrustVault FastAPI application factory and router registration."""

from fastapi import Depends, FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.audit import router as audit_router
from app.api.auth import router as auth_router
from app.api.documents import router as documents_router
from app.api.sharing import router as sharing_router
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.security.audit_hook import register_audit_sink
from app.security.middleware import SecurityHeadersMiddleware
from app.services.audit_service import make_audit_hook_sink


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Build and configure the TrustVault FastAPI application."""
    settings = custom_settings or get_settings()
    register_audit_sink(make_audit_hook_sink(settings))

    app = FastAPI(
        title=settings.APP_NAME,
        version="0.1.0",
        docs_url="/api/docs" if settings.DEBUG else None,
        redoc_url="/api/redoc" if settings.DEBUG else None,
        openapi_url="/api/openapi.json" if settings.DEBUG else None,
    )

    app.add_middleware(SecurityHeadersMiddleware, settings=settings)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[settings.FRONTEND_ORIGIN],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-CSRF-Token"],
    )

    @app.exception_handler(Exception)
    async def safe_unhandled_exception_handler(
        request: Request, exc: Exception
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "An internal error occurred."},
        )

    app.include_router(auth_router)
    app.include_router(audit_router)
    app.include_router(sharing_router)
    app.include_router(documents_router)

    @app.get("/api/health", tags=["System"])
    def health_check() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/health/ready", tags=["System"])
    def readiness_check(db: Session = Depends(get_db)) -> dict[str, str]:
        db.execute(text("SELECT 1"))
        return {"status": "ready"}

    return app


app = create_app()
