"""Application settings loaded from environment variables."""

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


PROJECT_ROOT = Path(__file__).resolve().parents[3]
_DEFAULT_SECRET = "dev-only-change-me-before-production"
_DEFAULT_HMAC = "dev-only-change-checkpoint-key"


def normalize_postgres_url(url: str) -> str:
    """Ensure PaaS-injected postgres:// or postgresql:// URLs use psycopg v3."""
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


class Settings(BaseSettings):
    """Typed, environment-driven TrustVault configuration."""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    APP_ENV: Literal["development", "production", "test"] = "development"
    APP_NAME: str = "TrustVault"
    DEBUG: bool = False

    BACKEND_HOST: str = "127.0.0.1"
    BACKEND_PORT: int = 8000
    FRONTEND_ORIGIN: str = "http://localhost:5173"

    DATABASE_URL: str = Field(
        default="postgresql+psycopg://trustvault_app:CHANGE_ME_STRONG_APP_PASSWORD@localhost:5432/trustvault"
    )
    MIGRATION_DATABASE_URL: str = Field(
        default="postgresql+psycopg://trustvault_owner:CHANGE_ME_STRONG_OWNER_PASSWORD@localhost:5432/trustvault"
    )

    SESSION_COOKIE_NAME: str = "tv_session"
    CSRF_COOKIE_NAME: str = "tv_csrf"
    SESSION_TTL_MINUTES: int = 480
    COOKIE_SECURE: bool = False
    COOKIE_SAMESITE: Literal["lax", "strict", "none"] = "lax"

    SECRET_KEY: str = Field(default=_DEFAULT_SECRET)
    AUDIT_CHECKPOINT_HMAC_KEY: str = Field(default=_DEFAULT_HMAC)

    PRIVATE_STORAGE_DIR: Path = Field(
        default=PROJECT_ROOT / "private_storage"
    )
    MAX_UPLOAD_SIZE_BYTES: int = 26_214_400

    LOGIN_MAX_ATTEMPTS: int = 5
    LOGIN_WINDOW_SECONDS: int = 300
    LOGIN_LOCKOUT_SECONDS: int = 900

    @field_validator("DATABASE_URL", "MIGRATION_DATABASE_URL", mode="before")
    @classmethod
    def _normalize_db_urls(cls, value: str) -> str:
        if isinstance(value, str):
            return normalize_postgres_url(value.strip())
        return value

    @model_validator(mode="after")
    def _apply_cloud_defaults_and_prod_guards(self) -> "Settings":
        # If PaaS injects DATABASE_URL without a separate MIGRATION_DATABASE_URL, reuse DATABASE_URL
        if (
            "CHANGE_ME_STRONG_OWNER_PASSWORD" in self.MIGRATION_DATABASE_URL
            and "CHANGE_ME_STRONG_APP_PASSWORD" not in self.DATABASE_URL
        ):
            self.MIGRATION_DATABASE_URL = self.DATABASE_URL

        # Automatically align FRONTEND_ORIGIN with Render's external HTTPS URL if unset
        render_url = os.getenv("RENDER_EXTERNAL_URL", "").strip().rstrip("/")
        if render_url and self.FRONTEND_ORIGIN == "http://localhost:5173":
            self.FRONTEND_ORIGIN = render_url

        if self.APP_ENV == "production":
            for name, val in (
                ("SECRET_KEY", self.SECRET_KEY),
                ("AUDIT_CHECKPOINT_HMAC_KEY", self.AUDIT_CHECKPOINT_HMAC_KEY),
            ):
                if (
                    not val
                    or val.startswith("dev-only-")
                    or "CHANGE_ME" in val
                    or len(val) < 32
                ):
                    raise ValueError(
                        f"{name} must be a strong >=32-char non-default secret in production."
                    )
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
