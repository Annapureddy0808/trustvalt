"""Phase 11 tests for deployment configuration normalization, production secret guards, and readiness probe."""

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings, normalize_postgres_url


def test_normalize_postgres_urls_for_paas_providers() -> None:
    assert (
        normalize_postgres_url("postgres://user:pass@host:5432/db")
        == "postgresql+psycopg://user:pass@host:5432/db"
    )
    assert (
        normalize_postgres_url("postgresql://user:pass@host:5432/db")
        == "postgresql+psycopg://user:pass@host:5432/db"
    )
    assert (
        normalize_postgres_url("postgresql+pg8000://user:pass@host:5432/db")
        == "postgresql+pg8000://user:pass@host:5432/db"
    )


def test_production_rejects_default_placeholder_secrets(tmp_path) -> None:
    with pytest.raises(ValueError, match="SECRET_KEY"):
        Settings(
            APP_ENV="production",
            DATABASE_URL="postgresql://u:p@localhost:5432/trustvault",
            SECRET_KEY="dev-only-change-me-before-production",
            AUDIT_CHECKPOINT_HMAC_KEY="strong-production-hmac-key-0123456789abcdef",
            PRIVATE_STORAGE_DIR=tmp_path / "storage",
        )

    with pytest.raises(ValueError, match="AUDIT_CHECKPOINT_HMAC_KEY"):
        Settings(
            APP_ENV="production",
            DATABASE_URL="postgresql://u:p@localhost:5432/trustvault",
            SECRET_KEY="strong-production-secret-key-0123456789abcdef",
            AUDIT_CHECKPOINT_HMAC_KEY="CHANGE_ME_64_HEX_CHARS",
            PRIVATE_STORAGE_DIR=tmp_path / "storage",
        )


def test_paas_database_url_fallback_and_render_origin(
    monkeypatch, tmp_path
) -> None:
    monkeypatch.setenv("RENDER_EXTERNAL_URL", "https://trustvault-demo.onrender.com/")
    cfg = Settings(
        APP_ENV="production",
        DATABASE_URL="postgres://trustvault:secret@db.internal:5432/trustvault",
        SECRET_KEY="strong-production-secret-key-0123456789abcdef",
        AUDIT_CHECKPOINT_HMAC_KEY="strong-production-hmac-key-0123456789abcdef",
        PRIVATE_STORAGE_DIR=tmp_path / "storage",
    )
    assert cfg.DATABASE_URL == "postgresql+psycopg://trustvault:secret@db.internal:5432/trustvault"
    assert cfg.MIGRATION_DATABASE_URL == cfg.DATABASE_URL
    assert cfg.FRONTEND_ORIGIN == "https://trustvault-demo.onrender.com"


def test_readiness_endpoint_verifies_database(app) -> None:
    with TestClient(app) as client:
        res = client.get("/api/health/ready")
        assert res.status_code == 200
        assert res.json() == {"status": "ready"}
