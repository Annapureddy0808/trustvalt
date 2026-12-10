"""Shared pytest fixtures for TrustVault backend tests."""

import os
import threading
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.main import create_app
from app.models import AuditChainHead, Base, GENESIS_HASH


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    """Create isolated test Settings using a per-test private storage directory."""
    storage_dir = tmp_path / "private_storage"
    storage_dir.mkdir(parents=True, exist_ok=True)
    db_url = os.getenv("TEST_DATABASE_URL") or f"sqlite:///{tmp_path / 'test_tv.db'}"
    return Settings(
        APP_ENV="test",
        DEBUG=False,
        FRONTEND_ORIGIN="http://localhost:5173",
        DATABASE_URL=db_url,
        MIGRATION_DATABASE_URL=os.getenv("TEST_MIGRATION_DATABASE_URL") or db_url,
        SECRET_KEY="test-secret-key-not-for-production-0123456789abcdef",
        AUDIT_CHECKPOINT_HMAC_KEY="test-hmac-key-not-for-production-0123456789abcdef",
        PRIVATE_STORAGE_DIR=storage_dir,
        COOKIE_SECURE=False,
        COOKIE_SAMESITE="lax",
        LOGIN_MAX_ATTEMPTS=5,
        LOGIN_WINDOW_SECONDS=300,
        LOGIN_LOCKOUT_SECONDS=900,
    )


@pytest.fixture()
def db_engine(test_settings: Settings) -> Generator[Engine, None, None]:
    """Provide an isolated SQLAlchemy engine for tests."""
    connect_args = (
        {"check_same_thread": False, "timeout": 30.0}
        if test_settings.DATABASE_URL.startswith("sqlite")
        else {}
    )
    engine = create_engine(
        test_settings.DATABASE_URL,
        connect_args=connect_args,
        future=True,
    )

    if test_settings.DATABASE_URL.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _enable_sqlite_fks(dbapi_connection, _connection_record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA busy_timeout=30000")
            cursor.close()

    Base.metadata.create_all(bind=engine)
    if test_settings.DATABASE_URL.startswith("sqlite"):
        with engine.begin() as conn:
            conn.exec_driver_sql(
                """
                CREATE TRIGGER IF NOT EXISTS trg_sqlite_audit_no_update
                BEFORE UPDATE ON audit_events
                BEGIN
                    SELECT RAISE(ABORT, 'audit_events is append-only; UPDATE prohibited');
                END;
                """
            )
            conn.exec_driver_sql(
                """
                CREATE TRIGGER IF NOT EXISTS trg_sqlite_audit_no_delete
                BEFORE DELETE ON audit_events
                BEGIN
                    SELECT RAISE(ABORT, 'audit_events is append-only; DELETE prohibited');
                END;
                """
            )
    with Session(engine) as session:
        if session.get(AuditChainHead, 1) is None:
            session.add(AuditChainHead(id=1, last_seq=0, last_hash=GENESIS_HASH))
            session.commit()

    yield engine

    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture()
def db_session_factory(db_engine: Engine) -> sessionmaker[Session]:
    """Return a sessionmaker bound to the test database engine."""
    return sessionmaker(
        bind=db_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
        class_=Session,
    )


@pytest.fixture()
def db_session(
    db_session_factory: sessionmaker[Session],
) -> Generator[Session, None, None]:
    """Provide a database session for direct test assertions."""
    session = db_session_factory()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def app(
    test_settings: Settings,
    db_session_factory: sessionmaker[Session],
):
    """Build FastAPI test application with overridden settings and DB dependency."""
    application = create_app(test_settings)
    sqlite_req_lock = (
        threading.Lock()
        if test_settings.DATABASE_URL.startswith("sqlite")
        else None
    )

    def _override_get_db() -> Generator[Session, None, None]:
        if sqlite_req_lock is not None:
            sqlite_req_lock.acquire()
        db = db_session_factory()
        try:
            yield db
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
            if sqlite_req_lock is not None:
                sqlite_req_lock.release()

    application.dependency_overrides[get_db] = _override_get_db
    application.dependency_overrides[get_settings] = lambda: test_settings
    return application


@pytest.fixture()
def client(app) -> Generator[TestClient, None, None]:
    """Return an unauthenticated FastAPI TestClient."""
    with TestClient(app) as test_client:
        yield test_client
