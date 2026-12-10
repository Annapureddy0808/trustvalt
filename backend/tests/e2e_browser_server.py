"""
Test-only local E2E server runner for browser integration verification when
no PostgreSQL instance is running on the local developer machine.
Production runtime (`app.main:app`) always requires PostgreSQL.
"""

import tempfile
from collections.abc import Generator
from pathlib import Path

import uvicorn
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.main import create_app
from app.models import AuditChainHead, Base, GENESIS_HASH


def build_e2e_app():
    tmp_dir = Path(tempfile.mkdtemp(prefix="trustvault_e2e_"))
    storage_dir = tmp_dir / "private_storage"
    storage_dir.mkdir(parents=True, exist_ok=True)
    db_path = tmp_dir / "e2e_trustvault.db"

    settings = Settings(
        APP_ENV="test",
        DEBUG=False,
        FRONTEND_ORIGIN="http://127.0.0.1:5173",
        DATABASE_URL=f"sqlite:///{db_path}",
        MIGRATION_DATABASE_URL=f"sqlite:///{db_path}",
        SECRET_KEY="e2e-test-secret-key-not-for-production",
        AUDIT_CHECKPOINT_HMAC_KEY="e2e-test-hmac-key-not-for-production",
        PRIVATE_STORAGE_DIR=storage_dir,
        COOKIE_SECURE=False,
        COOKIE_SAMESITE="lax",
    )

    engine = create_engine(
        settings.DATABASE_URL,
        connect_args={"check_same_thread": False, "timeout": 30.0},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_conn, _record) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA busy_timeout=30000")
        cur.close()

    Base.metadata.create_all(bind=engine)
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

    factory = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )
    app = create_app(settings)

    def _override_db() -> Generator[Session, None, None]:
        db = factory()
        try:
            yield db
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: settings
    return app


if __name__ == "__main__":
    uvicorn.run(build_e2e_app(), host="127.0.0.1", port=8000, log_level="warning")
