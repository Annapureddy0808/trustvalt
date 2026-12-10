"""Phase 2 verification tests for SQLAlchemy models and Alembic migrations."""

import os
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import DBAPIError, ProgrammingError

from app.models import (
    GENESIS_HASH,
    AuditChainHead,
    AuditCheckpoint,
    AuditEvent,
    Base,
    Document,
    DocumentShare,
    LoginAttempt,
    SharePermission,
    ShareStatus,
    User,
    UserRole,
    UserSession,
)

BACKEND_DIR = Path(__file__).resolve().parents[1]


def test_metadata_contains_expected_tables() -> None:
    expected = {
        "users",
        "sessions",
        "login_attempts",
        "documents",
        "document_shares",
        "audit_chain_head",
        "audit_events",
        "audit_checkpoints",
    }
    assert expected.issubset(set(Base.metadata.tables.keys()))


def test_audit_events_has_no_cascading_foreign_keys() -> None:
    audit_table = Base.metadata.tables["audit_events"]
    assert len(audit_table.foreign_keys) == 0


def test_document_shares_constraints_and_defaults() -> None:
    shares_table = Base.metadata.tables["document_shares"]
    index_names = {idx.name for idx in shares_table.indexes}
    constraint_names = {c.name for c in shares_table.constraints}
    assert "uq_active_share_per_doc_recipient" in index_names
    assert "ck_document_shares_status_revoked_at" in constraint_names
    assert User.role.property.columns[0].default.arg == UserRole.USER


def test_alembic_offline_sql_generation() -> None:
    """Verify Alembic generates complete PostgreSQL DDL + triggers without syntax errors."""
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "alembic",
            "-x",
            "url=postgresql+psycopg://trustvault_owner:pass@localhost:5432/trustvault",
            "upgrade",
            "head",
            "--sql",
        ],
        cwd=str(BACKEND_DIR),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    sql = result.stdout
    assert "CREATE TABLE audit_events" in sql
    assert "CREATE TRIGGER trg_audit_events_no_update_delete" in sql
    assert "CREATE TRIGGER trg_audit_events_no_truncate" in sql
    assert "uq_active_share_per_doc_recipient" in sql
    assert GENESIS_HASH in sql


def _get_pg_urls() -> tuple[str | None, str | None]:
    mig_url = os.getenv("TEST_MIGRATION_DATABASE_URL")
    app_url = os.getenv("TEST_DATABASE_URL")
    return mig_url, app_url


@pytest.mark.skipif(
    not os.getenv("TEST_MIGRATION_DATABASE_URL"),
    reason="TEST_MIGRATION_DATABASE_URL not set; PostgreSQL live migration test skipped.",
)
def test_postgres_migration_triggers_and_role_grants() -> None:
    """Live PostgreSQL verification of Alembic migration, triggers, and role permissions."""
    mig_url, app_url = _get_pg_urls()
    assert mig_url is not None

    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.set_section_option(
        "alembic",
        "sqlalchemy.url",
        mig_url,
    )

    # Clean round-trip migration check
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")

    owner_engine = create_engine(mig_url, future=True)
    with owner_engine.begin() as conn:
        inspector = inspect(conn)
        tables = set(inspector.get_table_names())
        assert {
            "users",
            "sessions",
            "login_attempts",
            "documents",
            "document_shares",
            "audit_chain_head",
            "audit_events",
            "audit_checkpoints",
        }.issubset(tables)

        head = conn.execute(
            text("SELECT id, last_seq, last_hash FROM audit_chain_head WHERE id = 1")
        ).fetchone()
        assert head is not None
        assert head.last_seq == 0
        assert head.last_hash == GENESIS_HASH

        # Insert one audit row as owner and verify triggers block UPDATE / DELETE
        event_id = uuid.uuid4()
        conn.execute(
            text(
                "INSERT INTO audit_events "
                "(id, seq_num, action, outcome, details, occurred_at, prev_hash, event_hash) "
                "VALUES (:id, 1, 'LOGIN', 'SUCCESS', '{}'::jsonb, :ts, :prev, :curr)"
            ),
            {
                "id": event_id,
                "ts": datetime.now(timezone.utc),
                "prev": GENESIS_HASH,
                "curr": "a" * 64,
            },
        )

        with pytest.raises(DBAPIError, match="append-only"):
            conn.execute(
                text("UPDATE audit_events SET action = 'TAMPERED' WHERE id = :id"),
                {"id": event_id},
            )

    with owner_engine.begin() as conn:
        with pytest.raises(DBAPIError, match="append-only"):
            conn.execute(text("DELETE FROM audit_events WHERE seq_num = 1"))

    if app_url:
        app_engine = create_engine(app_url, future=True)
        with app_engine.begin() as conn:
            with pytest.raises((ProgrammingError, DBAPIError)):
                conn.execute(text("DELETE FROM audit_events WHERE seq_num = 1"))
            with pytest.raises((ProgrammingError, DBAPIError)):
                conn.execute(
                    text("UPDATE audit_events SET action = 'TAMPERED' WHERE seq_num = 1")
                )
        app_engine.dispose()

    owner_engine.dispose()
