"""Initial TrustVault schema, append-only audit triggers, and role grants.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-10
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_schema"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

GENESIS_HASH = "0" * 64


def upgrade() -> None:
    user_role_enum = postgresql.ENUM("USER", "ADMIN", name="user_role", create_type=False)
    share_permission_enum = postgresql.ENUM(
        "VIEW", "DOWNLOAD", name="share_permission", create_type=False
    )
    share_status_enum = postgresql.ENUM(
        "ACTIVE", "REVOKED", name="share_status", create_type=False
    )
    audit_outcome_enum = postgresql.ENUM(
        "SUCCESS", "FAILURE", name="audit_outcome", create_type=False
    )

    user_role_enum.create(op.get_bind(), checkfirst=True)
    share_permission_enum.create(op.get_bind(), checkfirst=True)
    share_status_enum.create(op.get_bind(), checkfirst=True)
    audit_outcome_enum.create(op.get_bind(), checkfirst=True)

    op.create_table(
        "users",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("full_name", sa.String(length=150), nullable=False),
        sa.Column("password_hash", sa.String(length=512), nullable=False),
        sa.Column(
            "role",
            user_role_enum,
            nullable=False,
            server_default="USER",
        ),
        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("ix_users_email", "users", ["email"], unique=True)

    op.create_table(
        "sessions",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "user_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("csrf_token", sa.String(length=128), nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column("user_agent", sa.String(length=512), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "last_seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_sessions_user_id", "sessions", ["user_id"], unique=False)
    op.create_index("ix_sessions_token_hash", "sessions", ["token_hash"], unique=True)
    op.create_index("ix_sessions_expires_at", "sessions", ["expires_at"], unique=False)

    op.create_table(
        "login_attempts",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("email_normalized", sa.String(length=320), nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=False),
        sa.Column(
            "succeeded",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "attempted_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index(
        "ix_login_attempts_email_normalized",
        "login_attempts",
        ["email_normalized"],
        unique=False,
    )
    op.create_index(
        "ix_login_attempts_ip_address",
        "login_attempts",
        ["ip_address"],
        unique=False,
    )
    op.create_index(
        "ix_login_attempts_attempted_at",
        "login_attempts",
        ["attempted_at"],
        unique=False,
    )
    op.create_index(
        "ix_login_attempts_email_time",
        "login_attempts",
        ["email_normalized", "attempted_at"],
        unique=False,
    )
    op.create_index(
        "ix_login_attempts_ip_time",
        "login_attempts",
        ["ip_address", "attempted_at"],
        unique=False,
    )

    op.create_table(
        "documents",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "owner_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("original_filename", sa.String(length=255), nullable=False),
        sa.Column("storage_key", sa.String(length=64), nullable=False),
        sa.Column("mime_type", sa.String(length=128), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("sha256_fingerprint", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint("size_bytes > 0", name="ck_documents_size_positive"),
        sa.UniqueConstraint("storage_key", name="uq_documents_storage_key"),
    )
    op.create_index("ix_documents_owner_id", "documents", ["owner_id"], unique=False)
    op.create_index(
        "ix_documents_sha256_fingerprint",
        "documents",
        ["sha256_fingerprint"],
        unique=False,
    )

    op.create_table(
        "document_shares",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "document_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("documents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "recipient_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "granted_by_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("permission", share_permission_enum, nullable=False),
        sa.Column(
            "status",
            share_status_enum,
            nullable=False,
            server_default="ACTIVE",
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "revoked_by_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.CheckConstraint(
            "(status = 'ACTIVE' AND revoked_at IS NULL) OR "
            "(status = 'REVOKED' AND revoked_at IS NOT NULL)",
            name="ck_document_shares_status_revoked_at",
        ),
    )
    op.create_index(
        "ix_document_shares_document_id",
        "document_shares",
        ["document_id"],
        unique=False,
    )
    op.create_index(
        "ix_document_shares_recipient_id",
        "document_shares",
        ["recipient_id"],
        unique=False,
    )
    op.create_index(
        "ix_document_shares_status",
        "document_shares",
        ["status"],
        unique=False,
    )
    op.create_index(
        "uq_active_share_per_doc_recipient",
        "document_shares",
        ["document_id", "recipient_id"],
        unique=True,
        postgresql_where=sa.text("status = 'ACTIVE'"),
    )

    op.create_table(
        "audit_chain_head",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column(
            "last_seq",
            sa.BigInteger(),
            nullable=False,
            server_default="0",
        ),
        sa.Column(
            "last_hash",
            sa.String(length=64),
            nullable=False,
            server_default=GENESIS_HASH,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint("id = 1", name="ck_audit_chain_head_singleton"),
        sa.CheckConstraint("last_seq >= 0", name="ck_audit_chain_head_seq_non_neg"),
    )

    op.execute(
        sa.text(
            "INSERT INTO audit_chain_head (id, last_seq, last_hash) "
            "VALUES (1, 0, :genesis) ON CONFLICT (id) DO NOTHING"
        ).bindparams(genesis=GENESIS_HASH)
    )

    op.create_table(
        "audit_events",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("seq_num", sa.BigInteger(), nullable=False),
        sa.Column("actor_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("document_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("target_user_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("outcome", audit_outcome_enum, nullable=False),
        sa.Column(
            "details",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("prev_hash", sa.String(length=64), nullable=False),
        sa.Column("event_hash", sa.String(length=64), nullable=False),
        sa.CheckConstraint("seq_num > 0", name="ck_audit_events_seq_positive"),
        sa.UniqueConstraint("seq_num", name="uq_audit_events_seq_num"),
        sa.UniqueConstraint("event_hash", name="uq_audit_events_event_hash"),
    )
    op.create_index("ix_audit_events_seq_num", "audit_events", ["seq_num"], unique=True)
    op.create_index("ix_audit_events_actor_id", "audit_events", ["actor_id"], unique=False)
    op.create_index("ix_audit_events_action", "audit_events", ["action"], unique=False)
    op.create_index(
        "ix_audit_events_document_id", "audit_events", ["document_id"], unique=False
    )
    op.create_index(
        "ix_audit_events_target_user_id",
        "audit_events",
        ["target_user_id"],
        unique=False,
    )
    op.create_index("ix_audit_events_outcome", "audit_events", ["outcome"], unique=False)
    op.create_index(
        "ix_audit_events_occurred_at", "audit_events", ["occurred_at"], unique=False
    )

    op.create_table(
        "audit_checkpoints",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("seq_num", sa.BigInteger(), nullable=False),
        sa.Column("event_hash", sa.String(length=64), nullable=False),
        sa.Column("hmac_signature", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint("seq_num", name="uq_audit_checkpoints_seq_num"),
    )
    op.create_index(
        "ix_audit_checkpoints_seq_num", "audit_checkpoints", ["seq_num"], unique=True
    )

    # Append-only database triggers on audit_events and audit_checkpoints
    op.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_audit_mutation()
        RETURNS TRIGGER AS $$
        BEGIN
            RAISE EXCEPTION 'Table % is append-only; % operations are prohibited', TG_TABLE_NAME, TG_OP;
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_audit_events_no_update_delete
        BEFORE UPDATE OR DELETE ON audit_events
        FOR EACH ROW
        EXECUTE FUNCTION prevent_audit_mutation();
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_audit_events_no_truncate
        BEFORE TRUNCATE ON audit_events
        FOR EACH STATEMENT
        EXECUTE FUNCTION prevent_audit_mutation();
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_audit_checkpoints_no_update_delete
        BEFORE UPDATE OR DELETE ON audit_checkpoints
        FOR EACH ROW
        EXECUTE FUNCTION prevent_audit_mutation();
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_audit_checkpoints_no_truncate
        BEFORE TRUNCATE ON audit_checkpoints
        FOR EACH STATEMENT
        EXECUTE FUNCTION prevent_audit_mutation();
        """
    )

    # Least-privilege runtime role grants (applied when trustvault_app role exists)
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustvault_app') THEN
                REVOKE ALL ON TABLE
                    users, sessions, login_attempts, documents, document_shares,
                    audit_chain_head, audit_events, audit_checkpoints
                FROM PUBLIC, trustvault_app;

                GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
                    users, sessions, login_attempts, documents, document_shares
                TO trustvault_app;

                GRANT SELECT, UPDATE ON TABLE audit_chain_head TO trustvault_app;
                GRANT SELECT, INSERT ON TABLE audit_events TO trustvault_app;
                GRANT SELECT, INSERT ON TABLE audit_checkpoints TO trustvault_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_audit_checkpoints_no_truncate ON audit_checkpoints;")
    op.execute("DROP TRIGGER IF EXISTS trg_audit_checkpoints_no_update_delete ON audit_checkpoints;")
    op.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_truncate ON audit_events;")
    op.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_update_delete ON audit_events;")
    op.execute("DROP FUNCTION IF EXISTS prevent_audit_mutation();")

    op.drop_table("audit_checkpoints")
    op.drop_table("audit_events")
    op.drop_table("audit_chain_head")
    op.drop_table("document_shares")
    op.drop_table("documents")
    op.drop_table("login_attempts")
    op.drop_table("sessions")
    op.drop_table("users")

    postgresql.ENUM(name="audit_outcome").drop(op.get_bind(), checkfirst=True)
    postgresql.ENUM(name="share_status").drop(op.get_bind(), checkfirst=True)
    postgresql.ENUM(name="share_permission").drop(op.get_bind(), checkfirst=True)
    postgresql.ENUM(name="user_role").drop(op.get_bind(), checkfirst=True)
