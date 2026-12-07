"""Initial prototype schema."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import INET, JSONB

revision = "001"
down_revision = None


def upgrade():
    op.create_table(
        "users",
        sa.Column("id", sa.Uuid, primary_key=True),
        sa.Column("email", sa.String(254), unique=True, nullable=False),
        sa.Column("password_hash", sa.Text, nullable=False),
    )
    op.create_table(
        "sessions",
        sa.Column("token_hash", sa.String(64), primary_key=True),
        sa.Column(
            "user_id",
            sa.Uuid,
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "investigations",
        sa.Column("id", sa.Uuid, primary_key=True),
        sa.Column(
            "user_id",
            sa.Uuid,
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("original_filename", sa.String(255), nullable=False),
        sa.Column("storage_key", sa.Text, unique=True, nullable=False),
        sa.Column("file_size_bytes", sa.Integer, nullable=False),
        sa.Column("status", sa.String, nullable=False),
        sa.Column("ai_status", sa.String, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.Column("results_ready_at", sa.DateTime(timezone=True)),
        sa.Column("processing_error", sa.Text),
        sa.Column("ai_error", sa.Text),
        sa.Column("summary", sa.Text),
        sa.Column("ai_model", sa.Text),
        sa.Column(
            "parse_errors", sa.JSON().with_variant(JSONB, "postgresql"), nullable=False
        ),
        sa.CheckConstraint("status IN ('processing','completed','failed')"),
        sa.CheckConstraint(
            "ai_status IN ('pending','completed','unavailable','failed')"
        ),
        sa.CheckConstraint("file_size_bytes BETWEEN 1 AND 10485760"),
    )
    op.create_index(
        "ix_investigations_owner_created", "investigations", ["user_id", "created_at"]
    )
    op.create_table(
        "events",
        sa.Column("id", sa.Uuid, primary_key=True),
        sa.Column(
            "investigation_id",
            sa.Uuid,
            sa.ForeignKey("investigations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("line_number", sa.Integer, nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "source_ip", sa.String().with_variant(INET, "postgresql"), nullable=False
        ),
        sa.Column("method", sa.Text),
        sa.Column("request_target", sa.Text),
        sa.Column("status_code", sa.Integer, nullable=False),
        sa.Column("response_bytes", sa.BigInteger),
        sa.Column("user_agent", sa.Text),
        sa.Column("raw_line", sa.Text, nullable=False),
        sa.UniqueConstraint("investigation_id", "line_number"),
        sa.CheckConstraint("line_number > 0"),
        sa.CheckConstraint("status_code BETWEEN 100 AND 599"),
        sa.CheckConstraint("response_bytes >= 0"),
    )
    op.create_index(
        "ix_events_investigation_time",
        "events",
        ["investigation_id", "occurred_at", "line_number"],
    )
    op.create_table(
        "findings",
        sa.Column("id", sa.Uuid, primary_key=True),
        sa.Column(
            "investigation_id",
            sa.Uuid,
            sa.ForeignKey("investigations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("source", sa.String, nullable=False),
        sa.Column("title", sa.String(160), nullable=False),
        sa.Column("severity", sa.String, nullable=False),
        sa.Column("confidence", sa.Float, nullable=False),
        sa.Column("explanation", sa.Text, nullable=False),
        sa.CheckConstraint("source IN ('rule','ai')"),
        sa.CheckConstraint("severity IN ('low','medium','high','critical')"),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 1"),
    )
    op.create_index("ix_findings_investigation_id", "findings", ["investigation_id"])
    op.create_table(
        "finding_events",
        sa.Column(
            "finding_id",
            sa.Uuid,
            sa.ForeignKey("findings.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "event_id",
            sa.Uuid,
            sa.ForeignKey("events.id", ondelete="CASCADE"),
            primary_key=True,
        ),
    )
    op.create_index("ix_finding_events_event_id", "finding_events", ["event_id"])


def downgrade():
    for table in (
        "finding_events",
        "findings",
        "events",
        "investigations",
        "sessions",
        "users",
    ):
        op.drop_table(table)
