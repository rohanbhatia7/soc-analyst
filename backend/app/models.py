import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import INET, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base
from .limits import (
    MAX_EMAIL_LENGTH,
    MAX_FILENAME_LENGTH,
    MAX_FINDING_TITLE_LENGTH,
    MAX_HTTP_STATUS,
    MAX_UPLOAD_BYTES,
    MIN_HTTP_STATUS,
)

SESSION_TOKEN_HASH_LENGTH = 64


def now():
    """Return the current UTC datetime for database timestamps."""
    return datetime.now(timezone.utc)


class User(Base):
    """Store an analyst’s email and password hash."""

    __tablename__ = "users"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(MAX_EMAIL_LENGTH), unique=True)
    password_hash: Mapped[str] = mapped_column(Text)


class Session(Base):
    """Associate a hashed session token with a user and expiry time."""

    __tablename__ = "sessions"
    token_hash: Mapped[str] = mapped_column(
        String(SESSION_TOKEN_HASH_LENGTH), primary_key=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Investigation(Base):
    """Track an upload, its owner, processing state, and optional AI summary."""

    __tablename__ = "investigations"
    __table_args__ = (
        CheckConstraint("status IN ('processing','completed','failed')"),
        CheckConstraint("ai_status IN ('pending','completed','unavailable','failed')"),
        CheckConstraint(f"file_size_bytes BETWEEN 1 AND {MAX_UPLOAD_BYTES}"),
        Index("ix_investigations_owner_created", "user_id", "created_at"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )
    original_filename: Mapped[str] = mapped_column(String(MAX_FILENAME_LENGTH))
    storage_key: Mapped[str] = mapped_column(Text, unique=True)
    file_size_bytes: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String, default="processing")
    ai_status: Mapped[str] = mapped_column(String, default="pending")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    results_ready_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    processing_error: Mapped[str | None] = mapped_column(Text)
    ai_error: Mapped[str | None] = mapped_column(Text)
    summary: Mapped[str | None] = mapped_column(Text)
    ai_model: Mapped[str | None] = mapped_column(Text)
    parse_errors: Mapped[list] = mapped_column(
        JSON().with_variant(JSONB, "postgresql"), default=list
    )


class Event(Base):
    """Store a parsed request and the original line from its investigation."""

    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint("investigation_id", "line_number"),
        CheckConstraint("line_number > 0"),
        CheckConstraint(f"status_code BETWEEN {MIN_HTTP_STATUS} AND {MAX_HTTP_STATUS}"),
        CheckConstraint("response_bytes >= 0"),
        Index(
            "ix_events_investigation_time",
            "investigation_id",
            "occurred_at",
            "line_number",
        ),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE")
    )
    line_number: Mapped[int] = mapped_column(Integer)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    source_ip: Mapped[str] = mapped_column(String().with_variant(INET, "postgresql"))
    method: Mapped[str | None] = mapped_column(Text)
    request_target: Mapped[str | None] = mapped_column(Text)
    status_code: Mapped[int] = mapped_column(Integer)
    response_bytes: Mapped[int | None] = mapped_column(BigInteger)
    user_agent: Mapped[str | None] = mapped_column(Text)
    raw_line: Mapped[str] = mapped_column(Text)


class Finding(Base):
    """Store a rule or AI observation with confidence and explanation."""

    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint("source IN ('rule','ai')"),
        CheckConstraint("severity IN ('low','medium','high','critical')"),
        CheckConstraint("confidence >= 0 AND confidence <= 1"),
    )
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    source: Mapped[str] = mapped_column(String)
    title: Mapped[str] = mapped_column(String(MAX_FINDING_TITLE_LENGTH))
    severity: Mapped[str] = mapped_column(String)
    confidence: Mapped[float]
    explanation: Mapped[str] = mapped_column(Text)


class FindingEvent(Base):
    """Link a finding to an event that supports it."""

    __tablename__ = "finding_events"
    finding_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True
    )
    event_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("events.id", ondelete="CASCADE"), primary_key=True, index=True
    )
