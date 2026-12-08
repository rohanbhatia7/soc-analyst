"""Expose session, upload, and investigation endpoints for the SOC workspace."""

import hashlib
import ipaddress
import os
import re
import secrets
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from pathlib import Path
from typing import Annotated

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import (
    BackgroundTasks,
    Depends,
    FastAPI,
    HTTPException,
    Query,
    Request,
    Response,
)
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, SecretStr
from sqlalchemy import case, exists, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from .db import SessionLocal, get_db
from .limits import (
    MAX_EMAIL_LENGTH,
    MAX_FILENAME_LENGTH,
    MAX_HTTP_STATUS,
    MAX_UPLOAD_BYTES,
    MAX_UPLOAD_SIZE_MIB,
    MIN_HTTP_STATUS,
)
from .models import Event, Finding, FindingEvent, Investigation, Session, User, now
from .processing import process_investigation
from .timeline import build_timeline

UPLOAD_DIR = Path(os.getenv("UPLOAD_DIR", "./uploads"))
ORIGIN = os.getenv("APP_ORIGIN", "http://localhost:5173")
SECURE = os.getenv("COOKIE_SECURE", "false").lower() == "true"
PASSWORDS = PasswordHasher()
COOKIE = "soc_session"
SESSION_LIFETIME = timedelta(hours=8)
SESSION_TOKEN_BYTES = 32
DUMMY_HASH = PASSWORDS.hash(secrets.token_urlsafe(SESSION_TOKEN_BYTES))
MIN_REGISTRATION_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128
EMAIL_PATTERN = re.compile(
    r"[a-z0-9.!#$%&'*+/=?^_{}|~\x60-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+"
)
MAX_UPLOAD_LINES = 50_000
MAX_UPLOAD_FILES = 1
MAX_UPLOAD_OPTIONS = 1
UPLOAD_SUFFIXES = {".log", ".txt"}
FIRST_PAGE = 1
DEFAULT_PAGE_SIZE = 50
MAX_PAGE_SIZE = 100
MAX_REQUEST_TARGET_FILTER_LENGTH = 500
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
DB = Annotated[DbSession, Depends(get_db)]
PageNumber = Annotated[int, Query(ge=FIRST_PAGE)]
PageSize = Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)]


# Application startup and middleware


@asynccontextmanager
async def lifespan(_app):
    """Prepare storage and recover interrupted jobs before yielding control to FastAPI."""
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    with SessionLocal() as db:
        email = os.getenv("DEMO_EMAIL", "analyst@example.com").strip().lower()
        if not db.scalar(select(User).where(User.email == email)):
            db.add(
                User(
                    email=email,
                    password_hash=PASSWORDS.hash(
                        os.getenv("DEMO_PASSWORD", "local-demo-password")
                    ),
                )
            )
        for inv in db.scalars(
            select(Investigation).where(Investigation.status == "processing")
        ):
            inv.status, inv.finished_at = "failed", now()
            inv.processing_error = (
                "Processing was interrupted. Upload the file again to retry."
            )
            if inv.ai_status == "pending":
                inv.ai_status = "failed"
                inv.ai_error = "Analysis interrupted."
        db.commit()
    yield


app = FastAPI(title="SOC Analyst", lifespan=lifespan)


@app.middleware("http")
async def origin_check(request: Request, call_next):
    """Reject POSTs from other origins or return the downstream response."""
    if request.method == "POST" and request.headers.get("origin") != ORIGIN:
        return JSONResponse(
            {"detail": "Request origin not allowed."}, status_code=HTTPStatus.FORBIDDEN
        )
    return await call_next(request)


# Request schemas


class Login(BaseModel):
    """Email and password submitted to sign in."""

    email: str = Field(min_length=1, max_length=MAX_EMAIL_LENGTH)
    password: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)


class Registration(BaseModel):
    """Email and password submitted to create an account."""

    email: str = Field(max_length=MAX_EMAIL_LENGTH)
    password: SecretStr


# Shared helpers


def utc(value):
    """Normalize a datetime to UTC, treating naive values as UTC and preserving None."""
    if value is None:
        return None
    return (
        value.replace(tzinfo=timezone.utc)
        if value.tzinfo is None
        else value.astimezone(timezone.utc)
    )


def stamp(value):
    """Serialize a datetime as an ISO UTC string or return None for a missing value."""
    return utc(value).isoformat().replace("+00:00", "Z") if value else None


def digest(token):
    """Return the SHA-256 hex digest of a session token for storage and lookup."""
    return hashlib.sha256(token.encode()).hexdigest()


def configured_ai_model() -> str:
    """Return the configured local model name or an empty string when disabled."""
    return os.getenv("LOCAL_AI_MODEL", "").strip()


def session_payload(user: User):
    """Build the public session payload from a user and the configured local model."""
    return {
        "user": {"id": str(user.id), "email": user.email},
        "ai_model": configured_ai_model() or None,
    }


def start_session(user: User, request: Request, response: Response, db: DbSession):
    """Replace the request session for the given user and return the session payload."""
    old = request.cookies.get(COOKIE)
    if old and (old_session := db.get(Session, digest(old))):
        db.delete(old_session)
    token = secrets.token_urlsafe(SESSION_TOKEN_BYTES)
    db.add(
        Session(
            token_hash=digest(token),
            user_id=user.id,
            expires_at=now() + SESSION_LIFETIME,
        )
    )
    db.commit()
    response.set_cookie(
        COOKIE,
        token,
        httponly=True,
        secure=SECURE,
        samesite="strict",
        max_age=int(SESSION_LIFETIME.total_seconds()),
        path="/",
    )
    return session_payload(user)


def current_user(request: Request, db: DB):
    """Resolve the request cookie to a user or reject a missing or expired session."""
    token = request.cookies.get(COOKIE)
    session = db.get(Session, digest(token)) if token else None
    if not session or utc(session.expires_at) <= now():
        raise HTTPException(HTTPStatus.UNAUTHORIZED, "Please log in.")
    return db.get(User, session.user_id)


Auth = Annotated[User, Depends(current_user)]


def owned(db, inv_id, user):
    """Return the investigation with the given ID if the current user owns it."""
    inv = db.get(Investigation, inv_id)
    if not inv or inv.user_id != user.id:
        raise HTTPException(HTTPStatus.NOT_FOUND, "Investigation not found.")
    return inv


def ready(inv):
    """Require an investigation to have readable results or raise HTTP 409."""
    if not inv.results_ready_at:
        raise HTTPException(HTTPStatus.CONFLICT, "Results are not ready.")


def paginate(items, total, number, size):
    """Wrap the given items, total, page number, and size in the API page shape."""
    return {"items": items, "total": total, "page": number, "page_size": size}


def inv_item(db, inv):
    """Serialize an investigation for listings, including its event and finding counts."""
    return dict(
        id=str(inv.id),
        original_filename=inv.original_filename,
        file_size_bytes=inv.file_size_bytes,
        status=inv.status,
        ai_status=inv.ai_status,
        created_at=stamp(inv.created_at),
        finished_at=stamp(inv.finished_at),
        results_ready=inv.results_ready_at is not None,
        event_count=db.scalar(
            select(func.count())
            .select_from(Event)
            .where(Event.investigation_id == inv.id)
        ),
        finding_count=db.scalar(
            select(func.count())
            .select_from(Finding)
            .where(Finding.investigation_id == inv.id)
        ),
    )


def serialize_events(db, rows):
    """Convert event rows to response records with their linked findings."""
    links = {}
    if rows:
        for event_id, finding in db.execute(
            select(FindingEvent.event_id, Finding)
            .join(Finding, Finding.id == FindingEvent.finding_id)
            .where(FindingEvent.event_id.in_([e.id for e in rows]))
            .order_by(Finding.id)
        ):
            links.setdefault(event_id, []).append(
                dict(
                    id=str(finding.id),
                    title=finding.title,
                    source=finding.source,
                    severity=finding.severity,
                    confidence=finding.confidence,
                )
            )
    return [
        dict(
            id=str(e.id),
            line_number=e.line_number,
            occurred_at=stamp(e.occurred_at),
            source_ip=str(e.source_ip),
            method=e.method,
            request_target=e.request_target,
            status_code=e.status_code,
            response_bytes=e.response_bytes,
            user_agent=e.user_agent,
            raw_line=e.raw_line,
            findings=links.get(e.id, []),
        )
        for e in rows
    ]


# API endpoints: authentication


@app.post("/api/auth/login")
def login(body: Login, request: Request, response: Response, db: DB):
    """Verify submitted credentials and return the user and model with a new session cookie."""
    user = db.scalar(select(User).where(User.email == body.email.strip().lower()))
    # Verify a dummy hash too, so unknown users do not bypass password hashing.
    encoded = user.password_hash if user else DUMMY_HASH
    try:
        PASSWORDS.verify(encoded, body.password)
    except VerificationError:
        raise HTTPException(
            HTTPStatus.UNAUTHORIZED, "Invalid email or password."
        ) from None
    if not user:
        raise HTTPException(HTTPStatus.UNAUTHORIZED, "Invalid email or password.")
    return start_session(user, request, response, db)


@app.post("/api/auth/register", status_code=HTTPStatus.CREATED)
def register(body: Registration, request: Request, response: Response, db: DB):
    """Validate email and password, create an account, and return a signed-in session."""
    email = body.email.strip().lower()
    if len(email) > MAX_EMAIL_LENGTH or not EMAIL_PATTERN.fullmatch(email):
        raise HTTPException(
            HTTPStatus.UNPROCESSABLE_ENTITY, "Enter a valid email address."
        )
    password = body.password.get_secret_value()
    if not MIN_REGISTRATION_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        raise HTTPException(
            HTTPStatus.UNPROCESSABLE_ENTITY,
            f"Use a password between {MIN_REGISTRATION_PASSWORD_LENGTH} and {MAX_PASSWORD_LENGTH} characters.",
        )

    user = User(email=email, password_hash=PASSWORDS.hash(password))
    db.add(user)
    try:
        # The unique constraint also covers concurrent registrations.
        db.flush()
    except IntegrityError:
        db.rollback()
        if db.scalar(select(User.id).where(User.email == email)):
            raise HTTPException(
                HTTPStatus.CONFLICT,
                "An account with that email already exists. Sign in instead.",
            ) from None
        raise
    return start_session(user, request, response, db)


@app.post("/api/auth/logout", status_code=HTTPStatus.NO_CONTENT)
def logout(request: Request, db: DB):
    """Revoke the request session and clear its cookie, returning 204 or 401."""
    token = request.cookies.get(COOKIE)
    session = db.get(Session, digest(token)) if token else None
    valid = session is not None and utc(session.expires_at) > now()
    if session:
        db.delete(session)
        db.commit()
    response = (
        Response(status_code=HTTPStatus.NO_CONTENT)
        if valid
        else JSONResponse(
            {"detail": "Please log in."}, status_code=HTTPStatus.UNAUTHORIZED
        )
    )
    response.delete_cookie(
        COOKIE, path="/", httponly=True, secure=SECURE, samesite="strict"
    )
    return response


@app.get("/api/auth/me")
def me(user: Auth):
    """Return the authenticated user and available model for the current session."""
    return session_payload(user)


# API endpoints: investigations


@app.post("/api/investigations", status_code=HTTPStatus.ACCEPTED)
async def upload(request: Request, background: BackgroundTasks, user: Auth, db: DB):
    """Validate and save a multipart log, then return the investigation queued for processing."""
    if not request.headers.get("content-type", "").startswith("multipart/form-data"):
        raise HTTPException(
            HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
            "Use multipart/form-data with one file field.",
        )
    try:
        async with request.form(
            max_files=MAX_UPLOAD_FILES, max_fields=MAX_UPLOAD_OPTIONS
        ) as form:
            files = form.getlist("file")
            if len(files) != MAX_UPLOAD_FILES or not hasattr(files[0], "filename"):
                raise HTTPException(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "Upload exactly one file named file.",
                )
            if set(form) - {"file", "analyze_with_ai"}:
                raise HTTPException(
                    HTTPStatus.UNPROCESSABLE_ENTITY, "Unexpected upload field."
                )
            choices = form.getlist("analyze_with_ai")
            if choices and (
                len(choices) != MAX_UPLOAD_OPTIONS
                or choices[0] not in ("true", "false")
            ):
                raise HTTPException(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "analyze_with_ai must be true or false.",
                )
            model = configured_ai_model() if choices == ["true"] else ""
            if choices == ["true"] and not model:
                raise HTTPException(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    "Local AI is not configured. Upload with AI turned off.",
                )
            file = files[0]
            filename = (file.filename or "").replace("\\", "/").split("/")[-1]
            if not filename or len(filename) > MAX_FILENAME_LENGTH:
                raise HTTPException(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    f"Filename must be between 1 and {MAX_FILENAME_LENGTH} characters.",
                )
            if Path(filename).suffix.lower() not in UPLOAD_SUFFIXES:
                raise HTTPException(
                    HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                    "Use a .log or .txt NGINX combined log file.",
                )
            content = await file.read(MAX_UPLOAD_BYTES + 1)
    except Exception as exc:
        from starlette.exceptions import HTTPException as StarletteHTTPException

        if (
            isinstance(exc, StarletteHTTPException)
            and exc.status_code == HTTPStatus.BAD_REQUEST
        ):
            raise HTTPException(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                "Upload one file and at most one AI option.",
            ) from None
        raise
    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            f"File exceeds the {MAX_UPLOAD_SIZE_MIB} MiB limit.",
        )
    if b"\x00" in content:
        raise HTTPException(
            HTTPStatus.UNPROCESSABLE_ENTITY, "Binary files are not supported."
        )
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(
            HTTPStatus.UNPROCESSABLE_ENTITY, "File must use UTF-8 encoding."
        ) from None
    if not text.strip():
        raise HTTPException(HTTPStatus.UNPROCESSABLE_ENTITY, "File is empty.")
    if sum(bool(line.strip()) for line in text.splitlines()) > MAX_UPLOAD_LINES:
        raise HTTPException(
            HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            f"File exceeds {MAX_UPLOAD_LINES:,} nonblank lines.",
        )
    inv = Investigation(
        id=uuid.uuid4(),
        user_id=user.id,
        original_filename=filename,
        storage_key=f"{uuid.uuid4()}.log",
        file_size_bytes=len(content),
        ai_status="pending" if model else "unavailable",
    )
    path = UPLOAD_DIR / inv.storage_key
    try:
        path.write_bytes(content)
        db.add(inv)
        db.commit()
    except Exception:
        db.rollback()
        path.unlink(missing_ok=True)
        raise HTTPException(
            HTTPStatus.INTERNAL_SERVER_ERROR, "Could not save the upload."
        ) from None
    result = inv_item(db, inv)
    background.add_task(process_investigation, inv.id, UPLOAD_DIR, model)
    return {"investigation": result}


@app.get("/api/investigations")
def investigations(
    user: Auth,
    db: DB,
    page: PageNumber = FIRST_PAGE,
    page_size: PageSize = DEFAULT_PAGE_SIZE,
):
    """Return the requested page of the user's investigations, newest first."""
    query = select(Investigation).where(Investigation.user_id == user.id)
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    rows = db.scalars(
        query.order_by(Investigation.created_at.desc(), Investigation.id.desc())
        .offset((page - FIRST_PAGE) * page_size)
        .limit(page_size)
    )
    return paginate([inv_item(db, row) for row in rows], total, page, page_size)


@app.get("/api/investigations/{inv_id}")
def investigation(inv_id: uuid.UUID, user: Auth, db: DB):
    """Return an owned investigation with parse errors, time bounds, and result counts."""
    inv = owned(db, inv_id, user)
    first, last, ips = db.execute(
        select(
            func.min(Event.occurred_at),
            func.max(Event.occurred_at),
            func.count(func.distinct(Event.source_ip)),
        ).where(Event.investigation_id == inv.id)
    ).one()
    flagged = db.scalar(
        select(func.count(func.distinct(Event.id)))
        .join(FindingEvent, FindingEvent.event_id == Event.id)
        .where(Event.investigation_id == inv.id)
    )
    return {
        **inv_item(db, inv),
        "processing_error": inv.processing_error,
        "ai_error": inv.ai_error,
        "summary": inv.summary,
        "ai_model": inv.ai_model,
        "parse_errors": inv.parse_errors,
        "rejected_line_count": len(inv.parse_errors),
        "first_event_at": stamp(first),
        "last_event_at": stamp(last),
        "distinct_source_ips": ips,
        "flagged_event_count": flagged,
    }


@app.get("/api/investigations/{inv_id}/timeline")
def timeline(inv_id: uuid.UUID, user: Auth, db: DB):
    """Return UTC event and flag counts per bucket for an owned investigation."""
    ready(owned(db, inv_id, user))
    # EXISTS counts each flagged event once, even if it supports many findings.
    has_finding = exists().where(FindingEvent.event_id == Event.id)
    rows = db.execute(
        select(Event.occurred_at, has_finding)
        .where(Event.investigation_id == inv_id)
        .order_by(Event.occurred_at)
    )
    return build_timeline([(occurred_at, flagged) for occurred_at, flagged in rows])


@app.get("/api/investigations/{inv_id}/events")
def events(
    inv_id: uuid.UUID,
    user: Auth,
    db: DB,
    page: PageNumber = FIRST_PAGE,
    page_size: PageSize = DEFAULT_PAGE_SIZE,
    from_: Annotated[datetime | None, Query(alias="from")] = None,
    to: datetime | None = None,
    source_ip: str | None = None,
    status_code: Annotated[
        int | None, Query(ge=MIN_HTTP_STATUS, le=MAX_HTTP_STATUS)
    ] = None,
    request_target: Annotated[
        str | None, Query(min_length=1, max_length=MAX_REQUEST_TARGET_FILTER_LENGTH)
    ] = None,
    flagged: bool | None = None,
    finding_id: uuid.UUID | None = None,
):
    """Return a page of an investigation's events that match the supplied filters."""
    ready(owned(db, inv_id, user))
    for bound in (from_, to):
        if bound is not None and bound.tzinfo is None:
            raise HTTPException(
                HTTPStatus.UNPROCESSABLE_ENTITY, "Time filters must include a timezone."
            )
    if from_ and to and from_ >= to:
        raise HTTPException(HTTPStatus.UNPROCESSABLE_ENTITY, "from must be before to.")
    query = select(Event).where(Event.investigation_id == inv_id)
    if from_:
        query = query.where(Event.occurred_at >= from_)
    if to:
        query = query.where(Event.occurred_at < to)
    if source_ip is not None:
        try:
            source_ip = str(ipaddress.ip_address(source_ip))
        except ValueError:
            raise HTTPException(
                HTTPStatus.UNPROCESSABLE_ENTITY, "Invalid source IP."
            ) from None
        query = query.where(Event.source_ip == source_ip)
    if status_code is not None:
        query = query.where(Event.status_code == status_code)
    if request_target is not None:
        query = query.where(
            Event.request_target.contains(request_target, autoescape=True)
        )
    if flagged is not None:
        linked = exists().where(FindingEvent.event_id == Event.id)
        query = query.where(linked if flagged else ~linked)
    if finding_id:
        finding = db.get(Finding, finding_id)
        if not finding or finding.investigation_id != inv_id:
            raise HTTPException(HTTPStatus.NOT_FOUND, "Finding not found.")
        query = query.where(
            exists().where(
                FindingEvent.event_id == Event.id, FindingEvent.finding_id == finding_id
            )
        )
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    rows = list(
        db.scalars(
            query.order_by(Event.occurred_at, Event.line_number)
            .offset((page - FIRST_PAGE) * page_size)
            .limit(page_size)
        )
    )
    return paginate(serialize_events(db, rows), total, page, page_size)


@app.get("/api/investigations/{inv_id}/events/{event_id}")
def event_detail(inv_id: uuid.UUID, event_id: uuid.UUID, user: Auth, db: DB):
    """Return a single event with its linked findings if it belongs to the investigation."""
    ready(owned(db, inv_id, user))
    event = db.get(Event, event_id)
    if not event or event.investigation_id != inv_id:
        raise HTTPException(HTTPStatus.NOT_FOUND, "Event not found.")
    return serialize_events(db, [event])[0]


@app.get("/api/investigations/{inv_id}/findings")
def findings(
    inv_id: uuid.UUID,
    user: Auth,
    db: DB,
    page: PageNumber = FIRST_PAGE,
    page_size: PageSize = DEFAULT_PAGE_SIZE,
):
    """Page through an owned investigation's findings with their evidence counts and time bounds."""
    ready(owned(db, inv_id, user))
    owned_findings = Finding.investigation_id == inv_id
    total = db.scalar(select(func.count(Finding.id)).where(owned_findings))
    severity_order = case(SEVERITY_RANK, value=Finding.severity)
    rows = db.execute(
        select(
            Finding,
            func.min(Event.occurred_at),
            func.max(Event.occurred_at),
            func.count(Event.id),
        )
        .join(FindingEvent, FindingEvent.finding_id == Finding.id)
        .join(
            Event,
            (Event.id == FindingEvent.event_id)
            & (Event.investigation_id == Finding.investigation_id),
        )
        .where(owned_findings)
        .group_by(Finding.id)
        .order_by(severity_order, Finding.confidence.desc(), Finding.id)
        .offset((page - FIRST_PAGE) * page_size)
        .limit(page_size)
    )
    items = [
        {
            "id": str(finding.id),
            "source": finding.source,
            "title": finding.title,
            "severity": finding.severity,
            "confidence": finding.confidence,
            "explanation": finding.explanation,
            "first_event_at": stamp(first),
            "last_event_at": stamp(last),
            "evidence_count": count,
        }
        for finding, first, last, count in rows
    ]
    return paginate(items, total, page, page_size)
