import hashlib
import ipaddress
import os
import re
import secrets
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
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
from pydantic import BaseModel, Field, SecretStr
from sqlalchemy import case, exists, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from .db import SessionLocal, get_db
from .models import Event, Finding, FindingEvent, Investigation, Session, User, now
from .processing import process_investigation
from .timeline import build_timeline

UPLOAD_DIR = Path(os.getenv("UPLOAD_DIR", "./uploads"))
ORIGIN = os.getenv("APP_ORIGIN", "http://localhost:5173")
SECURE = os.getenv("COOKIE_SECURE", "false").lower() == "true"
PASSWORDS = PasswordHasher()
COOKIE = "soc_session"
MAX_BYTES = 10 * 1024 * 1024
DB = Annotated[DbSession, Depends(get_db)]


def utc(value):
    if value is None:
        return None
    return (
        value.replace(tzinfo=timezone.utc)
        if value.tzinfo is None
        else value.astimezone(timezone.utc)
    )


def stamp(value):
    return utc(value).isoformat().replace("+00:00", "Z") if value else None


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


@asynccontextmanager
async def lifespan(_app):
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
    if request.method == "POST" and request.headers.get("origin") != ORIGIN:
        from fastapi.responses import JSONResponse

        return JSONResponse({"detail": "Request origin not allowed."}, status_code=403)
    return await call_next(request)


def current_user(request: Request, db: DB):
    token = request.cookies.get(COOKIE)
    session = db.get(Session, digest(token)) if token else None
    if not session or utc(session.expires_at) <= now():
        raise HTTPException(401, "Please log in.")
    return db.get(User, session.user_id)


Auth = Annotated[User, Depends(current_user)]


def owned(db, inv_id, user):
    inv = db.get(Investigation, inv_id)
    if not inv or inv.user_id != user.id:
        raise HTTPException(404, "Investigation not found.")
    return inv


def ready(inv):
    if not inv.results_ready_at:
        raise HTTPException(409, "Results are not ready.")


def paginate(items, total, number, size):
    return {"items": items, "total": total, "page": number, "page_size": size}


PageNumber = Annotated[int, Query(ge=1)]
PageSize = Annotated[int, Query(ge=1, le=100)]


class Login(BaseModel):
    email: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1, max_length=128)


@app.post("/api/auth/login")
def login(body: Login, request: Request, response: Response, db: DB):
    user = db.scalar(select(User).where(User.email == body.email.strip().lower()))
    # Verify a dummy hash too, so unknown users do not bypass password hashing.
    encoded = user.password_hash if user else DUMMY_HASH
    try:
        PASSWORDS.verify(encoded, body.password)
    except VerificationError:
        raise HTTPException(401, "Invalid email or password.") from None
    if not user:
        raise HTTPException(401, "Invalid email or password.")
    return start_session(user, request, response, db)


class Registration(BaseModel):
    email: str = Field(max_length=254)
    password: SecretStr


@app.post("/api/auth/register", status_code=201)
def register(body: Registration, request: Request, response: Response, db: DB):
    email = body.email.strip().lower()
    if len(email) > 254 or not re.fullmatch(
        r"[a-z0-9.!#$%&'*+/=?^_{}|~\x60-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+", email
    ):
        raise HTTPException(422, "Enter a valid email address.")
    password = body.password.get_secret_value()
    if not 12 <= len(password) <= 128:
        raise HTTPException(422, "Use a password between 12 and 128 characters.")

    user = User(email=email, password_hash=PASSWORDS.hash(password))
    db.add(user)
    try:
        # The unique constraint also covers concurrent registrations.
        db.flush()
    except IntegrityError:
        db.rollback()
        if db.scalar(select(User.id).where(User.email == email)):
            raise HTTPException(
                409, "An account with that email already exists. Sign in instead."
            ) from None
        raise
    return start_session(user, request, response, db)


def start_session(user: User, request: Request, response: Response, db: DbSession):
    old = request.cookies.get(COOKIE)
    if old and (old_session := db.get(Session, digest(old))):
        db.delete(old_session)
    token = secrets.token_urlsafe(32)
    db.add(
        Session(
            token_hash=digest(token),
            user_id=user.id,
            expires_at=now() + timedelta(hours=8),
        )
    )
    db.commit()
    response.set_cookie(
        COOKIE,
        token,
        httponly=True,
        secure=SECURE,
        samesite="strict",
        max_age=28800,
        path="/",
    )
    return session_payload(user)


DUMMY_HASH = PASSWORDS.hash(secrets.token_urlsafe(32))


@app.post("/api/auth/logout", status_code=204)
def logout(request: Request, db: DB):
    token = request.cookies.get(COOKIE)
    session = db.get(Session, digest(token)) if token else None
    valid = session is not None and utc(session.expires_at) > now()
    if session:
        db.delete(session)
        db.commit()
    from fastapi.responses import JSONResponse

    response = (
        Response(status_code=204)
        if valid
        else JSONResponse({"detail": "Please log in."}, status_code=401)
    )
    response.delete_cookie(
        COOKIE, path="/", httponly=True, secure=SECURE, samesite="strict"
    )
    return response


def configured_ai_model() -> str:
    return os.getenv("LOCAL_AI_MODEL", "").strip()


def session_payload(user: User):
    return {
        "user": {"id": str(user.id), "email": user.email},
        "ai_model": configured_ai_model() or None,
    }


@app.get("/api/auth/me")
def me(user: Auth):
    return session_payload(user)


def inv_item(db, inv):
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


@app.post("/api/investigations", status_code=202)
async def upload(request: Request, background: BackgroundTasks, user: Auth, db: DB):
    if not request.headers.get("content-type", "").startswith("multipart/form-data"):
        raise HTTPException(415, "Use multipart/form-data with one file field.")
    try:
        async with request.form(max_files=1, max_fields=1) as form:
            files = form.getlist("file")
            if len(files) != 1 or not hasattr(files[0], "filename"):
                raise HTTPException(422, "Upload exactly one file named file.")
            if set(form) - {"file", "analyze_with_ai"}:
                raise HTTPException(422, "Unexpected upload field.")
            choices = form.getlist("analyze_with_ai")
            if choices and (len(choices) != 1 or choices[0] not in ("true", "false")):
                raise HTTPException(422, "analyze_with_ai must be true or false.")
            model = configured_ai_model() if choices == ["true"] else ""
            if choices == ["true"] and not model:
                raise HTTPException(
                    422, "Local AI is not configured. Upload with AI turned off."
                )
            file = files[0]
            filename = (file.filename or "").replace("\\", "/").split("/")[-1]
            if not filename or len(filename) > 255:
                raise HTTPException(
                    422, "Filename must be between 1 and 255 characters."
                )
            if Path(filename).suffix.lower() not in {".log", ".txt"}:
                raise HTTPException(415, "Use a .log or .txt NGINX combined log file.")
            content = await file.read(MAX_BYTES + 1)
    except Exception as exc:
        from starlette.exceptions import HTTPException as StarletteHTTPException

        if isinstance(exc, StarletteHTTPException) and exc.status_code == 400:
            raise HTTPException(
                422, "Upload one file and at most one AI option."
            ) from None
        raise
    if len(content) > MAX_BYTES:
        raise HTTPException(413, "File exceeds the 10 MiB limit.")
    if b"\x00" in content:
        raise HTTPException(422, "Binary files are not supported.")
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(422, "File must use UTF-8 encoding.") from None
    if not text.strip():
        raise HTTPException(422, "File is empty.")
    if sum(bool(line.strip()) for line in text.splitlines()) > 50000:
        raise HTTPException(413, "File exceeds 50,000 nonblank lines.")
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
        raise HTTPException(500, "Could not save the upload.") from None
    result = inv_item(db, inv)
    background.add_task(process_investigation, inv.id, UPLOAD_DIR, model)
    return {"investigation": result}


@app.get("/api/investigations")
def investigations(user: Auth, db: DB, page: PageNumber = 1, page_size: PageSize = 50):
    query = select(Investigation).where(Investigation.user_id == user.id)
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    rows = db.scalars(
        query.order_by(Investigation.created_at.desc(), Investigation.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    return paginate([inv_item(db, row) for row in rows], total, page, page_size)


@app.get("/api/investigations/{inv_id}")
def investigation(inv_id: uuid.UUID, user: Auth, db: DB):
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
    ready(owned(db, inv_id, user))
    # EXISTS counts each flagged event once, even if it supports many findings.
    has_finding = exists().where(FindingEvent.event_id == Event.id)
    rows = db.execute(
        select(Event.occurred_at, has_finding)
        .where(Event.investigation_id == inv_id)
        .order_by(Event.occurred_at)
    )
    return build_timeline([(occurred_at, flagged) for occurred_at, flagged in rows])


def serialize_events(db, rows):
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


@app.get("/api/investigations/{inv_id}/events")
def events(
    inv_id: uuid.UUID,
    user: Auth,
    db: DB,
    page: PageNumber = 1,
    page_size: PageSize = 50,
    from_: Annotated[datetime | None, Query(alias="from")] = None,
    to: datetime | None = None,
    source_ip: str | None = None,
    status_code: Annotated[int | None, Query(ge=100, le=599)] = None,
    request_target: Annotated[str | None, Query(min_length=1, max_length=500)] = None,
    flagged: bool | None = None,
    finding_id: uuid.UUID | None = None,
):
    ready(owned(db, inv_id, user))
    for bound in (from_, to):
        if bound is not None and bound.tzinfo is None:
            raise HTTPException(422, "Time filters must include a timezone.")
    if from_ and to and from_ >= to:
        raise HTTPException(422, "from must be before to.")
    query = select(Event).where(Event.investigation_id == inv_id)
    if from_:
        query = query.where(Event.occurred_at >= from_)
    if to:
        query = query.where(Event.occurred_at < to)
    if source_ip is not None:
        try:
            source_ip = str(ipaddress.ip_address(source_ip))
        except ValueError:
            raise HTTPException(422, "Invalid source IP.") from None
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
            raise HTTPException(404, "Finding not found.")
        query = query.where(
            exists().where(
                FindingEvent.event_id == Event.id, FindingEvent.finding_id == finding_id
            )
        )
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    rows = list(
        db.scalars(
            query.order_by(Event.occurred_at, Event.line_number)
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return paginate(serialize_events(db, rows), total, page, page_size)


@app.get("/api/investigations/{inv_id}/events/{event_id}")
def event_detail(inv_id: uuid.UUID, event_id: uuid.UUID, user: Auth, db: DB):
    ready(owned(db, inv_id, user))
    event = db.get(Event, event_id)
    if not event or event.investigation_id != inv_id:
        raise HTTPException(404, "Event not found.")
    return serialize_events(db, [event])[0]


@app.get("/api/investigations/{inv_id}/findings")
def findings(
    inv_id: uuid.UUID,
    user: Auth,
    db: DB,
    page: PageNumber = 1,
    page_size: PageSize = 50,
):
    ready(owned(db, inv_id, user))
    owned_findings = Finding.investigation_id == inv_id
    total = db.scalar(select(func.count(Finding.id)).where(owned_findings))
    severity_order = case(
        {"critical": 0, "high": 1, "medium": 2, "low": 3}, value=Finding.severity
    )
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
        .offset((page - 1) * page_size)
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
