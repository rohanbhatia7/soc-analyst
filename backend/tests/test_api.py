import uuid
from datetime import timedelta
from pathlib import Path

from app.db import SessionLocal
from app.main import PASSWORDS, UPLOAD_DIR
from app.models import Event, Investigation, Session, User, now
from sqlalchemy import select

SAMPLE = Path("../frontend/public/examples/access.log").read_bytes()


def upload(client, data=SAMPLE, name="access.log"):
    return client.post(
        "/api/investigations", files={"file": (name, data, "text/plain")}
    )


def test_sessions_and_origin(client):
    assert client.get("/api/investigations").status_code == 401
    assert (
        client.post(
            "/api/auth/login",
            headers={"origin": "http://evil.test"},
            json={"email": "x", "password": "y"},
        ).status_code
        == 403
    )
    for email in ["unknown", "analyst@example.com"]:
        assert (
            client.post(
                "/api/auth/login", json={"email": email, "password": "wrong"}
            ).status_code
            == 401
        )
    response = client.post(
        "/api/auth/login",
        json={"email": " ANALYST@example.com ", "password": "local-demo-password"},
    )
    assert response.status_code == 200 and "HttpOnly" in response.headers["set-cookie"]
    old_cookie = client.cookies.get("soc_session")
    client.post(
        "/api/auth/login",
        json={"email": "analyst@example.com", "password": "local-demo-password"},
    )
    assert old_cookie != client.cookies.get("soc_session")
    assert client.get("/api/auth/me").status_code == 200
    assert client.post("/api/auth/logout").status_code == 204
    assert client.get("/api/auth/me").status_code == 401
    assert client.post("/api/auth/logout").status_code == 401


def test_upload_parse_filters_and_persistence(authenticated):
    client = authenticated
    response = upload(client)
    assert response.status_code == 202, response.text
    id = response.json()["investigation"]["id"]
    detail = client.get(f"/api/investigations/{id}").json()
    assert detail["status"] == "completed" and detail["results_ready"]
    assert detail["ai_status"] == "unavailable"
    assert detail["event_count"] == 6 and detail["distinct_source_ips"] == 4
    assert (
        detail["rejected_line_count"] == 1
        and detail["parse_errors"][0]["line_number"] == 6
    )
    assert "storage_key" not in detail
    result = client.get(f"/api/investigations/{id}/events?page_size=2").json()
    assert result["total"] == 6 and len(result["items"]) == 2
    row = result["items"][0]
    assert row["occurred_at"].endswith("Z")
    assert (
        client.get(f"/api/investigations/{id}/events/{row['id']}").json()["raw_line"]
        == row["raw_line"]
    )
    for query, count in [
        ("status_code=404", 2),
        ("source_ip=2001:db8::1", 1),
        ("request_target=.env", 1),
        ("request_target=%25", 0),
        ("flagged=true", 0),
        ("page=100", 0),
    ]:
        response = client.get(f"/api/investigations/{id}/events?{query}").json()
        assert (
            len(response["items"]) if query == "page=100" else response["total"]
        ) == count
    assert (
        client.get(
            f"/api/investigations/{id}/events",
            params={"from": "2026-12-06T10:03:12Z", "to": "2026-12-06T10:03:14Z"},
        ).json()["total"]
        == 1
    )
    for query in ["from=2026-12-06T10:00:00", "source_ip=bad", "page_size=101"]:
        assert client.get(f"/api/investigations/{id}/events?{query}").status_code == 422
    assert client.get("/api/investigations").json()["total"] == 1
    with SessionLocal() as db:
        inv = db.get(Investigation, uuid.UUID(id))
        assert (UPLOAD_DIR / inv.storage_key).read_bytes() == SAMPLE
        assert (
            db.scalar(select(Event).where(Event.investigation_id == inv.id)) is not None
        )
    assert client.get(f"/api/investigations/{id}").json()["event_count"] == 6


def test_ownership(authenticated):
    client = authenticated
    first = upload(client).json()["investigation"]["id"]
    event = client.get(f"/api/investigations/{first}/events").json()["items"][0]["id"]
    second = upload(client).json()["investigation"]["id"]
    assert client.get(f"/api/investigations/{second}/events/{event}").status_code == 404
    with SessionLocal() as db:
        db.add(
            User(
                email="other@example.com",
                password_hash=PASSWORDS.hash("other-password"),
            )
        )
        db.commit()
    client.post(
        "/api/auth/login",
        json={"email": "other@example.com", "password": "other-password"},
    )
    assert client.get("/api/investigations").json()["total"] == 0
    for path in [
        f"/investigations/{first}",
        f"/investigations/{first}/events",
        f"/investigations/{first}/events/{event}",
    ]:
        assert client.get("/api" + path).status_code == 404


def test_invalid_uploads(authenticated):
    for data, name, status in [
        (b"", "empty.log", 422),
        (b" \n", "blank.log", 422),
        (b"\xff", "bad.log", 422),
        (b"\x00", "bad.log", 422),
        (b"hi", "bad.pdf", 415),
        (b"x" * (10 * 1024 * 1024 + 1), "large.log", 413),
        (b"x\n" * 50001, "many.log", 413),
    ]:
        assert upload(authenticated, data, name).status_code == status
    assert authenticated.get("/api/investigations").json()["total"] == 0
    id = upload(authenticated, b"not nginx\n").json()["investigation"]["id"]
    detail = authenticated.get(f"/api/investigations/{id}").json()
    assert detail["status"] == "failed" and detail["rejected_line_count"] == 1
    assert authenticated.get(f"/api/investigations/{id}/events").status_code == 409


def test_filename_and_html(authenticated):
    raw = b'192.0.2.1 - - [06/Dec/2026:10:00:00 +0000] "GET /<script>alert(1)</script> HTTP/1.1" 200 0 "-" "test"\n'
    id = upload(authenticated, raw, "../../escape.log").json()["investigation"]["id"]
    assert (
        authenticated.get(f"/api/investigations/{id}").json()["original_filename"]
        == "escape.log"
    )
    with SessionLocal() as db:
        key = db.get(Investigation, uuid.UUID(id)).storage_key
        assert "/" not in key and key != "escape.log"
    assert (
        "<script>"
        in authenticated.get(f"/api/investigations/{id}/events").json()["items"][0][
            "raw_line"
        ]
    )


def test_expiry(authenticated):
    with SessionLocal() as db:
        session = db.scalar(select(Session))
        session.expires_at = now() - timedelta(seconds=1)
        db.commit()
    assert authenticated.get("/api/auth/me").status_code == 401


def test_exactly_one_file(authenticated):
    assert (
        authenticated.post(
            "/api/investigations",
            files=[("file", ("a.log", SAMPLE)), ("file", ("b.log", SAMPLE))],
        ).status_code
        == 422
    )
    assert (
        authenticated.post(
            "/api/investigations", files={"wrong": ("a.log", SAMPLE)}
        ).status_code
        == 422
    )


def test_schema_matches_migration(client):
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext
    from app.db import Base, engine

    with engine.connect() as connection:
        assert (
            compare_metadata(MigrationContext.configure(connection), Base.metadata)
            == []
        )


def test_restart_recovers_interrupted_work(authenticated):
    from app.main import app
    from fastapi.testclient import TestClient

    completed_id = upload(authenticated).json()["investigation"]["id"]
    with SessionLocal() as db:
        owner = db.scalar(select(User))
        interrupted = Investigation(
            user_id=owner.id,
            original_filename="interrupted.log",
            storage_key="not-written.log",
            file_size_bytes=1,
        )
        db.add(interrupted)
        db.commit()
        interrupted_id = interrupted.id
    with TestClient(app):
        with SessionLocal() as db:
            assert db.get(Investigation, interrupted_id).status == "failed"
            assert db.get(Investigation, uuid.UUID(completed_id)).status == "completed"
            assert (
                db.scalar(
                    select(Event).where(
                        Event.investigation_id == uuid.UUID(completed_id)
                    )
                )
                is not None
            )
