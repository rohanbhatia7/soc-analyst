import uuid
from datetime import timedelta
from pathlib import Path

from app.db import SessionLocal
from app.main import PASSWORDS, UPLOAD_DIR
from app.models import Event, Finding, FindingEvent, Investigation, Session, User, now
from sqlalchemy import select

SAMPLE = Path("../frontend/public/examples/access.log").read_bytes()


def upload(client, data=SAMPLE, name="access.log"):
    return client.post(
        "/api/investigations", files={"file": (name, data, "text/plain")}
    )


# Authentication and investigation ownership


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


def test_expiry(authenticated):
    with SessionLocal() as db:
        session = db.scalar(select(Session))
        session.expires_at = now() - timedelta(seconds=1)
        db.commit()
    assert authenticated.get("/api/auth/me").status_code == 401


def test_registration_signs_in_and_keeps_investigations_private(authenticated):
    client = authenticated
    first_id = upload(client).json()["investigation"]["id"]
    email = "  NEW-ANALYST@example.com "
    password = "A-long-synthetic-password"
    registered = client.post(
        "/api/auth/register", json={"email": email, "password": password}
    )
    assert registered.status_code == 201, registered.text
    assert "HttpOnly" in registered.headers["set-cookie"]
    user = registered.json()["user"]
    assert user["email"] == "new-analyst@example.com"
    assert client.get("/api/auth/me").json()["user"] == user
    assert client.get("/api/investigations").json()["total"] == 0
    assert client.get(f"/api/investigations/{first_id}").status_code == 404

    created = upload(client).json()["investigation"]["id"]
    assert client.post("/api/auth/logout").status_code == 204
    signed_in = client.post(
        "/api/auth/login", json={"email": email, "password": password}
    )
    assert signed_in.status_code == 200
    assert signed_in.json()["user"] == user
    assert client.get(f"/api/investigations/{created}").status_code == 200


def test_registration_requires_origin_valid_input_and_unique_email(client):
    signup = "/api/auth/register"
    body = {"email": "new-analyst@example.com", "password": "A-long-synthetic-password"}
    assert (
        client.post(
            signup, json=body, headers={"Origin": "http://other.test"}
        ).status_code
        == 403
    )
    for invalid in [
        {**body, "email": "not-an-email"},
        {**body, "email": "bad\x00@example.com"},
        {**body, "password": "too-short"},
    ]:
        assert client.post(signup, json=invalid).status_code == 422
    assert client.get("/api/auth/me").status_code == 401

    original = client.post(signup, json=body)
    assert original.status_code == 201
    previous_cookie = client.cookies.get("soc_session")
    duplicate = client.post(
        signup,
        json={"email": " NEW-ANALYST@EXAMPLE.COM ", "password": "A-different-password"},
    )
    assert duplicate.status_code == 409
    assert client.cookies.get("soc_session") == previous_cookie
    assert client.get("/api/auth/me").json()["user"] == original.json()["user"]
    with SessionLocal() as db:
        account = db.scalar(select(User).where(User.email == body["email"]))
        assert account.password_hash.startswith("$argon2id$")
        assert PASSWORDS.verify(account.password_hash, body["password"])


def test_ownership(authenticated):
    client = authenticated
    first = upload(client).json()["investigation"]["id"]
    event = client.get(f"/api/investigations/{first}/events").json()["items"][0]["id"]
    finding = client.get(f"/api/investigations/{first}/findings").json()["items"][0][
        "id"
    ]
    second = upload(client).json()["investigation"]["id"]
    assert (
        client.get(
            f"/api/investigations/{second}/events", params={"finding_id": finding}
        ).status_code
        == 404
    )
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
        f"/investigations/{first}/findings",
        f"/investigations/{first}/events/{event}",
    ]:
        assert client.get("/api" + path).status_code == 404


# Upload validation and processing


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
    assert detail["flagged_event_count"] == 2 and detail["finding_count"] == 1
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
        ("flagged=true", 2),
        ("flagged=false", 4),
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


# Findings, evidence, and the timeline


def test_findings_link_to_persisted_evidence(authenticated):
    base = "/api/investigations/" + upload(authenticated).json()["investigation"]["id"]
    response = authenticated.get(base + "/findings")
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["total"] == 1
    finding = result["items"][0]
    assert finding["title"] == "Sensitive path probe"
    assert finding["source"] == "rule" and finding["severity"] == "medium"
    assert finding["confidence"] == 0.8 and finding["evidence_count"] == 2
    assert "2 request(s)" in finding["explanation"]
    assert finding["first_event_at"] == "2026-12-06T10:03:12Z"
    assert finding["last_event_at"] == "2026-12-06T10:03:14Z"
    events = authenticated.get(
        base + "/events", params={"finding_id": finding["id"]}
    ).json()
    assert [event["line_number"] for event in events["items"]] == [4, 5]
    for event in events["items"]:
        assert event["findings"][0]["id"] == finding["id"]
        assert event["findings"][0]["confidence"] == 0.8
        assert event["request_target"] in event["raw_line"]
    assert (
        authenticated.get(base + "/findings", params={"page": 2}).json()["items"] == []
    )


def test_benign_upload_has_no_findings(authenticated):
    sample = Path("../frontend/public/examples/benign.log").read_bytes()
    base = (
        "/api/investigations/"
        + upload(authenticated, sample).json()["investigation"]["id"]
    )
    response = authenticated.get(base + "/findings")
    assert response.status_code == 200
    assert response.json()["items"] == []
    assert authenticated.get(base).json()["flagged_event_count"] == 0


def test_operational_sample_links_only_matching_log_lines(authenticated):
    sample = Path("../frontend/public/examples/operational-patterns.log").read_bytes()
    response = upload(authenticated, sample, "operational-patterns.log")
    assert response.status_code == 202, response.text
    inv_id = response.json()["investigation"]["id"]
    base = f"/api/investigations/{inv_id}"
    detail = authenticated.get(base).json()
    assert detail["status"] == "completed" and detail["event_count"] == 25
    assert detail["finding_count"] == 3 and detail["flagged_event_count"] == 20

    expected = {
        "Repeated authentication rejections": (list(range(2, 7)), {401}),
        "Repeated rate limiting": (list(range(8, 18)), {429}),
        "Server error spike": (list(range(19, 24)), {500, 502, 503, 504}),
    }
    findings = authenticated.get(base + "/findings").json()["items"]
    assert {finding["title"] for finding in findings} == set(expected)
    for finding in findings:
        line_numbers, statuses = expected[finding["title"]]
        evidence = authenticated.get(
            base + "/events", params={"finding_id": finding["id"]}
        ).json()
        assert finding["source"] == "rule"
        assert evidence["total"] == finding["evidence_count"] == len(line_numbers)
        assert [row["line_number"] for row in evidence["items"]] == line_numbers
        assert {row["status_code"] for row in evidence["items"]} == statuses

    timeline = authenticated.get(base + "/timeline").json()["buckets"]
    assert [bucket["flagged_event_count"] for bucket in timeline] == [5, 10, 5]


def test_timeline_matches_event_filters_and_counts_each_flag_once(authenticated):
    inv_id = upload(authenticated).json()["investigation"]["id"]
    base = f"/api/investigations/{inv_id}"
    with SessionLocal() as db:
        event = db.scalar(
            select(Event).where(
                Event.investigation_id == uuid.UUID(inv_id), Event.line_number == 4
            )
        )
        extra = Finding(
            investigation_id=event.investigation_id,
            source="ai",
            title="Additional evidence",
            severity="low",
            confidence=0.6,
            explanation="Second interpretation of a flagged request.",
        )
        db.add(extra)
        db.flush()
        db.add(FindingEvent(finding_id=extra.id, event_id=event.id))
        db.commit()

    response = authenticated.get(base + "/timeline")
    assert response.status_code == 200, response.text
    chart = response.json()
    assert chart["bucket_seconds"] == 60
    buckets = chart["buckets"]
    assert [bucket["event_count"] for bucket in buckets] == [2, 1, 0, 2, 1]
    assert [bucket["flagged_event_count"] for bucket in buckets] == [0, 0, 0, 2, 0]
    for bucket in buckets:
        window = {"from": bucket["start"], "to": bucket["end"]}
        events = authenticated.get(base + "/events", params=window).json()
        assert events["total"] == bucket["event_count"]
        assert (
            sum(bool(event["findings"]) for event in events["items"])
            == bucket["flagged_event_count"]
        )


def test_timeline_rejects_unready_and_foreign_investigations(authenticated):
    pending = upload(authenticated, b"not nginx\n").json()["investigation"]["id"]
    path = f"/api/investigations/{pending}/timeline"
    assert authenticated.get(path).status_code == 409

    with SessionLocal() as db:
        db.add(
            User(
                email="second-user@example.com",
                password_hash=PASSWORDS.hash("other-password"),
            )
        )
        db.commit()
    authenticated.post(
        "/api/auth/login",
        json={"email": "second-user@example.com", "password": "other-password"},
    )
    assert authenticated.get(path).status_code == 404


# Database schema


def test_schema_matches_migration(client):
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext
    from app.db import Base, engine

    with engine.connect() as connection:
        assert (
            compare_metadata(MigrationContext.configure(connection), Base.metadata)
            == []
        )
