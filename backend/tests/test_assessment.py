import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import select

from app import assessment
from app.db import SessionLocal
from app.detection import RuleMatch
from app.models import Investigation


def test_sample_bounds_and_prioritizes_rule_evidence():
    from app.models import Event

    events = [
        Event(
            id=uuid4(),
            occurred_at=datetime(2026, 12, 6, tzinfo=UTC),
            line_number=line,
            source_ip="192.0.2.10",
            method="GET",
            request_target="/" + "字" * 550 + "?private_query",
            raw_line="private_raw_line",
            user_agent="private_user_agent",
            status_code=404,
        )
        for line in range(1, 230)
    ]
    match = RuleMatch("Probe", 0.8, "log explanation", [events[-1].id])
    payload, allowed = assessment.build_sample(events, [match], 2)
    sample = json.loads(payload)
    assert len(payload.encode()) <= 65536
    assert 0 < len(sample["sampled_events"]) < 200
    assert sample["sampled_events"][0]["id"] == f"event-{events[-1].line_number}"
    assert set(allowed) == {event["id"] for event in sample["sampled_events"]}
    assert allowed[sample["sampled_events"][0]["id"]] == events[-1].id
    assert all(len(event["path"]) <= 500 for event in sample["sampled_events"])
    assert sample["total_events"] == len(events)
    assert sample["top_clients"] == [{"client": "client-1", "requests": len(events)}]
    for private in [
        "private_query",
        "private_raw_line",
        "private_user_agent",
        "192.0.2.10",
        "log explanation",
    ]:
        assert private not in payload


@pytest.mark.parametrize(
    "mode", ["valid", "unknown_evidence", "invalid_score", "timeout", "truncated"]
)
def test_assessment_persists_or_preserves_rules(authenticated, monkeypatch, mode):
    monkeypatch.setenv("LOCAL_AI_MODEL", "test-local")
    observed = {}
    client_class = httpx.AsyncClient

    def reply(request):
        assert str(request.url) == "http://ollama:11434/api/chat"
        body = json.loads(request.content)
        assert "tools" not in body
        assert body["format"]["additionalProperties"] is False
        context = json.loads(body["messages"][-1]["content"])
        token = context["sampled_events"][-1]["id"]
        with SessionLocal() as db:
            inv = db.scalar(select(Investigation))
            observed["rules_ready"] = inv.results_ready_at is not None
            observed["pending"] = (
                inv.ai_status == "pending" and inv.status == "processing"
            )
        if mode == "timeout":
            raise httpx.ReadTimeout("fake provider error", request=request)
        evidence_id = str(uuid4()) if mode == "unknown_evidence" else token
        summary = "The sample contains several successful requests and a short series of HTTP 404s."
        finding = {
            "title": "Related response pattern",
            "severity": "low",
            "confidence": "0.6" if mode == "invalid_score" else 0.6,
            "explanation": "This pattern may warrant reviewing the linked request.",
            "event_ids": [evidence_id, evidence_id],
        }
        return httpx.Response(
            200,
            json={
                "done": True,
                "done_reason": "length" if mode == "truncated" else "stop",
                "message": {
                    "content": json.dumps({"summary": summary, "findings": [finding]})
                },
            },
        )

    monkeypatch.setattr(
        assessment,
        "AsyncClient",
        lambda **kwargs: client_class(
            transport=httpx.MockTransport(reply),
            **kwargs,
        ),
    )
    sample = Path("../frontend/public/examples/access.log").read_bytes()
    upload = authenticated.post(
        "/api/investigations",
        files={"file": ("access.log", sample)},
        data={"analyze_with_ai": "true"},
    )
    assert upload.status_code == 202
    base = "/api/investigations/" + upload.json()["investigation"]["id"]
    detail = authenticated.get(base).json()
    assert observed == {"rules_ready": True, "pending": True}
    assert detail["status"] == "completed" and detail["results_ready"] is True
    assert detail["ai_model"] == "ollama/test-local"
    findings = authenticated.get(base + "/findings").json()["items"]
    assert findings[0]["source"] == "rule" and findings[0]["evidence_count"] == 2
    if mode == "valid":
        assert detail["ai_status"] == "completed" and "404s" in detail["summary"]
        assert detail["ai_error"] is None
        assert findings[1]["source"] == "ai" and findings[1]["evidence_count"] == 1
        linked = authenticated.get(
            base + "/events", params={"finding_id": findings[1]["id"]}
        ).json()
        assert linked["total"] == 1
        assert linked["items"][0]["findings"][0]["source"] == "ai"
    else:
        assert detail["ai_status"] == "failed" and detail["summary"] is None
        assert detail["ai_error"] and "fake provider error" not in detail["ai_error"]
        if mode == "timeout":
            assert "within 60 seconds" in detail["ai_error"]
        assert len(findings) == 1


def test_ai_is_optional_per_upload(authenticated, monkeypatch):
    sample = Path("../frontend/public/examples/access.log").read_bytes()
    files = {"file": ("access.log", sample)}
    assert authenticated.get("/api/auth/me").json()["ai_model"] is None
    assert (
        authenticated.post(
            "/api/investigations", files=files, data={"analyze_with_ai": "true"}
        ).status_code
        == 422
    )

    monkeypatch.setenv("LOCAL_AI_MODEL", "test-local")
    assert authenticated.get("/api/auth/me").json()["ai_model"] == "test-local"

    def unexpected_request(**kwargs):
        pytest.fail("Rules-only upload attempted to contact the model")

    monkeypatch.setattr(assessment, "AsyncClient", unexpected_request)
    for value in ({}, {"analyze_with_ai": "false"}):
        response = authenticated.post("/api/investigations", files=files, data=value)
        assert response.status_code == 202
        item = response.json()["investigation"]
        detail = authenticated.get(f"/api/investigations/{item['id']}").json()
        assert detail["status"] == "completed" and detail["ai_status"] == "unavailable"
        assert detail["finding_count"] == 1 and detail["ai_model"] is None
    assert (
        authenticated.post(
            "/api/investigations", files=files, data={"analyze_with_ai": "yes"}
        ).status_code
        == 422
    )
