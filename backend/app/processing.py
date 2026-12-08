import asyncio
import logging
import uuid
from pathlib import Path

import httpx

from .assessment import ASSESSMENT_TIMEOUT_SECONDS, assess, build_sample
from .db import SessionLocal
from .detection import detect
from .models import Event, Finding, FindingEvent, Investigation, now
from .parser import parse_log

logger = logging.getLogger(__name__)


def process_investigation(investigation_id, upload_dir, model: str):
    """Process the saved upload for an investigation in the background.

    Open a fresh database session and commit parsed events and rule findings
    together. When a model is configured, make the rule results readable
    before starting AI assessment. A parsing or persistence error records a
    failed investigation.
    """
    try:
        with SessionLocal() as db:
            inv = db.get(Investigation, investigation_id)
            if inv is None or inv.status != "processing":
                return
            text = (Path(upload_dir) / inv.storage_key).read_text(encoding="utf-8-sig")
            rows, errors = parse_log(text)
            inv.parse_errors = errors
            if rows:
                events = [
                    Event(id=uuid.uuid4(), investigation_id=inv.id, **row)
                    for row in rows
                ]
                matches = detect(events)
                db.add_all(events)
                findings = [
                    Finding(
                        id=uuid.uuid4(),
                        investigation_id=inv.id,
                        source="rule",
                        title=match.title,
                        severity="medium",
                        confidence=match.confidence,
                        explanation=match.explanation,
                    )
                    for match in matches
                ]
                db.add_all(findings)
                # Both parents must exist before writing the evidence links.
                db.flush()
                db.add_all(
                    FindingEvent(finding_id=finding.id, event_id=event_id)
                    for finding, match in zip(findings, matches, strict=True)
                    for event_id in match.event_ids
                )
                inv.results_ready_at = now()
                if model:
                    inv.ai_model = f"ollama/{model}"
                else:
                    inv.status = "completed"
            else:
                inv.status = "failed"
                inv.processing_error = "No valid NGINX log entries found."
            if inv.status != "processing":
                inv.ai_status = "unavailable"
                inv.finished_at = now()
            db.commit()
    except Exception:
        logger.error("Log processing failed for investigation %s", investigation_id)
        with SessionLocal() as db:
            inv = db.get(Investigation, investigation_id)
            if inv:
                inv.status = "failed"
                inv.ai_status = "unavailable"
                inv.processing_error = (
                    "Log processing failed. Please try uploading the file again."
                )
                inv.finished_at = now()
                db.commit()
        return

    if rows and model:
        finish_assessment(investigation_id, model, events, matches, len(errors))


def finish_assessment(investigation_id, model, events, matches, rejected_count):
    """Run local AI on the parsed events and update the investigation.

    Store the summary, findings, and evidence links together. On failure,
    record the AI error and leave the committed rule results available.
    """
    # The rule transaction has committed and released its connection. Results are
    # readable even if the model times out or the second transaction rolls back.
    try:
        sample, event_ids = build_sample(events, matches, rejected_count)
        result = asyncio.run(assess(model, sample, event_ids))
        with SessionLocal() as db:
            inv = db.get(Investigation, investigation_id)
            findings = [
                Finding(
                    id=uuid.uuid4(),
                    investigation_id=inv.id,
                    source="ai",
                    title=finding.title,
                    severity=finding.severity,
                    confidence=finding.confidence,
                    explanation=finding.explanation,
                )
                for finding in result.findings
            ]
            db.add_all(findings)
            db.flush()
            db.add_all(
                FindingEvent(finding_id=finding.id, event_id=event_ids[event_id])
                for finding, assessment in zip(findings, result.findings, strict=True)
                for event_id in dict.fromkeys(assessment.event_ids)
            )
            inv.summary = result.summary
            inv.ai_status = "completed"
            inv.status = "completed"
            inv.finished_at = now()
            db.commit()
    except Exception as error:
        logger.warning(
            "AI assessment failed for investigation %s (%s)",
            investigation_id,
            type(error).__name__,
        )
        with SessionLocal() as db:
            inv = db.get(Investigation, investigation_id)
            inv.ai_status = "failed"
            if isinstance(error, (TimeoutError, httpx.TimeoutException)):
                inv.ai_error = f"The local model did not respond within {ASSESSMENT_TIMEOUT_SECONDS} seconds."
            else:
                inv.ai_error = "The local model could not return a valid assessment."
            inv.status = "completed"
            inv.finished_at = now()
            db.commit()
