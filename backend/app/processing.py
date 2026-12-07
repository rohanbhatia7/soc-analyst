import logging
import uuid
from pathlib import Path

from .db import SessionLocal
from .detection import detect
from .models import Event, Finding, FindingEvent, Investigation, now
from .parser import parse_log

logger = logging.getLogger(__name__)


def process_investigation(investigation_id, upload_dir):
    """Own session: background tasks must not reuse request sessions."""
    try:
        with SessionLocal() as db:
            inv = db.get(Investigation, investigation_id)
            if inv is None or inv.status != "processing":
                return
            text = (Path(upload_dir) / inv.storage_key).read_text(encoding="utf-8-sig")
            rows, errors = parse_log(text)
            inv.parse_errors = errors
            inv.ai_status = "unavailable"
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
                inv.status = "completed"
            else:
                inv.status = "failed"
                inv.processing_error = "No valid NGINX log entries found."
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
