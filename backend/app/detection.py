"""Detect suspicious patterns in recorded requests without contacting any host."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from math import floor
from uuid import UUID

from .models import Event

WINDOW_SECONDS = 60
REQUEST_THRESHOLD = 100
MISSING_PATH_THRESHOLD = 20
SENSITIVE_PATHS = {"/.env", "/.git/config", "/wp-config.php", "/etc/passwd"}


@dataclass(frozen=True)
class RuleMatch:
    title: str
    confidence: float
    explanation: str
    event_ids: list[UUID]


def request_path(event: Event) -> str:
    return (event.request_target or "").partition("?")[0]


def detect(events: list[Event]) -> list[RuleMatch]:
    groups: dict[tuple[int, str], list[Event]] = defaultdict(list)
    for event in events:
        start = floor(event.occurred_at.timestamp() / WINDOW_SECONDS) * WINDOW_SECONDS
        groups[start, event.source_ip].append(event)

    matches = []
    for (start, ip), group in sorted(groups.items()):
        group.sort(key=lambda event: (event.occurred_at, event.line_number))
        window = f"the {WINDOW_SECONDS}-second window starting {datetime.fromtimestamp(start, UTC):%Y-%m-%d %H:%M:%S} UTC"
        if len(group) >= REQUEST_THRESHOLD:
            matches.append(
                RuleMatch(
                    "High request volume",
                    0.7,
                    f"{ip} made {len(group)} requests within {window}, meeting the threshold of {REQUEST_THRESHOLD}.",
                    [event.id for event in group],
                )
            )

        missing = [
            event for event in group if event.status_code == 404 and request_path(event)
        ]
        distinct = len({request_path(event) for event in missing})
        if distinct >= MISSING_PATH_THRESHOLD:
            matches.append(
                RuleMatch(
                    "Possible path scanning",
                    0.8,
                    f"{ip} received HTTP 404 for {distinct} distinct paths within {window}, meeting the threshold of {MISSING_PATH_THRESHOLD}.",
                    [event.id for event in missing],
                )
            )

        sensitive = [event for event in group if request_path(event) in SENSITIVE_PATHS]
        if sensitive:
            paths = ", ".join(sorted({request_path(event) for event in sensitive}))
            matches.append(
                RuleMatch(
                    "Sensitive path probe",
                    0.8,
                    f"{ip} made {len(sensitive)} request(s) to monitored sensitive paths within {window}: {paths}. See the linked response statuses for context.",
                    [event.id for event in sensitive],
                )
            )
    return matches
