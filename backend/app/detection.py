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
AUTH_REJECTION_THRESHOLD = 5
RATE_LIMIT_THRESHOLD = 10
SERVER_ERROR_THRESHOLD = 5
SERVER_ERROR_MIN_SOURCES = 3
LOGIN_PATHS = {"/login", "/api/login"}
SENSITIVE_PATHS = {"/.env", "/.git/config", "/wp-config.php", "/etc/passwd"}


@dataclass(frozen=True)
class RuleMatch:
    title: str
    confidence: float
    explanation: str
    event_ids: list[UUID]


def request_path(event: Event) -> str:
    return (event.request_target or "").partition("?")[0]


def event_order(event: Event):
    return event.occurred_at, event.line_number


def describe_window(start: int) -> str:
    beginning = datetime.fromtimestamp(start, UTC)
    return (
        f"the {WINDOW_SECONDS}-second window starting {beginning:%Y-%m-%d %H:%M:%S} UTC"
    )


def detect(events: list[Event]) -> list[RuleMatch]:
    server_errors: dict[tuple[int, str], list[Event]] = defaultdict(list)
    groups: dict[tuple[int, str], list[Event]] = defaultdict(list)
    for event in events:
        start = floor(event.occurred_at.timestamp() / WINDOW_SECONDS) * WINDOW_SECONDS
        groups[start, event.source_ip].append(event)
        if 500 <= event.status_code <= 599:
            path = request_path(event)
            if path.startswith("/") and not path.startswith("//"):
                server_errors[start, path].append(event)

    matches = []
    for (start, ip), group in sorted(groups.items()):
        group.sort(key=event_order)
        window = describe_window(start)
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

        login_rejections: dict[str, list[Event]] = defaultdict(list)
        for event in group:
            if (
                event.status_code == 401
                and (path := request_path(event)) in LOGIN_PATHS
            ):
                login_rejections[path].append(event)
        for path, rejections in sorted(login_rejections.items()):
            if len(rejections) >= AUTH_REJECTION_THRESHOLD:
                matches.append(
                    RuleMatch(
                        "Repeated authentication rejections",
                        0.8,
                        f"{ip} received {len(rejections)} HTTP 401 responses on {path} within {window}, "
                        f"meeting the threshold of {AUTH_REJECTION_THRESHOLD}. Check authentication logs for the cause.",
                        [event.id for event in rejections],
                    )
                )

        limited = [event for event in group if event.status_code == 429]
        if len(limited) >= RATE_LIMIT_THRESHOLD:
            matches.append(
                RuleMatch(
                    "Repeated rate limiting",
                    0.8,
                    f"{ip} received {len(limited)} HTTP 429 responses within {window}, "
                    f"meeting the threshold of {RATE_LIMIT_THRESHOLD}.",
                    [event.id for event in limited],
                )
            )

    for (start, path), errors in sorted(server_errors.items()):
        if len(errors) < SERVER_ERROR_THRESHOLD:
            continue
        source_count = len({event.source_ip for event in errors})
        if source_count < SERVER_ERROR_MIN_SOURCES:
            continue
        matches.append(
            RuleMatch(
                "Server error spike",
                0.8,
                f"{path} returned {len(errors)} HTTP 5xx responses to {source_count} source IPs within "
                f"{describe_window(start)}, meeting the thresholds of {SERVER_ERROR_THRESHOLD} responses "
                f"and {SERVER_ERROR_MIN_SOURCES} source IPs. Check service logs for the cause.",
                [event.id for event in sorted(errors, key=event_order)],
            )
        )
    return matches
