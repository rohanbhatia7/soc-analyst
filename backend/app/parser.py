"""Strict NGINX combined log parser; one valid physical line is one event."""

import ipaddress
import re
from datetime import datetime, timedelta, timezone

from .limits import MAX_HTTP_STATUS, MIN_HTTP_STATUS

MAX_OFFSET_HOURS = 23
MAX_OFFSET_MINUTES = 59
MAX_RESPONSE_BYTES = 2**63 - 1  # PostgreSQL stores byte counts in a signed bigint.
MAX_PARSE_ERROR_LENGTH = 500
TIMESTAMP_PATTERN = re.compile(
    r"(\d{2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})"
)
REQUEST_PATTERN = re.compile(r"([A-Z!#$%&'*+.^_`|~-]+) (\S+) (HTTP/\d(?:\.\d)?)")

FIELD = r'((?:\\.|[^"\\])*)'
LINE = re.compile(
    r'^(\S+) \S+ \S+ \[([^\]]+)\] "'
    + FIELD
    + r'" (\d{3}) (\d+|-) "'
    + FIELD
    + r'" "'
    + FIELD
    + r'"$'
)
MONTHS = {
    m: i
    for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)
}


def parse_timestamp(value):
    """Parse an NGINX timestamp and offset into a timezone-aware UTC datetime."""
    match = TIMESTAMP_PATTERN.fullmatch(value)
    if not match:
        raise ValueError("Invalid timestamp.")
    day, month, year, hour, minute, second, sign, oh, om = match.groups()
    if (
        month not in MONTHS
        or int(oh) > MAX_OFFSET_HOURS
        or int(om) > MAX_OFFSET_MINUTES
    ):
        raise ValueError("Invalid timestamp offset or month.")
    offset = timedelta(hours=int(oh), minutes=int(om)) * (1 if sign == "+" else -1)
    return datetime(
        int(year),
        MONTHS[month],
        int(day),
        int(hour),
        int(minute),
        int(second),
        tzinfo=timezone(offset),
    ).astimezone(timezone.utc)


def parse_line(raw, number):
    """Validate one combined-log line and return its normalized event fields."""
    match = LINE.fullmatch(raw)
    if not match:
        raise ValueError("Expected NGINX combined access log format.")
    ip, stamp, request, status, size, _referrer, agent = match.groups()
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        raise ValueError("Invalid source IP address.") from None
    occurred_at = parse_timestamp(stamp)
    method = target = None
    if request != "-":
        req = REQUEST_PATTERN.fullmatch(request)
        if not req:
            raise ValueError("Invalid request; expected METHOD TARGET HTTP/VERSION.")
        method, target, _version = req.groups()
    if not MIN_HTTP_STATUS <= int(status) <= MAX_HTTP_STATUS:
        raise ValueError(
            f"HTTP status must be between {MIN_HTTP_STATUS} and {MAX_HTTP_STATUS}."
        )
    if size != "-" and int(size) > MAX_RESPONSE_BYTES:
        raise ValueError("Response byte count is too large.")
    return dict(
        line_number=number,
        occurred_at=occurred_at,
        source_ip=ip,
        method=method,
        request_target=target,
        status_code=int(status),
        response_bytes=None if size == "-" else int(size),
        user_agent=None if agent == "-" else agent,
        raw_line=raw,
    )


def parse_log(text):
    """Return (events, errors) from combined access log text.

    Skip blank lines, retain original line numbers, and collect invalid
    lines as errors so valid entries in the same file can still be used.
    """
    events, errors = [], []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            events.append(parse_line(line, number))
        except ValueError as exc:
            errors.append(
                {"line_number": number, "message": str(exc)[:MAX_PARSE_ERROR_LENGTH]}
            )
    return events, errors
