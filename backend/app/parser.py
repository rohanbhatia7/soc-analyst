"""Strict NGINX combined log parser; one valid physical line is one event."""

import ipaddress
import re
from datetime import datetime, timedelta, timezone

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
    match = re.fullmatch(
        r"(\d{2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})",
        value,
    )
    if not match:
        raise ValueError("Invalid timestamp.")
    day, month, year, hour, minute, second, sign, oh, om = match.groups()
    if month not in MONTHS or int(oh) > 23 or int(om) > 59:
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
        req = re.fullmatch(
            r"([A-Z!#$%&\x27*+.^_`|~-]+) (\S+) (HTTP/\d(?:\.\d)?)", request
        )
        if not req:
            raise ValueError("Invalid request; expected METHOD TARGET HTTP/VERSION.")
        method, target, _version = req.groups()
    if not 100 <= int(status) <= 599:
        raise ValueError("HTTP status must be between 100 and 599.")
    if size != "-" and int(size) > 9223372036854775807:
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
    events, errors = [], []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            events.append(parse_line(line, number))
        except ValueError as exc:
            errors.append({"line_number": number, "message": str(exc)[:500]})
    return events, errors
