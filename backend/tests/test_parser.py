from datetime import datetime, timezone

import pytest
from app.parser import parse_line, parse_log

LINE = '2001:db8::1 - - [06/Dec/2026:11:04:00 +0100] "GET /search?q=x HTTP/1.1" 200 - "-" "Mozilla/5.0"'


def test_normalization_and_physical_lines():
    events, errors = parse_log("\n" + LINE + "\nnot a log\n\n")
    assert len(events) == 1 and events[0]["line_number"] == 2
    assert events[0]["occurred_at"] == datetime(2026, 12, 6, 10, 4, tzinfo=timezone.utc)
    assert events[0]["response_bytes"] is None and events[0]["raw_line"] == LINE
    assert errors[0]["line_number"] == 3


def test_missing_request():
    event = parse_line(LINE.replace("GET /search?q=x HTTP/1.1", "-"), 1)
    assert event["method"] is None and event["request_target"] is None


@pytest.mark.parametrize(
    "old,new",
    [
        ("2001:db8::1", "999.9.9.9"),
        ("+0100", "+2560"),
        ("06/Dec", "32/Dec"),
        ("200 -", "999 -"),
        ("200 -", "200 999999999999999999999"),
        ("GET /search?q=x HTTP/1.1", "nonsense"),
    ],
)
def test_rejects_invalid_fields(old, new):
    with pytest.raises(ValueError):
        parse_line(LINE.replace(old, new), 1)


def test_escaped_quotes():
    line = LINE.replace("Mozilla/5.0", 'agent\\"quoted')
    assert parse_line(line, 1)["raw_line"] == line
