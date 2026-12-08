from datetime import UTC, datetime, timedelta
from uuid import uuid4

from app.detection import detect
from app.models import Event

WINDOW = datetime(2026, 12, 6, 10, 0, tzinfo=UTC)


def event(line, *, second=0, target="/", status=200, ip="192.0.2.10"):
    return Event(
        id=uuid4(),
        line_number=line,
        occurred_at=WINDOW + timedelta(seconds=second),
        source_ip=ip,
        request_target=target,
        status_code=status,
    )


def test_request_burst_threshold_and_window():
    base = [event(i, second=59) for i in range(1, 100)]
    next_window = event(100, second=60)
    other_ip = event(101, second=59, ip="192.0.2.11")
    assert detect([*base, next_window, other_ip]) == []
    threshold = event(102, second=59)
    matches = detect([threshold, *base, next_window, other_ip])
    assert len(matches) == 1 and matches[0].confidence == 0.7
    assert matches[0].event_ids == [row.id for row in [*base, threshold]]


def test_scan_counts_distinct_404_paths_and_keeps_all_evidence():
    base = [event(i, target=f"/page/{i}", status=404) for i in range(1, 20)]
    duplicate = event(20, target="/page/1?version=2", status=404)
    successful = event(21, target="/page/20")
    missing = event(22, target=None, status=404)
    assert detect([*base, duplicate, successful, missing]) == []
    threshold = event(23, target="/page/20", status=404)
    rows = [*base, duplicate, successful, missing, threshold]
    matches = detect(rows)
    assert len(matches) == 1 and "20 distinct paths" in matches[0].explanation
    assert matches[0].event_ids == [row.id for row in [*base, duplicate, threshold]]
    assert matches == detect(list(reversed(rows)))


def test_sensitive_path_matches_exact_case_and_groups_by_window():
    first = event(1, target="/.env?version=2")
    second = event(2, target="/.git/config", status=404, second=59)
    benign = event(3, target="/.ENV")
    later = event(4, target="/.env", second=60)
    matches = detect([first, second, benign, later])
    assert [match.event_ids for match in matches] == [[first.id, second.id], [later.id]]
    assert all(match.confidence == 0.8 for match in matches)


def test_authentication_rejections_require_same_login_path_ip_and_window():
    base = [
        event(i, second=59, target=f"/login?return={i}", status=401)
        for i in range(1, 5)
    ]
    unrelated = [
        event(5, second=60, target="/login", status=401),
        event(6, second=59, target="/api/login", status=401),
        event(7, second=59, target="/login/help", status=401),
        event(8, second=59, target="/login", status=403),
        event(9, second=59, target="/login", status=401, ip="192.0.2.11"),
    ]
    assert detect([*base, *unrelated]) == []

    threshold = event(10, second=59, target="/login", status=401)
    matches = detect([*base, *unrelated, threshold])
    assert [match.title for match in matches] == ["Repeated authentication rejections"]
    assert matches[0].event_ids == [row.id for row in [*base, threshold]]


def test_rate_limiting_groups_429s_across_paths_for_one_ip_and_window():
    base = [event(i, second=59, target=f"/page/{i}", status=429) for i in range(1, 10)]
    unrelated = [
        event(10, second=60, status=429),
        event(11, second=59, status=429, ip="192.0.2.11"),
        event(12, second=59, status=200),
    ]
    assert detect([*base, *unrelated]) == []

    threshold = event(13, second=59, target="/search", status=429)
    matches = detect([*unrelated, threshold, *base])
    assert [match.title for match in matches] == ["Repeated rate limiting"]
    assert matches[0].event_ids == [row.id for row in [*base, threshold]]


def test_server_errors_require_same_path_window_and_enough_sources():
    single_source = [event(i, target="/orders", status=500) for i in range(1, 6)]
    assert detect(single_source) == []
    two_sources = [
        event(i, target="/orders", status=500, ip=f"192.0.2.{i % 2 + 1}")
        for i in range(1, 6)
    ]
    assert detect(two_sources) == []

    base = [
        event(
            i,
            second=59,
            target=f"/orders?page={i}",
            status=500,
            ip=f"192.0.2.{i % 3 + 1}",
        )
        for i in range(1, 5)
    ]
    unrelated = [
        event(5, second=60, target="/orders", status=500),
        event(6, second=59, target="/other", status=500),
        event(7, second=59, target="/orders", status=404),
    ]
    assert detect([*base, *unrelated]) == []

    threshold = event(8, second=59, target="/orders", status=503)
    matches = detect([threshold, *unrelated, *base])
    assert [match.title for match in matches] == ["Server error spike"]
    assert "3 source IPs" in matches[0].explanation
    assert matches[0].event_ids == [row.id for row in [*base, threshold]]
