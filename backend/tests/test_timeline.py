from datetime import UTC, datetime, timedelta

from app.timeline import build_timeline


def test_long_span_uses_adaptive_epoch_aligned_buckets():
    start = datetime(2026, 12, 6, 10, 0, 38, tzinfo=UTC)
    last = start + timedelta(days=2)
    timeline = build_timeline([(start, False), (last, True)])
    width = timeline["bucket_seconds"]
    assert width == 1441
    buckets = timeline["buckets"]
    assert len(buckets) <= 121
    assert sum(item["event_count"] for item in buckets) == 2
    assert sum(item["flagged_event_count"] for item in buckets) == 1
    for bucket in buckets:
        first = datetime.fromisoformat(bucket["start"])
        end = datetime.fromisoformat(bucket["end"])
        assert first.timestamp() % width == 0
        assert end - first == timedelta(seconds=width)
    assert datetime.fromisoformat(buckets[0]["start"]) <= start
    assert datetime.fromisoformat(buckets[-1]["end"]) > last
