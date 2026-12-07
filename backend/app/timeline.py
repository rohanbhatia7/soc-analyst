"""Summarize parsed activity in UTC buckets aligned to the Unix epoch."""

from datetime import UTC, datetime, timedelta
from math import ceil

EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
MIN_SECOND = (datetime.min.replace(tzinfo=UTC) - EPOCH) // timedelta(seconds=1)
MAX_SECOND = (datetime.max.replace(tzinfo=UTC) - EPOCH) // timedelta(seconds=1)


def epoch_second(value: datetime) -> int:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)  # SQLite reads stored UTC times as naive.
    return (value - EPOCH) // timedelta(seconds=1)


def utc_boundary(second: int) -> str:
    if second > MAX_SECOND:
        return "9999-12-31T23:59:59.999Z"
    value = EPOCH + timedelta(seconds=max(second, MIN_SECOND))
    return value.isoformat().replace("+00:00", "Z")


def build_timeline(rows: list[tuple[datetime, bool]]) -> dict:
    if not rows:
        return {"bucket_seconds": 60, "buckets": []}
    # The query returns events in chronological order. Combined-log timestamps
    # are precise to one second, so integer division avoids time zone rounding.
    first = epoch_second(rows[0][0])
    last = epoch_second(rows[-1][0])
    width = max(60, ceil((last - first + 1) / 120))
    first_bucket = first // width
    last_bucket = last // width
    totals = [0] * (last_bucket - first_bucket + 1)
    flagged = totals.copy()
    for occurred_at, has_finding in rows:
        index = epoch_second(occurred_at) // width - first_bucket
        totals[index] += 1
        flagged[index] += int(has_finding)

    return {
        "bucket_seconds": width,
        "buckets": [
            {
                "start": utc_boundary(bucket * width),
                "end": utc_boundary((bucket + 1) * width),
                "event_count": totals[index],
                "flagged_event_count": flagged[index],
            }
            for index, bucket in enumerate(range(first_bucket, last_bucket + 1))
        ],
    }
