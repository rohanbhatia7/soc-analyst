"""Summarize parsed activity in UTC buckets aligned to the Unix epoch."""

from datetime import UTC, datetime, timedelta
from math import ceil

MIN_BUCKET_WIDTH_SECONDS = 60
TARGET_BUCKET_COUNT = 120
ONE_SECOND = timedelta(seconds=1)
LATEST_BOUNDARY = "9999-12-31T23:59:59.999Z"

EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
MIN_SECOND = (datetime.min.replace(tzinfo=UTC) - EPOCH) // ONE_SECOND
MAX_SECOND = (datetime.max.replace(tzinfo=UTC) - EPOCH) // ONE_SECOND


def epoch_second(value: datetime) -> int:
    """Convert a UTC event timestamp to an integer Unix second."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)  # SQLite reads stored UTC times as naive.
    return (value - EPOCH) // ONE_SECOND


def utc_boundary(second: int) -> str:
    """Serialize a bucket boundary as UTC, capping it to the supported datetime range."""
    if second > MAX_SECOND:
        return LATEST_BOUNDARY
    value = EPOCH + timedelta(seconds=max(second, MIN_SECOND))
    return value.isoformat().replace("+00:00", "Z")


def build_timeline(rows: list[tuple[datetime, bool]]) -> dict:
    """Build UTC buckets from chronological (timestamp, flagged) pairs.

    Return the chosen bucket width and the per-bucket event and flag counts,
    including empty intervals. Each bucket includes its start and excludes
    its end so it can also be used as an event filter.
    """
    if not rows:
        return {"bucket_seconds": MIN_BUCKET_WIDTH_SECONDS, "buckets": []}
    # The query returns events in chronological order. Combined-log timestamps
    # are precise to one second, so integer division avoids time zone rounding.
    first = epoch_second(rows[0][0])
    last = epoch_second(rows[-1][0])
    width = max(
        MIN_BUCKET_WIDTH_SECONDS, ceil((last - first + 1) / TARGET_BUCKET_COUNT)
    )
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
