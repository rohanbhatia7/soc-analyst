import { useEffect, useState } from "react";
import {
  api,
  type Detail,
  type TimelineBucket,
  type TimelineData,
} from "./api";

const utcTime = new Intl.DateTimeFormat("en-GB", {
  timeZone: "UTC",
  month: "short",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hourCycle: "h23",
});

type Props = {
  investigationId: string;
  aiStatus: Detail["ai_status"];
  range: { from: string; to: string };
  onSelect: (bucket: TimelineBucket) => void;
  onClear: () => void;
  onError: (error: unknown) => void;
};

function bucketLabel(bucket: TimelineBucket) {
  return `${utcTime.format(new Date(bucket.start))} to ${utcTime.format(new Date(bucket.end))} UTC · ${bucket.event_count} events · ${bucket.flagged_event_count} flagged`;
}

export function Timeline({
  investigationId,
  aiStatus,
  range,
  onSelect,
  onClear,
  onError,
}: Props) {
  const [data, setData] = useState<TimelineData | null>(null);
  const [failed, setFailed] = useState(false);
  const [focused, setFocused] = useState(0);

  useEffect(() => {
    let active = true;
    setFailed(false);
    api<TimelineData>(`/investigations/${investigationId}/timeline`)
      .then((result) => {
        if (active) setData(result);
      })
      .catch((error) => {
        if (active) {
          setFailed(true);
          onError(error);
        }
      });
    return () => {
      active = false;
    };
  }, [investigationId, aiStatus, onError]);

  const buckets = data?.buckets ?? [];
  const maximum = Math.max(1, ...buckets.map((bucket) => bucket.event_count));
  const selected = buckets.find(
    (bucket) =>
      bucket.start === range.from + "Z" && bucket.end === range.to + "Z",
  );
  const first = buckets[0];
  const last = buckets.at(-1);

  return (
    <section className="panel" aria-labelledby="timeline-heading">
      <div className="section-heading">
        <h2 id="timeline-heading">Activity timeline</h2>
        {data && (
          <span className="muted small">
            {data.bucket_seconds === 60
              ? "1-minute intervals"
              : `${data.bucket_seconds.toLocaleString()}s intervals`}{" "}
            · UTC
          </span>
        )}
      </div>
      {failed ? (
        <p role="status">Unable to load the timeline.</p>
      ) : !data ? (
        <p role="status">Loading timeline…</p>
      ) : !first || !last ? (
        <p className="muted">There are no events to chart.</p>
      ) : (
        <>
          <div className="timeline-legend small">
            <span>
              <i className="timeline-swatch" /> All events
            </span>
            <span>
              <i className="timeline-swatch flagged" /> Flagged events
            </span>
          </div>
          <div className="timeline-scroll">
            <div
              className="timeline-chart"
              style={{ minWidth: buckets.length * 17 }}
            >
              <div
                className="timeline-bars"
                role="group"
                aria-label="UTC time intervals"
              >
                {buckets.map((bucket, index) => {
                  const label = bucketLabel(bucket);
                  return (
                    <button
                      key={bucket.start}
                      type="button"
                      className="timeline-bin"
                      aria-label={label}
                      aria-pressed={selected === bucket}
                      title={label}
                      tabIndex={focused === index ? 0 : -1}
                      onFocus={() => setFocused(index)}
                      onClick={() => onSelect(bucket)}
                      onKeyDown={(event) => {
                        const adjacent =
                          event.key === "ArrowLeft"
                            ? event.currentTarget.previousElementSibling
                            : event.key === "ArrowRight"
                              ? event.currentTarget.nextElementSibling
                              : null;
                        if (adjacent instanceof HTMLButtonElement) {
                          event.preventDefault();
                          adjacent.focus();
                        }
                      }}
                    >
                      <span
                        className="timeline-bar"
                        style={{
                          height: `${(bucket.event_count / maximum) * 100}%`,
                        }}
                      />
                      <span
                        className="timeline-bar flagged"
                        style={{
                          height: `${(bucket.flagged_event_count / maximum) * 100}%`,
                        }}
                      />
                    </button>
                  );
                })}
              </div>
              <div className="timeline-axis muted small">
                <span>{utcTime.format(new Date(first.start))} UTC</span>
                <span>{utcTime.format(new Date(last.end))} UTC</span>
              </div>
            </div>
          </div>
          {selected ? (
            <div className="timeline-selection">
              <span className="small">{bucketLabel(selected)}</span>
              <button className="secondary" onClick={onClear}>
                Clear time window
              </button>
            </div>
          ) : (
            <p className="muted small">
              Select a bar to filter the event table to that time window.
            </p>
          )}
        </>
      )}
    </section>
  );
}
