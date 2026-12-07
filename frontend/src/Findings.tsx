import { useEffect, useState } from "react";
import {
  api,
  type Investigation,
  type Finding,
  type FindingRef,
  type Page,
} from "./api";

const PAGE_SIZE = 10;

export function FindingLabels({ finding }: { finding: FindingRef }) {
  return (
    <span className="finding-labels small">
      <span className="badge">{finding.source === "rule" ? "Rule" : "AI"}</span>
      <span className="badge finding-severity">
        {finding.severity} severity
      </span>
      <span>{Math.round(finding.confidence * 100)}% confidence</span>
    </span>
  );
}

export function Findings({
  investigationId,
  aiStatus,
  selectedId,
  onSelect,
  onError,
}: {
  investigationId: string;
  aiStatus: Investigation["ai_status"];
  selectedId?: string;
  onSelect: (finding: Finding) => void;
  onError: (error: unknown) => void;
}) {
  const [page, setPage] = useState(1);
  const [result, setResult] = useState<Page<Finding> | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let alive = true;
    setResult(null);
    setFailed(false);
    api<Page<Finding>>(
      `/investigations/${investigationId}/findings?page=${page}&page_size=${PAGE_SIZE}`,
    )
      .then((value) => {
        if (alive) setResult(value);
      })
      .catch((error) => {
        if (alive) {
          setFailed(true);
          onError(error);
        }
      });
    return () => {
      alive = false;
    };
  }, [investigationId, page, aiStatus, onError]);

  return (
    <section className="panel" aria-labelledby="findings-heading">
      <div className="section-heading">
        <h2 id="findings-heading">Findings</h2>
        {result && (
          <span className="muted small">
            {result.total.toLocaleString()} found
          </span>
        )}
      </div>
      {failed ? (
        <p role="status">Unable to load findings.</p>
      ) : !result ? (
        <p role="status">Loading findings…</p>
      ) : !result.total ? (
        <p className="muted">No findings are recorded for this upload.</p>
      ) : (
        <>
          <ul className="findings-list">
            {result.items.map((finding) => (
              <li
                key={finding.id}
                className={
                  selectedId === finding.id
                    ? "finding-card selected"
                    : "finding-card"
                }
              >
                <h3>{finding.title}</h3>
                <FindingLabels finding={finding} />
                <p>{finding.explanation}</p>
                <button className="secondary" onClick={() => onSelect(finding)}>
                  View evidence · {finding.evidence_count.toLocaleString()}{" "}
                  {finding.evidence_count === 1 ? "event" : "events"}
                </button>
              </li>
            ))}
          </ul>
          {result.total > PAGE_SIZE && (
            <nav className="pager" aria-label="Finding pages">
              <button
                className="secondary"
                disabled={page === 1}
                onClick={() => setPage(page - 1)}
              >
                Previous
              </button>
              <span>
                Page {page} of {Math.ceil(result.total / PAGE_SIZE)}
              </span>
              <button
                className="secondary"
                disabled={page * PAGE_SIZE >= result.total}
                onClick={() => setPage(page + 1)}
              >
                Next
              </button>
            </nav>
          )}
        </>
      )}
    </section>
  );
}
