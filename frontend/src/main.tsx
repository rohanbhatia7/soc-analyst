import { useCallback, useEffect, useState, type FormEvent } from "react";
import { createRoot } from "react-dom/client";
import {
  api,
  ApiError,
  type Detail,
  type Finding,
  type Investigation,
  type LogEvent,
  type Page,
  type User,
  type Session,
  type TimelineBucket,
} from "./api";
import { FindingLabels, Findings } from "./Findings";
import { Timeline } from "./Timeline";
import "./style.css";

const formatTime = (value: string | null) =>
  value
    ? new Date(value).toLocaleString("en-GB", {
        timeZone: "UTC",
        hour12: false,
      }) + " UTC"
    : "—";
const emptyFilters = {
  source_ip: "",
  status_code: "",
  request_target: "",
  from: "",
  to: "",
  flagged: "",
};

function App() {
  const [user, setUser] = useState<User | null>(null);
  const [checking, setChecking] = useState(true);
  const [localModel, setLocalModel] = useState<string | null>(null);
  const [useAi, setUseAi] = useState(false);
  const [error, setError] = useState("");
  const [creatingAccount, setCreatingAccount] = useState(false);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [uploads, setUploads] = useState<Page<Investigation> | null>(null);
  const [listPage, setListPage] = useState(1);
  const [selected, setSelected] = useState<string | null>(null);
  const [detail, setDetail] = useState<Detail | null>(null);
  const [events, setEvents] = useState<Page<LogEvent> | null>(null);
  const [eventPage, setEventPage] = useState(1);
  const [eventError, setEventError] = useState(false);
  const [activeEvent, setActiveEvent] = useState<LogEvent | null>(null);
  const [filters, setFilters] = useState(emptyFilters);
  const [evidence, setEvidence] = useState<Finding | null>(null);
  const [applied, setApplied] = useState(filters);
  const [file, setFile] = useState<File | null>(null);
  const [fileKey, setFileKey] = useState(0);

  const fail = useCallback((err: unknown) => {
    if (err instanceof ApiError && err.status === 401) {
      setUser(null);
      setLocalModel(null);
      setUseAi(false);
      setUploads(null);
      setSelected(null);
      setDetail(null);
      setEvents(null);
      setActiveEvent(null);
    }
    setError(
      err instanceof Error ? err.message : "Could not reach the server.",
    );
  }, []);
  useEffect(() => {
    api<Session>("/auth/me")
      .then((r) => {
        setUser(r.user);
        setLocalModel(r.ai_model);
      })
      .catch((e) => {
        if (!(e instanceof ApiError && e.status === 401)) fail(e);
      })
      .finally(() => setChecking(false));
  }, [fail]);

  const loadUploads = useCallback(async () => {
    const result = await api<Page<Investigation>>(
      `/investigations?page=${listPage}&page_size=10`,
    );
    setUploads(result);
  }, [listPage]);
  useEffect(() => {
    if (!user) return;
    let alive = true;
    const refresh = () =>
      api<Page<Investigation>>(`/investigations?page=${listPage}&page_size=10`)
        .then((r) => {
          if (alive) setUploads(r);
        })
        .catch((e) => {
          if (alive) fail(e);
        });
    void refresh();
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") void refresh();
    }, 3000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [user, listPage, fail]);

  useEffect(() => {
    if (!selected || !user) return;
    let alive = true;
    let timer: ReturnType<typeof setTimeout>;
    const refresh = async () => {
      try {
        const result = await api<Detail>(`/investigations/${selected}`);
        if (!alive) return;
        setDetail(result);
        if (result.status === "processing") timer = setTimeout(refresh, 1000);
      } catch (e) {
        if (alive) fail(e);
      }
    };
    void refresh();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [selected, user, fail]);

  useEffect(() => {
    if (!selected || !detail?.results_ready || !user) return;
    let alive = true;
    setEvents(null);
    setEventError(false);
    const params = new URLSearchParams({
      page: String(eventPage),
      page_size: "25",
    });
    for (const [key, value] of Object.entries(applied))
      if (value)
        params.set(
          key,
          key === "from" || key === "to"
            ? new Date(value + "Z").toISOString()
            : value,
        );
    if (evidence) params.set("finding_id", evidence.id);
    api<Page<LogEvent>>(`/investigations/${selected}/events?${params}`)
      .then((r) => {
        if (alive) {
          setEvents(r);
          setActiveEvent(
            (current) =>
              r.items.find((event) => event.id === current?.id) ?? current,
          );
        }
      })
      .catch((e) => {
        if (alive) {
          setEventError(true);
          fail(e);
        }
      });
    return () => {
      alive = false;
    };
  }, [
    selected,
    detail?.results_ready,
    detail?.status,
    user,
    eventPage,
    applied,
    evidence,
    fail,
  ]);

  function resetEventView() {
    setEvents(null);
    setEventPage(1);
    setActiveEvent(null);
    setFilters(emptyFilters);
    setApplied(emptyFilters);
    setError("");
  }

  function open(id: string) {
    if (id === selected && detail) return;
    setSelected(id);
    setDetail(null);
    setEvidence(null);
    resetEventView();
  }

  function showEvidence(finding: Finding) {
    if (
      evidence?.id !== finding.id ||
      eventError ||
      applied !== emptyFilters ||
      eventPage !== 1
    ) {
      resetEventView();
      setEvidence({ ...finding });
    }
    const heading = document.getElementById("events-heading");
    heading?.focus({ preventScroll: true });
    heading?.scrollIntoView({ block: "start" });
  }

  function applyTimeWindow(bucket?: TimelineBucket) {
    const range = {
      from: bucket ? bucket.start.slice(0, -1) : "",
      to: bucket ? bucket.end.slice(0, -1) : "",
    };
    setFilters((current) => ({ ...current, ...range }));
    setApplied((current) => ({ ...current, ...range }));
    setEventPage(1);
    setActiveEvent(null);
    setError("");
    if (bucket) {
      const heading = document.getElementById("events-heading");
      heading?.focus({ preventScroll: true });
      heading?.scrollIntoView({ block: "start" });
    }
  }

  async function submitAuth(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const r = await api<Session>(
        creatingAccount ? "/auth/register" : "/auth/login",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email, password }),
        },
      );
      setUser(r.user);
      setLocalModel(r.ai_model);
      setCreatingAccount(false);
      setPassword("");
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  }
  async function upload(e: FormEvent) {
    e.preventDefault();
    if (!file) return;
    if (file.size > 10 * 1024 * 1024) {
      setError("File exceeds the 10 MiB limit.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const data = new FormData();
      data.append("file", file);
      data.append("analyze_with_ai", String(Boolean(localModel && useAi)));
      const result = await api<{ investigation: Investigation }>(
        "/investigations",
        { method: "POST", body: data },
      );
      setFile(null);
      setUseAi(false);
      setFileKey((k) => k + 1);
      setListPage(1);
      open(result.investigation.id);
      await loadUploads();
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  }
  async function logout() {
    try {
      await api<void>("/auth/logout", { method: "POST" });
      setUser(null);
      setEmail("");
      setLocalModel(null);
      setUseAi(false);
      setSelected(null);
      setDetail(null);
      setEvents(null);
      setUploads(null);
      setActiveEvent(null);
      setError("");
    } catch (e) {
      fail(e);
    }
  }
  if (checking)
    return (
      <main className="login">
        <p role="status">Connecting to workspace…</p>
      </main>
    );
  if (!user)
    return (
      <main className="login">
        <div className="login-card">
          <div className="brand">
            <span className="logo">S</span>SOC ANALYST
          </div>
          <h1>{creatingAccount ? "Create account" : "Sign in"}</h1>
          <form onSubmit={submitAuth}>
            <label>
              Email
              <input
                type="email"
                autoComplete="username"
                maxLength={254}
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
              />
            </label>
            <label>
              Password
              <input
                type="password"
                autoComplete={
                  creatingAccount ? "new-password" : "current-password"
                }
                minLength={creatingAccount ? 12 : undefined}
                maxLength={128}
                aria-describedby={creatingAccount ? "password-help" : undefined}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
            </label>
            {creatingAccount && (
              <p id="password-help" className="muted small password-help">
                Use at least 12 characters.
              </p>
            )}
            <button disabled={busy}>
              {creatingAccount
                ? busy
                  ? "Creating account…"
                  : "Create account"
                : busy
                  ? "Signing in…"
                  : "Sign in"}
            </button>
          </form>
          {error && (
            <p role="alert" className="error">
              {error}
            </p>
          )}
          <button
            className="secondary"
            type="button"
            disabled={busy}
            onClick={() => {
              setCreatingAccount((current) => !current);
              setPassword("");
              setError("");
            }}
          >
            {creatingAccount ? "Back to sign in" : "Create an account"}
          </button>
        </div>
      </main>
    );

  return (
    <>
      <header>
        <a
          className="brand"
          href="#"
          onClick={(e) => {
            e.preventDefault();
            setSelected(null);
            setDetail(null);
          }}
        >
          <span className="logo">S</span>SOC ANALYST
        </a>
        <div className="account">
          <span>{user.email}</span>
          <button className="secondary" onClick={logout}>
            Sign out
          </button>
        </div>
      </header>
      <main className="workspace">
        <div className="intro">
          <div>
            <p className="eyebrow">ANALYST WORKSPACE</p>
            <h1>Log investigations</h1>
            <p className="muted">
              Upload a file. Understand the activity. Inspect the evidence.
            </p>
          </div>
          <span className="tag">NGINX combined logs</span>
        </div>
        {error && (
          <div role="alert" className="error">
            {error}
            <button
              className="dismiss"
              aria-label="Dismiss error"
              onClick={() => setError("")}
            >
              ×
            </button>
          </div>
        )}
        <div className="layout">
          <aside>
            <section className="panel">
              <h2>New investigation</h2>

              <form onSubmit={upload}>
                <label className="upload-label">
                  Choose a log file
                  <input
                    key={fileKey}
                    type="file"
                    accept=".log,.txt"
                    onChange={(e) => setFile(e.target.files?.[0] || null)}
                    required
                  />
                </label>
                <p className="muted small">
                  .log or .txt · UTF-8 · up to 10 MiB
                  <br />
                  Maximum 50,000 nonblank lines
                </p>
                <label className="ai-option">
                  <input
                    type="checkbox"
                    checked={useAi}
                    disabled={!localModel || busy}
                    onChange={(e) => setUseAi(e.target.checked)}
                    aria-describedby="ai-upload-help"
                  />
                  Run local AI assessment
                </label>
                <p id="ai-upload-help" className="muted small">
                  {localModel
                    ? "Adds a summary and any AI findings from a sample of this upload."
                    : "Run ./start.sh, then refresh this page to use AI."}
                </p>
                <button disabled={busy || !file}>
                  {busy ? "Uploading…" : "Upload & parse →"}
                </button>
              </form>
              <a className="sample" href="/examples/access.log" download>
                ↓ Download sample with a finding
              </a>
              <a
                className="sample"
                href="/examples/operational-patterns.log"
                download
              >
                ↓ Download sample with three findings
              </a>
              <a className="sample" href="/examples/benign.log" download>
                ↓ Download benign sample
              </a>
            </section>
            <section className="panel">
              <div className="section-heading">
                <h2>Investigations</h2>
                <span className="muted small">{uploads?.total ?? "—"}</span>
              </div>
              {!uploads ? (
                <p role="status">Loading…</p>
              ) : !uploads.items.length ? (
                <p className="muted">
                  No investigations yet. Upload a log file to start.
                </p>
              ) : (
                <ul className="investigation-list">
                  {uploads.items.map((inv) => (
                    <li key={inv.id}>
                      <button
                        className={`investigation ${selected === inv.id ? "selected" : ""}`}
                        onClick={() => open(inv.id)}
                      >
                        <span className="file-name">
                          {inv.original_filename}
                        </span>
                        <span className="small muted">
                          {formatTime(inv.created_at)}
                        </span>
                        <span className="list-meta">
                          <span className={`badge ${inv.status}`}>
                            {inv.status}
                          </span>
                          <span>{inv.event_count.toLocaleString()} events</span>
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
              )}
              {uploads && uploads.total > 10 && (
                <nav className="pager" aria-label="Investigation pages">
                  <button
                    className="secondary"
                    disabled={listPage === 1}
                    onClick={() => setListPage((p) => p - 1)}
                  >
                    Previous
                  </button>
                  <span>{listPage}</span>
                  <button
                    className="secondary"
                    disabled={listPage * 10 >= uploads.total}
                    onClick={() => setListPage((p) => p + 1)}
                  >
                    Next
                  </button>
                </nav>
              )}
            </section>
          </aside>
          <div className="results">
            {!selected ? (
              <section className="panel empty">
                <div className="empty-mark">≡</div>
                <h2>Your investigation starts here</h2>
                <p className="muted">
                  Upload a log or select an investigation
                  <br />
                  to explore its recorded activity.
                </p>
              </section>
            ) : !detail ? (
              <section className="panel">
                <p role="status">Loading investigation…</p>
              </section>
            ) : (
              <>
                <section className="panel">
                  <div className="section-heading">
                    <div>
                      <p className="eyebrow">INVESTIGATION</p>
                      <h2 className="detail-title">
                        {detail.original_filename}
                      </h2>
                    </div>
                    <span className={`badge ${detail.status}`}>
                      {detail.status}
                    </span>
                  </div>
                  <p className="muted small">
                    Uploaded {formatTime(detail.created_at)} ·{" "}
                    {(detail.file_size_bytes / 1024).toFixed(1)} KiB
                  </p>
                  {detail.status === "processing" && !detail.results_ready && (
                    <p role="status" className="notice">
                      Processing log entries… Results will appear automatically.
                    </p>
                  )}
                  {detail.processing_error && (
                    <p role="alert" className="error">
                      {detail.processing_error}
                    </p>
                  )}
                  <div className="metrics">
                    <div>
                      <span>Flagged events</span>
                      <strong>
                        {detail.flagged_event_count.toLocaleString()}
                      </strong>
                    </div>
                    <div>
                      <span>Events</span>
                      <strong>{detail.event_count.toLocaleString()}</strong>
                    </div>
                    <div>
                      <span>Source IPs</span>
                      <strong>
                        {detail.distinct_source_ips.toLocaleString()}
                      </strong>
                    </div>
                    <div>
                      <span>Rejected lines</span>
                      <strong>
                        {detail.rejected_line_count.toLocaleString()}
                      </strong>
                    </div>
                  </div>
                  {detail.results_ready && (
                    <p className="muted small">
                      {formatTime(detail.first_event_at)} →{" "}
                      {formatTime(detail.last_event_at)}
                    </p>
                  )}
                  {detail.parse_errors.length > 0 && (
                    <details className="warnings">
                      <summary>
                        {detail.rejected_line_count} line(s) could not be parsed
                      </summary>
                      <ul>
                        {detail.parse_errors.map((p) => (
                          <li key={p.line_number}>
                            Line {p.line_number}: {p.message}
                          </li>
                        ))}
                      </ul>
                    </details>
                  )}
                </section>
                {detail.results_ready && (
                  <>
                    <section
                      className="panel"
                      aria-labelledby="assessment-heading"
                    >
                      <div className="section-heading">
                        <h2 id="assessment-heading">AI assessment</h2>
                        {detail.ai_model && (
                          <span className="muted small">{detail.ai_model}</span>
                        )}
                      </div>
                      {detail.ai_status === "pending" && (
                        <p role="status" className="muted">
                          Analyzing a sample of events. Rule findings are
                          available below.
                        </p>
                      )}
                      {detail.ai_status === "unavailable" && (
                        <p className="muted">
                          This upload has no AI assessment.
                        </p>
                      )}
                      {detail.ai_status === "failed" && (
                        <p role="status" className="notice">
                          {detail.ai_error ?? "AI assessment could not finish."}{" "}
                          Rule findings are available below.
                        </p>
                      )}
                      {detail.summary && (
                        <>
                          <p className="muted small">
                            Model interpretation based on a sample of events.
                          </p>
                          <p className="assessment-summary">{detail.summary}</p>
                        </>
                      )}
                    </section>
                    <Timeline
                      key={detail.id}
                      investigationId={detail.id}
                      aiStatus={detail.ai_status}
                      range={applied}
                      onSelect={applyTimeWindow}
                      onClear={() => applyTimeWindow()}
                      onError={fail}
                    />
                    <Findings
                      key={detail.id}
                      investigationId={detail.id}
                      aiStatus={detail.ai_status}
                      selectedId={evidence?.id}
                      onSelect={showEvidence}
                      onError={fail}
                    />
                    <section className="panel" aria-labelledby="events-heading">
                      <div className="section-heading">
                        <h2 id="events-heading" tabIndex={-1}>
                          Recorded events
                        </h2>
                        <span className="muted small">UTC timestamps</span>
                      </div>
                      {(applied.from || applied.to) && (
                        <div className="timeline-selection">
                          <span className="small">Time filter applied</span>
                          <button
                            className="secondary"
                            onClick={() => applyTimeWindow()}
                          >
                            Clear time filter
                          </button>
                        </div>
                      )}
                      {evidence && (
                        <div className="evidence-selection">
                          <span>
                            Evidence for <strong>{evidence.title}</strong>
                          </span>
                          <button
                            className="secondary"
                            onClick={() => {
                              setEvidence(null);
                              resetEventView();
                            }}
                          >
                            Show all events
                          </button>
                        </div>
                      )}
                      <form
                        className="filters"
                        onSubmit={(e) => {
                          e.preventDefault();
                          setError("");
                          setEventPage(1);
                          setApplied({ ...filters });
                          setActiveEvent(null);
                        }}
                      >
                        <label>
                          Source IP
                          <input
                            placeholder="Any IP"
                            value={filters.source_ip}
                            onChange={(e) =>
                              setFilters({
                                ...filters,
                                source_ip: e.target.value,
                              })
                            }
                          />
                        </label>
                        <label>
                          HTTP status
                          <input
                            type="number"
                            min="100"
                            max="599"
                            placeholder="Any status"
                            value={filters.status_code}
                            onChange={(e) =>
                              setFilters({
                                ...filters,
                                status_code: e.target.value,
                              })
                            }
                          />
                        </label>
                        <label>
                          Request target
                          <input
                            placeholder="Path contains…"
                            value={filters.request_target}
                            onChange={(e) =>
                              setFilters({
                                ...filters,
                                request_target: e.target.value,
                              })
                            }
                          />
                        </label>
                        <label>
                          From (UTC)
                          <input
                            type="datetime-local"
                            step="1"
                            value={filters.from}
                            onChange={(e) =>
                              setFilters({ ...filters, from: e.target.value })
                            }
                          />
                        </label>
                        <label>
                          To (UTC, exclusive)
                          <input
                            type="datetime-local"
                            step="1"
                            value={filters.to}
                            onChange={(e) =>
                              setFilters({ ...filters, to: e.target.value })
                            }
                          />
                        </label>
                        <label>
                          Finding status
                          <select
                            value={filters.flagged}
                            onChange={(e) =>
                              setFilters({
                                ...filters,
                                flagged: e.target.value,
                              })
                            }
                          >
                            <option value="">All events</option>
                            <option value="true">Flagged only</option>
                            <option value="false">Unflagged only</option>
                          </select>
                        </label>
                        <button className="secondary">Apply filters</button>
                      </form>
                      {!events ? (
                        <p role="status">
                          {eventError
                            ? "Unable to load events. Adjust the filters and apply again."
                            : "Loading events…"}
                        </p>
                      ) : (
                        <>
                          <p className="muted small">
                            {events.total.toLocaleString()} matching events ·
                            select a row to inspect the original line
                          </p>
                          <div className="table-wrap">
                            <table>
                              <thead>
                                <tr>
                                  <th>Time (UTC)</th>
                                  <th>Source IP</th>
                                  <th>Request</th>
                                  <th>Status</th>
                                  <th>Bytes</th>
                                </tr>
                              </thead>
                              <tbody>
                                {events.items.map((ev) => (
                                  <tr
                                    key={ev.id}
                                    className={[
                                      ev.findings.length > 0 && "flagged-row",
                                      activeEvent?.id === ev.id && "active-row",
                                    ]
                                      .filter(Boolean)
                                      .join(" ")}
                                  >
                                    <td>
                                      <button
                                        className="event-link"
                                        onClick={() => setActiveEvent(ev)}
                                        aria-label={`Inspect line ${ev.line_number}`}
                                      >
                                        {formatTime(ev.occurred_at).replace(
                                          " UTC",
                                          "",
                                        )}
                                      </button>
                                      {ev.findings.length > 0 && (
                                        <span className="badge flagged-label">
                                          Flagged
                                        </span>
                                      )}
                                    </td>
                                    <td className="mono">{ev.source_ip}</td>
                                    <td
                                      className="target"
                                      title={ev.request_target || "—"}
                                    >
                                      <span className="method">
                                        {ev.method || "—"}
                                      </span>{" "}
                                      {ev.request_target || "—"}
                                    </td>
                                    <td>
                                      <span
                                        className={`http-status ${ev.status_code >= 400 ? "http-error" : ""}`}
                                      >
                                        {ev.status_code}
                                      </span>
                                    </td>
                                    <td>
                                      {ev.response_bytes?.toLocaleString() ??
                                        "—"}
                                    </td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                            {events.items.length === 0 && (
                              <p className="muted no-events">
                                No events match these filters.
                              </p>
                            )}
                          </div>
                          <nav className="pager" aria-label="Event pages">
                            <button
                              className="secondary"
                              disabled={eventPage === 1}
                              onClick={() => {
                                setEventPage((p) => p - 1);
                                setActiveEvent(null);
                              }}
                            >
                              Previous
                            </button>
                            <span>
                              Page {eventPage} of{" "}
                              {Math.max(1, Math.ceil(events.total / 25))}
                            </span>
                            <button
                              className="secondary"
                              disabled={eventPage * 25 >= events.total}
                              onClick={() => {
                                setEventPage((p) => p + 1);
                                setActiveEvent(null);
                              }}
                            >
                              Next
                            </button>
                          </nav>
                        </>
                      )}
                      {activeEvent && (
                        <section
                          className="event-detail"
                          aria-label="Event detail"
                        >
                          <div className="section-heading">
                            <h3>
                              Original event · line {activeEvent.line_number}
                            </h3>
                            <button
                              className="secondary"
                              onClick={() => setActiveEvent(null)}
                            >
                              Close
                            </button>
                          </div>
                          <p className="muted small">
                            User agent: {activeEvent.user_agent || "—"}
                          </p>
                          {activeEvent.findings.length > 0 && (
                            <ul className="event-findings">
                              {activeEvent.findings.map((finding) => (
                                <li key={finding.id}>
                                  <strong>{finding.title}</strong>
                                  <FindingLabels finding={finding} />
                                </li>
                              ))}
                            </ul>
                          )}
                          <pre>{activeEvent.raw_line}</pre>
                        </section>
                      )}
                    </section>
                  </>
                )}
              </>
            )}
          </div>
        </div>
      </main>
      <footer>Log investigation workspace · All times shown in UTC</footer>
    </>
  );
}

createRoot(document.getElementById("root")!).render(<App />);
