# SOC Analyst — Functional Prototype Specification

Status: Build specification for the initial prototype.
Source: `Tenex Engineering Take Home Test.pdf`.

## 1. Objective and scope

Build an authenticated web application where a SOC analyst uploads a log file,
reviews an activity timeline and suspicious findings, and inspects the original
events supporting each finding. Target the assessment's 6–8 hour scope. Prioritize
a working, explainable application over production infrastructure.

Terminology:

- **Investigation:** one uploaded file and its analysis.
- **Event:** one valid log line, parsed into structured fields.
- **Finding:** a rule- or AI-generated observation linked to one or more events.
  One event may support multiple findings; most events may have no findings.

### Technology choices

| Layer | Initial implementation |
| --- | --- |
| Frontend | React + TypeScript + Vite |
| Backend | Python + FastAPI, one process |
| Database | PostgreSQL |
| File storage | Private local directory backed by a Docker volume |
| Authentication | Account creation, hashed passwords, server-side session cookies |
| Log format | NGINX combined access logs, `.log` and `.txt` |
| Analysis | Deterministic rules followed by an LLM assessment and summary |
| Local setup | Docker Compose |

Use these defaults for implementation. Select an AI provider/model through
environment configuration and document the actual integration. No password reset, roles, live ingestion, multi-format parsing, chat, distributed job
queue, audit/version tracking, automated remediation, or cross-file correlation.
Deployment is optional after the local application works. Limit product features
to the assessment requirements and bonuses; implementation details should only
support those workflows.

### Assessment deliverables

- Source repository with local setup instructions and AI approach in README.
- Example logs: benign, suspicious, and partially malformed.
- A recording walking through the application.
- Bonus: anomalous events highlighted with explanations and confidence scores.
- Optional bonus: deployed application with a live URL.
- Share the repository with the recipient in the assessment when requested.

## 2. Functional requirements

### Authentication

- Users create an account by email and password, then sign in and out.
- The sign-in page starts with blank fields and does not display demo credentials.
- Protect investigations and all nested API routes using session authentication.
- Only the uploader can access an investigation, its events, and its findings.

### Upload and parsing

- One file creates one investigation. Re-uploading creates another investigation.
- Support UTF-8 NGINX combined logs; maximum 10 MiB and 50,000 nonblank lines.
- Validate extension, size, encoding, nonblank content, and reject NUL bytes.
- Store the original under a generated filename, never a user-controlled path.
- A valid line creates exactly one event. Ignore blank lines; preserve physical
  source line numbers and raw text excluding newline delimiters.
- Normalize times to UTC. Preserve source timestamp, HTTP version, and referrer
  in the original raw line rather than duplicating them in database columns.
- Preserve valid events from mixed input; record a line number and readable reason
  for every rejected nonblank line. All-invalid input fails with a useful message.
- Provide sample files as static frontend downloads using the normal upload flow.

### Investigation interface

- List uploads with filename, time, processing status, and event/finding counts.
- Detail shows summary, time range, distinct IP count, flagged-event count,
  parsing warnings, timeline, findings, and events.
- Timeline shows total and flagged events over time. Selecting a bucket filters
  the event table to that time window.
- Paginate events and filter by time, source IP, status, target substring, flagged
  state, or finding. Event detail shows raw text and associated findings.
- Selecting a finding opens its supporting events. Highlight flagged events with
  text/icons as well as color.
- Show useful loading, empty, failure, and AI-unavailable states.

### Detection and AI

- Parse/count/detect rules deterministically; keep thresholds as constants in one
  module. Document thresholds and confidence rationale in README.
- Rules use epoch-aligned 60-second windows:
  - At least 100 requests from one IP: high-volume activity, medium severity,
    confidence 0.7.
  - At least 20 distinct request paths returning 404 from one IP: possible path
    scanning, medium severity, confidence 0.8.
  - Any request to `/.env`, `/.git/config`, `/wp-config.php`, or `/etc/passwd`:
    sensitive-path probe, grouped by IP, medium severity, confidence 0.8.
  - At least 5 HTTP 401 responses for one IP on the same monitored login path
    (`/login` or `/api/login`): repeated authentication rejections, medium
    severity, confidence 0.8. The finding reports the observed HTTP responses.
  - At least 10 HTTP 429 responses for one IP, across paths: repeated rate
    limiting, medium severity, confidence 0.8.
  - At least 5 HTTP 5xx responses on one path across at least 3 source IPs:
    server error spike, medium severity, confidence 0.8. The finding reports a
    service anomaly and leaves its cause open.
- Match paths after removing the query string, without fetching URLs. Keep matching
  case-sensitive. Group sensitive-path matches by IP/window into one finding.
  Link all matching events for each rule, without duplicating links. Leave
  authentication cause and statistical response-size baselines outside this scope.
- Rules flag indicators, not proof of compromise. Confidence is an explanatory
  evidence-strength score, not a calibrated probability of attack.
- Give the LLM overall counts, up to 20 top client labels by request count, up to
  50 rule finding summaries, and at most 200 events:
  select rule-linked events first, then other events, both in timestamp/line order.
  Limit serialized model input to 64 KiB: truncate text fields to 500 characters,
  then remove trailing events and rule summaries until it fits. Retain only event
  IDs actually included in the final context as valid AI evidence. State that
  analysis covers a sample.
- Run AI with a local Ollama model when configured and selected on the upload
  form. The option starts unchecked. Show in the upload UI that the model
  reviews a sample. Send structured fields without raw lines or query
  strings, and use per-investigation client labels in place of IP addresses.
- Ask for JSON: `{summary: string, findings: [{title, severity, confidence,
  explanation, event_ids: string[]}]}`. Limit summary/explanations to 4,000
  characters, titles to 160, and AI findings to 10.
- Validate output types, enums, scores in [0,1], and nonempty evidence lists.
  Every referenced event must have been supplied to the model and belong to this
  investigation. Reject the AI response on validation failure; preserve rule results.
- Treat log text as data, not instructions. Do not give the model tools or execute
  generated commands. Distinguish AI interpretations from rule findings in the UI.
- Use a 60-second request timeout and no automatic retries for this prototype.
  Missing AI configuration skips AI; provider/validation failure reports an error.
  Neither prevents browsing parsed events and rule findings.

### Anomaly detection bonus coverage

The initial release includes all parts of the anomaly detection bonus:

- **Detect unusual patterns:** deterministic rules identify request bursts, path
  scanning, and sensitive-path probes in uploaded events.
- **Highlight anomalous entries:** events linked to a finding are highlighted in
  the results table; selecting the finding shows its supporting entries.
- **Explain each flag:** finding explanations name the observed behavior, relevant
  counts/window, and threshold or reason the events were flagged.
- **Provide confidence:** every finding includes a 0–1 confidence score shown in
  the UI. Events show their associated findings and scores; an event linked to
  multiple findings shows each score rather than inventing a combined score.

## 3. Nonfunctional requirements

- **Security:** hash passwords using a maintained library (Argon2id); use expiring
  HttpOnly session cookies, parameterized queries, ownership checks, and escaped
  text rendering. Keep uploads private and secrets in environment variables.
  Configure a same-origin frontend/API and validate Origin on POST requests.
- **Bounded work:** enforce upload/line/model limits and paginate lists. Design
  for a single analyst using small assessment files, not sustained concurrent load.
- **Data integrity:** commit parsing and rule results together; commit AI output
  separately. Never expose partially inserted event batches. Preserve completed
  investigations across application restarts.
- **Usability:** responsive desktop/mobile layout, labeled inputs, keyboard access,
  visible focus, explicit UTC times, and clear error messages.
- **Maintainability:** separate parser, rules, AI client, database models, and API
  handlers. Keep the implementation small enough to explain in an interview.
- **Local operation:** document Docker Compose startup, schema setup, demo login,
  environment variables, tests, and database/upload reset. No cloud account is
  required for parsing and deterministic findings.

No performance SLA, custom rate limiter, capacity reservation system, versioned
configuration snapshots, distributed workers, or production monitoring is required.

## 4. Processing lifecycle

```text
Browser -> FastAPI -> PostgreSQL + private upload directory
                  -> parse + deterministic rules -> optional AI analysis
```

1. Validate upload and save the original. Create an investigation with
   `status=processing`; set `ai_status=pending` when opted in, otherwise
   `ai_status=unavailable`. Return 202. Clean up the file if
   creating the database record fails. Rejected uploads do not create records.
2. Run analysis in a FastAPI background task using its own database session.
   Parse and run rules; atomically save events, parse errors, rule findings, and
   evidence links, then set `results_ready_at`.
3. If no valid events exist, save parse errors and set status failed with
   `processing_error="No valid NGINX log entries found."`, AI unavailable, and
   finished_at. Leave results_ready_at null.
4. With AI configured and selected, run assessment and save validated findings/summary/model.
   Mark AI completed or failed. With no configuration, mark AI unavailable.
5. Set status completed and finished_at even when AI failed or was unavailable.
   A core processing error sets status failed and a sanitized processing_error.
   Retain any already committed results. Pending AI becomes unavailable if core
   processing fails before it can run.

Frontend polls detail every second while processing. Events/rules become readable
as soon as results_ready_at is set, even while AI is pending. Display “Processing
logs” before that point and “Analyzing with AI” afterward. Refetch results when
processing ends, since AI may add findings.

On startup, mark interrupted processing investigations failed with a readable
error; pending AI becomes failed. Keep committed results. Retry by re-uploading;
there is no retry endpoint, automatic core retry, durable queue, or deduplication.
Files and records remain until local reset; no delete/download-original API.

## 5. Database schema

Use six tables and one initial migration. UUIDs are generated by the server;
timestamps use `timestamptz`. Columns are NOT NULL unless marked nullable.
Use text with CHECK constraints for enum values, standard primary/foreign keys,
and ON DELETE CASCADE on foreign keys. Do not return password hashes, session
hashes, or storage paths through the API.

### 5.1 `users`

| Column | Type | Purpose/constraints |
| --- | --- | --- |
| id | uuid, PK | User identity |
| email | text, UNIQUE | Trimmed lowercase email, max 254 characters |
| password_hash | text | Argon2id password hash |

Seed the demo user from environment settings. No separate profile/display name.

### 5.2 `sessions`

| Column | Type | Purpose/constraints |
| --- | --- | --- |
| token_hash | text, PK | SHA-256 hex digest of a random 32-byte session token |
| user_id | uuid, FK users.id | Authenticated user |
| expires_at | timestamptz | Eight hours after login |

Cookie contains the opaque token, not the hash. Validate expiry on every protected
request. Logout deletes the row. No session UUID, creation time, or renewal logic.

### 5.3 `investigations`

| Column | Type/default | Purpose/constraints |
| --- | --- | --- |
| id | uuid, PK | Investigation identity |
| user_id | uuid, FK users.id | Uploader/owner |
| original_filename | text | Display basename, max 255 characters |
| storage_key | text, UNIQUE | Generated path relative to private upload root |
| file_size_bytes | integer | 1–10,485,760 |
| status | text, default processing | processing / completed / failed |
| ai_status | text, default pending | pending / completed / unavailable / failed |
| created_at | timestamptz, default now() | Upload time |
| finished_at | timestamptz, nullable | Overall processing ended |
| results_ready_at | timestamptz, nullable | Events and rule results committed |
| processing_error | text, nullable | Sanitized core failure message |
| ai_error | text, nullable | Sanitized model failure message |
| summary | text, nullable | Validated AI summary |
| ai_model | text, nullable | Provider/model identifier used, e.g. provider/model |
| parse_errors | jsonb, default [] | Array of `{line_number: integer, message: string}` |

Index `(user_id, created_at)`. Store all rejected-line diagnostics in parse_errors;
input limits bound array size. Messages <= 500 characters; do not duplicate rejected
raw lines. Return this array in investigation detail in ascending line-number
order; no separate diagnostics endpoint or table is needed for this prototype.

Derive event count, rejected-line count, distinct IPs, flagged-event count, finding
counts, and min/max event time from related rows or the parse_errors array. Do not
store cached counters, source time ranges, hashes, fixed format names, stage,
version/configuration snapshots, or extra lifecycle timestamps. finished_at must
be set for terminal states; completed requires results_ready_at and non-pending
AI state. Enforce these lifecycle rules in the processing service.

### 5.4 `events`

| Column | Type | Purpose/constraints |
| --- | --- | --- |
| id | uuid, PK | Event identity |
| investigation_id | uuid, FK investigations.id | Parent investigation |
| line_number | integer | Physical source line, 1-based, CHECK > 0 |
| occurred_at | timestamptz | Event timestamp in UTC |
| source_ip | inet | IPv4/IPv6 host address |
| method | text, nullable | Request method; null when request is '-' |
| request_target | text, nullable | Original request target including query |
| status_code | smallint | CHECK 100–599 |
| response_bytes | bigint, nullable | CHECK >= 0; '-' becomes null |
| user_agent | text, nullable | '-' becomes null |
| raw_line | text | Original line without newline delimiter |

UNIQUE `(investigation_id, line_number)`; index
`(investigation_id, occurred_at, line_number)`. Parse the combined-format referrer
and HTTP version to validate the line, but retain them only in raw_line. A malformed
request, timestamp, IP, status, or byte count rejects the line. A missing request
'-' is valid and produces null method/target. Do not store a flagged boolean:
flagged means at least one finding_events link exists.

### 5.5 `findings`

| Column | Type | Purpose/constraints |
| --- | --- | --- |
| id | uuid, PK | Finding identity |
| investigation_id | uuid, FK investigations.id | Parent investigation |
| source | text | rule / ai |
| title | text | 1–160 characters |
| severity | text | low / medium / high / critical |
| confidence | double precision | CHECK 0–1 |
| explanation | text | 1–4,000 characters; include counts/thresholds or AI caveats |

Index investigation_id. Derive evidence count and first/last evidence times from
links. No dedup key, detector ID, details JSON, or creation timestamp is needed.
Rules run once per investigation and produce one finding per rule/IP/window;
AI may produce a separate interpretation of the same events. Label both sources.

### 5.6 `finding_events`

| Column | Type | Purpose/constraints |
| --- | --- | --- |
| finding_id | uuid, FK findings.id | Finding |
| event_id | uuid, FK events.id | Supporting event |

Composite PK `(finding_id, event_id)`; index event_id. Before inserting, validate
that every event belongs to the finding's investigation. This invariant is
application-enforced and tested; composite foreign-key machinery is unnecessary
for the prototype. Every finding must have at least one linked event. Insert a
finding and its links in the same transaction.

## 6. REST API contract

### 6.1 Shared conventions and models

- JSON under `/api`, except multipart upload and empty 204 responses.
- UUIDs are strings; timestamps are RFC 3339 UTC strings ending in Z. Required
  nullable fields are returned as null. API models below define response shapes;
  the database may contain fewer columns because some fields are derived.
- Every route except login and registration requires a session. Return 401 for missing or
  expired sessions; 404 for missing resources or resources owned by another user.
- Use `soc_session` cookie, HttpOnly, SameSite=Strict, Path=/, Max-Age=28800;
  Secure under HTTPS. Vite proxies `/api`; browser uses same-origin requests.
- POST requests require Origin equal to configured APP_ORIGIN (403 otherwise).
  Document the Origin header in curl examples. No custom CORS setup is needed.
- All list routes use page >= 1 (default 1), page_size 1–100 (default 50).
  Out-of-range pages return no items. total is the count after filters.
- Invalid body/query/path values return 422. Auth errors 401, origin errors 403,
  missing resources 404, results-not-ready 409, size/line-limit errors 413,
  wrong media type/extension 415, unexpected server failures 500.
- Errors use `{detail: string}`. FastAPI validation errors may use its standard
  `{detail: [...]}` shape; frontend handles either. Do not build a custom error
  code hierarchy or expose stack traces/provider internals.
- Events, findings, and timeline return 409 until results_ready_at exists.
  Investigation detail includes parse errors; the array is empty before parsing
  commits and when no lines were rejected.

```ts
type Page<T> = { items: T[]; page: number; page_size: number; total: number };
type User = { id: string; email: string };
type Status = 'processing' | 'completed' | 'failed';
type AiStatus = 'pending' | 'completed' | 'unavailable' | 'failed';
type Severity = 'low' | 'medium' | 'high' | 'critical';
type ParseError = { line_number: number; message: string };

type InvestigationItem = {
  id: string;
  original_filename: string;
  file_size_bytes: number;
  status: Status;
  ai_status: AiStatus;
  created_at: string;
  finished_at: string | null;
  results_ready: boolean;
  event_count: number;
  finding_count: number;
};
type InvestigationDetail = InvestigationItem & {
  processing_error: string | null;
  ai_error: string | null;
  summary: string | null;
  ai_model: string | null;
  rejected_line_count: number;
  parse_errors: ParseError[];
  first_event_at: string | null;
  last_event_at: string | null;
  distinct_source_ips: number;
  flagged_event_count: number;
};
type FindingRef = {
  id: string;
  title: string;
  source: 'rule' | 'ai';
  severity: Severity;
  confidence: number;
};
type Event = {
  id: string;
  line_number: number;
  occurred_at: string;
  source_ip: string;
  method: string | null;
  request_target: string | null;
  status_code: number;
  response_bytes: number | null;
  user_agent: string | null;
  raw_line: string;
  findings: FindingRef[];
};
type Finding = {
  id: string;
  source: 'rule' | 'ai';
  title: string;
  severity: Severity;
  confidence: number;
  explanation: string;
  first_event_at: string;
  last_event_at: string;
  evidence_count: number;
};
```

Flag an event when findings.length > 0. Use the same Event shape in paginated list
and detail; the 10 MiB upload cap bounds raw text size. No separate event DTOs or
finding-ID arrays. Event counts remain zero and time range null until committed.
Count flagged events distinctly, even when multiple findings link to one event.

### 6.2 `POST /api/auth/login`

Input: application/json, Origin header, body
`{email: string, password: string}`. Email is trimmed/lowercased and <= 254
characters; password is 1–128 characters and not trimmed.

Return 200 `{user: User, ai_model: string | null}` and set a new 8-hour session cookie. Invalid credentials
return 401 with the same message for nonexistent users and wrong passwords.
Delete the old session if a valid cookie was provided when logging in again.

### 6.3 `POST /api/auth/logout`

Input: session cookie, Origin, no body. Delete current session, clear cookie,
return 204 with no body. Missing/expired session returns 401 and clears cookie.

### 6.4 `GET /api/auth/me`

Input: session cookie, no query/body. Return 200 `{user: User, ai_model: string | null}` or 401.
Does not extend session expiry. The model is null when the service has no local model configured.

### 6.5 `POST /api/investigations`

Input: session cookie, Origin, multipart/form-data with exactly one file field
named `file` and an optional text field `analyze_with_ai` (`true` or `false`,
default `false`). Return 422 if `true` is requested without a configured model.
Extension must be .log/.txt (case-insensitive); basename length
1–255. Content must be nonblank UTF-8 (optional BOM), no NUL bytes, <= 10 MiB,
and <= 50,000 nonblank lines. Blank lines count toward bytes but not the line cap.

Return 202 `{investigation: InvestigationItem}` after saving file/record, then
process in background. The returned snapshot may already have advanced. Return
413 for exceeded limits, 415 for unsupported extension/content type, 422 for
missing/multiple files, empty content, invalid encoding, or binary content.
All-invalid but otherwise acceptable log text fails asynchronously. Duplicate
uploads are allowed; disable submit while the browser upload is pending.

### 6.6 `GET /api/investigations`

Query: page, page_size. Return 200 `Page<InvestigationItem>` for current user,
ordered by created_at DESC, id DESC. Empty account returns items=[], total=0.
No status/search filters in the prototype.

### 6.7 `GET /api/investigations/{id}`

Path: investigation UUID. No query/body. Return 200 InvestigationDetail for any
state, including failure. Useful for polling. Compute counts from database rows;
rejected_line_count is the length of parse_errors. Return the stored parse_errors
array here, ordered by line_number ASC; use [] before parsing commits or when no
lines were rejected. No separate request is needed to display parsing warnings.

### 6.8 `GET /api/investigations/{id}/timeline`

Path: investigation UUID. No query/body. Return 200:

```ts
{
  bucket_seconds: number;
  buckets: { start: string; end: string; event_count: number; flagged_event_count: number }[];
}
```

Use the whole investigation time range. Compute
`bucket_seconds = max(60, ceil((last_event - first_event in seconds + 1) / 120))`.
Align buckets to multiples of bucket_seconds since Unix epoch. Include zero-count
buckets between first and last occupied bucket; order start ASC. Boundaries use
[start,end). Clicking a bucket uses its bounds in the event filter. No configurable
bucket sizes or timeline filters. Counts sum to investigation event/flagged totals.

### 6.9 `GET /api/investigations/{id}/events`

Path: investigation UUID. Query:

| Parameter | Input | Behavior |
| --- | --- | --- |
| page, page_size | Shared pagination | Apply after filters |
| from, to | Optional RFC 3339 timestamps with timezone | Inclusive from, exclusive to |
| source_ip | Optional IPv4/IPv6 host address | Exact match, no subnet input |
| status_code | Optional integer 100–599 | Exact match |
| request_target | Optional string, 1–500 characters | Case-sensitive literal substring |
| flagged | Optional true/false | Has/no linked finding |
| finding_id | Optional UUID | Only evidence for this finding |

Combine filters with AND. Reject from >= to with 422 when both provided. Missing
bounds are open. Percent/underscore in target search are literal, not SQL wildcards.
A supplied finding must belong to this investigation or return 404. Return 200
Page<Event>, ordered occurred_at ASC, line_number ASC. No matching events returns
items=[], total=0. Serialize IPs without CIDR suffixes; sort findings by ID.

### 6.10 `GET /api/investigations/{id}/events/{event_id}`

Path: investigation and event UUIDs. No query/body. Return 200 Event after checking
the event belongs to the owned investigation; otherwise 404. Same model as list.

### 6.11 `GET /api/investigations/{id}/findings`

Path: investigation UUID. Query: page, page_size. Return 200 Page<Finding>, ordered
severity (critical, high, medium, low), confidence DESC, id ASC. No extra filters.
Derive first/last evidence time and evidence count from linked events. Retrieve
evidence through `/events?finding_id={id}`. Benign analysis can return no findings.


### 6.12 `POST /api/auth/register`

Input: application/json, same Origin requirement as login, body
`{email: string, password: string}`. Trim and lowercase the email. Accept a
conventional email address of at most 254 characters and a password of 12–128
characters. Return 422 for invalid input and 409 if the normalized email already
exists.

Return 201 `{user: User, ai_model: string | null}` and set the same session cookie
as login. Store an Argon2id password hash. Account creation and session creation
commit together.

## 7. Verification and completion criteria

Use focused tests that protect the workflow, not an exhaustive production suite:

- Parser: valid combined logs, '-' values, timestamps with offsets, malformed lines,
  blank lines, and original line-number preservation.
- Rules: thresholds just below/at the limit, time-window boundaries, evidence links,
  and benign traffic. Same input/configuration yields the same rule findings.
  Verify every flagged event exposes a reason and confidence through its findings.
- API integration: login -> upload -> poll -> events/findings; filters, pagination,
  half-open time boundaries, timeline totals, and results surviving refresh.
- Authentication/ownership: unauthenticated requests and a second user attempting
  another investigation or nested event/finding; no cross-investigation evidence.
- Failure paths: oversized/invalid upload, all-invalid logs, mocked model timeout,
  invalid model evidence IDs, and AI disabled. Rule results remain accessible.
- Manual UI check: upload, timeline selection, finding-to-evidence navigation,
  escaped raw text, mobile layout, and useful empty/error/loading states.

README must include local setup, demo credentials, AI configuration/data flow,
rule thresholds and confidence meaning, limits, tests, and known prototype
tradeoffs (in-process work, no rate limiting, no automatic retries, sampled AI
context). The recording demonstrates one complete investigation and an error case.

## 8. Implementation order

1. Scaffold React/FastAPI/Compose, database migration, demo user, session login.
2. Upload -> parsing -> persisted events -> investigation list and event table.
3. Rule findings, evidence navigation, sample files, and focused tests.
4. AI assessment with validation and graceful failure.
5. Timeline, responsive/error states, README, and walkthrough recording.
6. Optional deployment if time remains.

Commit working milestones. Avoid adding features or infrastructure beyond this
spec unless needed to complete the assessment workflow.
