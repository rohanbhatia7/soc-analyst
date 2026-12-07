# SOC Analyst — Application Specification

Status: Initial design; implementation choices below are proposed defaults.
Source: `Tenex Engineering Take Home Test.pdf`.

## 1. Objective

Build a full-stack application that lets an authenticated SOC analyst upload a log
file, understand activity over time, identify suspicious behavior, and inspect the
original evidence behind each finding.

The assessment targets 6–8 hours and prioritizes functionality over production
readiness. Implement a complete investigation workflow before adding extras.

## 2. Assessment requirements and deliverables

Required by the brief:

- Responsive frontend using TypeScript and a modern framework.
- Basic authentication.
- Upload and storage of log files.
- REST API for processing logs and running AI-based threat detection.
- Human-consumable analysis, including useful insights for a SOC analyst.
- Clear documentation of how and where AI is used.
- Instructions for running locally.
- GitHub repository, example logs, README, and a walkthrough recording.
- Share the repository with the recipient specified in the assessment.

Bonus requirements:

- Detect anomalies, highlight affected entries, explain each anomaly, and provide
  a confidence score.
- Deploy the application and provide a live demo URL.

The brief allows a log format of our choice. It suggests PostgreSQL if a database
is needed. It does not prescribe a specific UI, detection algorithm, or AI vendor.
Repository sharing and deployment are deliverables to perform when requested;
this specification does not publish or send anything.

## 3. Scope and proposed defaults

| Decision | Proposed default |
| --- | --- |
| Initial log format | NGINX combined access logs in `.log` or `.txt` files |
| Frontend | React, TypeScript, Vite |
| Backend | Python, FastAPI |
| Database | PostgreSQL |
| File storage | Local directory persisted through a Docker volume |
| Authentication | Seeded account, hashed password, server-side session |
| AI | LLM threat assessment using structured evidence and validated output |
| Local environment | Docker Compose |

These are design proposals, not constraints from the assessment. Confirm the log
format and stack before implementation. Select an AI provider/model during setup
and document the actual choice and configuration in the README.

### Included in the first release

Login/logout, file upload, parsing, persisted investigations, event browsing,
activity timeline, explainable findings, AI threat assessment, example files,
focused tests, and local setup documentation. Include the anomaly bonus within
this workflow where feasible.

### Outside the initial scope

Registration, password reset, SSO, role administration, live log ingestion,
multiple log formats, cross-investigation correlation, external threat-intelligence
feeds, automated remediation, chat, and distributed processing infrastructure.
Cloud deployment follows completion of the local workflow if time permits.

## 4. Functional requirements

### FR-01 — Authentication and access

- An analyst can log in with documented local demo credentials and log out.
- Protected pages and API routes require a valid session.
- Each investigation belongs to its uploader; another user cannot read its
  metadata, events, findings, or uploaded file.
- Session expiry returns the user to login without exposing protected results.

### FR-02 — Upload and storage

- An analyst can upload one supported file per investigation.
- Show supported format, size limit, upload progress/state, and actionable errors.
- Proposed limits: 10 MiB per file and 50,000 nonempty log lines. Reject files
  exceeding either limit without silently truncating the investigation.
- Validate content as well as the filename extension; reject empty, binary, and
  unsupported input.
- Store accepted originals under generated identifiers, preserving the original
  filename only as metadata.
- Provide downloadable example files that use the same upload workflow.

### FR-03 — Parsing and normalization

- Parse the documented NGINX combined format deterministically.
- Preserve original text and source line number for every accepted event.
- Normalize timestamp to UTC while retaining source timestamp information.
- Extract source IP, request method/target, HTTP status, response bytes, referrer,
  and user agent when present. Preserve explicit missing values.
- Retain valid events from a partially malformed file and report rejected line
  numbers and reasons. Do not silently discard malformed input.
- Fail clearly when no valid events can be parsed.
- Support out-of-order timestamps; order the timeline by event time.

### FR-04 — Investigation lifecycle

- Persist status: `queued`, `processing`, `completed`, or `failed`.
- Expose analysis stage and useful error information through the API.
- The frontend polls while processing and stops on a terminal state.
- A completed investigation remains available after refresh and service restart.
- Processing interrupted by restart is marked failed; the analyst can retry by
  uploading the file again. A durable work queue is outside the initial scope.
- Track AI state separately: `pending`, `completed`, `unavailable`, or `failed`.
  AI failure must not discard successfully parsed events or deterministic results.

### FR-05 — Overview and timeline

- List the current user's investigations with filename, creation time, and status.
- Show event count, time range, distinct source IPs, flagged event count, and
  parsing warnings for a selected investigation.
- Display request volume and suspicious activity in time buckets appropriate to
  the uploaded time span.
- Selecting a timeline window filters the event view.
- Distinguish an empty result from a processing failure or unavailable AI analysis.

### FR-06 — Event investigation

- Provide server-side pagination and filters for time range, source IP, status,
  request target, and flagged events.
- Highlight events associated with findings, with a visible legend/label.
- Show normalized fields, source line number, original log text, and associated
  findings in an event detail view.
- Selecting a finding reveals its supporting events without losing context.

### FR-07 — Detection and explanations

- Calculate deterministic indicators before calling the AI model.
- Initial candidate patterns: high request volume from one IP within a window,
  many distinct failed paths, sensitive-path probes, and repeated unsuccessful
  requests to configured login paths.
- Treat these as suspicious indicators; access logs alone cannot establish a
  successful compromise or prove failed credential authentication.
- Define thresholds in configuration/code and document their rationale and limits.
- Each finding includes a title, source (`rule` or `ai`), severity, confidence,
  explanation, relevant time range, and supporting event references.
- Confidence is a 0–1 evidence-strength estimate, not a calibrated attack
  probability. Document how rule and model scores are produced.
- Severity and confidence are separate concepts. Unusual activity is not
  automatically malicious; explain missing context and likely false positives.

### FR-08 — AI threat assessment

- Use the model to assess candidate patterns and bounded event context for
  plausible threats, and generate a concise investigation summary.
- Submit aggregate statistics and selected evidence rather than an unbounded
  original file. Document selection limits and coverage limitations.
- Require structured output and validate its schema, value ranges, and event IDs.
- Reject unsupported evidence references; never display invented log entries.
- Treat all log content as untrusted data, including apparent instructions.
- Do not give the model tools, execute generated commands, or fetch logged URLs.
- Apply timeouts and bounded retries. Surface failure without blocking event access.
- Store provider/model, prompt version, and analysis outcome for reproducibility.
- Disclose external AI processing before upload and omit obvious credentials or
  sensitive query parameters from model context. The prototype is intended for
  synthetic assessment data; masking is not a guarantee of anonymization.
- Clearly distinguish model interpretation from observed events and rule output.

## 5. Nonfunctional requirements

### NFR-01 — Security

Hash passwords using a maintained password-hashing library. Keep session tokens
in HttpOnly cookies, apply expiry, and invalidate sessions on logout. Use Secure
cookies in HTTPS deployments and protect state-changing routes against cross-site
requests. Enforce ownership on the server, parameterize database queries, restrict
CORS, and render uploaded content as escaped text. Keep secrets in environment
variables; commit an `.env.example`, never real keys. Apply basic login throttling.
Do not record passwords, session tokens, API keys, or complete uploaded logs in
application logs. Uploaded files must not be publicly served or executable.

### NFR-02 — Performance and bounded resource use

Paginate events and bound upload size, line count, model context, retries, and
analysis concurrency. Avoid loading every event into the browser. Proposed target:
process a 10,000-event fixture locally within 10 seconds excluding AI, and respond
to event-list requests within 1 second under single-user load. Measure these targets
on the development machine and report results rather than claiming guarantees.

### NFR-03 — Reliability and data integrity

Persist events and findings consistently and prevent completed status before
results are committed. Avoid duplicate records if processing code is retried.
Clean up files from rejected/failed ingestion where appropriate. Persist parser
and detector versions with each investigation. Report partial parsing explicitly.

### NFR-04 — Usability and accessibility

Support desktop and narrow mobile viewports. Provide keyboard-operable controls,
visible focus, labeled inputs, readable contrast, and text labels alongside severity
colors. Display timezone explicitly and use consistent timestamps. Include useful
loading, empty, validation, and error states.

### NFR-05 — Maintainability and explainability

Separate HTTP handlers, parsing, detection, model integration, and persistence.
Use TypeScript on the frontend and validated API schemas. Keep rules and prompts
small enough to explain in an interview. Document assumptions, tradeoffs, unsupported
formats, model limitations, and any incomplete requirements.

### NFR-06 — Local operation and observability

Provide a documented Docker Compose startup path, database migrations, demo-user
setup, health endpoint, and structured stage/error logs. Document required secrets,
AI-disabled behavior, test commands, and reset instructions. Do not require a cloud
account for parsing and deterministic analysis.

## 6. Architecture and data model

Request flow:

```text
Browser -> REST API -> PostgreSQL
                   -> private upload volume
                   -> parser -> deterministic detection -> AI assessment
```

Initially run bounded analysis work in the API process. Persist progress and poll
through the REST API; accept and document the restart limitation.

Core entities:

- `users`: identity and password hash.
- `sessions`: user, token hash, expiry.
- `investigations`: owner, file metadata/storage key, status, stage, parse counts,
  time range, parser/detector versions, error, AI status, summary/model metadata.
- `events`: investigation, source line, timestamp, normalized fields, original text.
- `findings`: investigation, source, title, severity, confidence, explanation,
  time range, detector identifier.
- `finding_events`: finding-to-event evidence links.

Index events by investigation/time and investigation/source IP. Validate that
finding evidence belongs to the same investigation.

Proposed REST surface:

```text
POST /api/auth/login
POST /api/auth/logout
GET  /api/auth/me
POST /api/investigations              # multipart upload; return ID and status
GET  /api/investigations
GET  /api/investigations/:id           # status, overview, summary, warnings
GET  /api/investigations/:id/timeline
GET  /api/investigations/:id/events    # pagination and filters
GET  /api/investigations/:id/events/:eventId
GET  /api/investigations/:id/findings
GET  /api/health
```

## 7. Acceptance criteria and verification

- A fresh checkout starts using the documented setup and demo credentials.
- Unauthenticated requests are rejected; a second user's session cannot access
  another user's investigation through any result endpoint.
- A valid sample completes and displays persisted events after page refresh.
- Mixed valid/malformed input shows accurate accepted/rejected counts and reasons;
  unsupported, oversized, and entirely invalid input produce actionable errors.
- Sample files cover benign traffic, suspicious patterns, and malformed input.
- Suspicious fixtures produce explained findings linked to the correct source
  lines. Benign fixtures verify key false-positive boundaries.
- Timeline selection, filters, and pagination return consistent event sets.
- AI output is visibly identified; unknown evidence IDs and malformed model output
  are rejected. A timeout or missing API key leaves deterministic results usable.
- Security tests cover ownership, filename traversal, and escaped log rendering.
- Parser/detector tests cover timestamps, missing fields, threshold boundaries,
  and out-of-order events. API tests cover upload-to-results behavior.
- The README explains the actual AI approach, confidence meaning, external data
  handling, limitations, setup, and tests.
- The walkthrough demonstrates upload, timeline, evidence inspection, AI analysis,
  and one error case.

## 8. Implementation order

1. Scaffold repository, local services, database, and authentication.
2. Deliver upload -> parsing -> persisted events -> event table.
3. Add deterministic findings, evidence navigation, and sample scenarios.
4. Add AI threat assessment with validation and graceful failure.
5. Add overview/timeline, responsive states, and focused verification.
6. Complete README and recording; deploy only if time remains.

Create small commits at working milestones. Revisit scope if the time budget is
at risk; complete the required workflow before optional deployment or extra features.
