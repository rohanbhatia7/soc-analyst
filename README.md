# SOC Analyst

A functional prototype for the Tenex assessment. See [spec.md](spec.md) for the
full planned workflow.

## Current milestone

Implemented: login/logout, six-table database schema, upload/storage of NGINX
combined logs, background parsing, investigation list/detail, parsing warnings,
and paginated/filterable events with original-line inspection. Session cookies
and server-side ownership checks protect uploaded data.

**Not implemented yet:** detection rules, AI assessment, findings UI, and timeline.
The schema reserves finding tables for the next milestone. Analysis currently
reports AI unavailable; it does not call an external model or generate findings.

## Run with Docker Compose

Requires Docker with Compose. From the repository root:

```sh
cp .env.example .env
docker compose up --build
```

Open http://localhost:5173. Default local demo credentials:

- Email: `analyst@example.com`
- Password: `local-demo-password`

Change demo credentials in `.env` **before first startup** if desired. Seeding is
idempotent and does not overwrite an existing user's password. The API runs the
initial Alembic migration before starting. The browser sends API requests through
the frontend proxy; the database and API are not exposed on host ports.

Download the example from the upload panel or select
`frontend/public/examples/access.log`. It contains six valid events and one
intentionally malformed line. Files must be UTF-8 `.log`/`.txt`, at most 10 MiB
and 50,000 nonblank lines. Mixed files retain valid events and show rejected-line
warnings. All-invalid logs create failed investigations with readable errors.

Data persists across `docker compose down` / `up`. To remove **all local data**:

```sh
docker compose down -v
```

If you change PostgreSQL credentials, update DATABASE_URL in `.env` accordingly.
Existing database volumes retain their original credentials until explicitly reset.

## Run without Docker

Requires Node 22.12+ and Python 3.13+; use an existing PostgreSQL database:

```sh
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.lock
cd backend
export DATABASE_URL='postgresql+psycopg://USER:PASSWORD@localhost:5432/DATABASE'
export UPLOAD_DIR='./uploads'
export APP_ORIGIN='http://localhost:5173'
../.venv/bin/alembic upgrade head
../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In another terminal from the repository root:

```sh
cd frontend
npm ci
API_PROXY_TARGET=http://127.0.0.1:8000 npm run dev
```

The backend reads environment variables directly; it does not automatically load
`.env` outside Compose. To try the prototype without PostgreSQL, set
`DATABASE_URL=sqlite:////absolute/path/to/soc-local.db` before migration and startup.
SQLite is a local test fallback; PostgreSQL remains the Compose database.

## Verification

From the repository root:

```sh
cd backend
../.venv/bin/python -m pytest -q
cd ../frontend
npm ci
npm run build
```

Tests create and migrate a disposable SQLite database by default and cover parser
normalization, mixed/malformed input, upload limits, filters/pagination, session
expiry/logout, ownership, and safe storage filenames. They do not need running
services. If you have set `TEST_DATABASE_URL` in your shell, unset it to use SQLite.

To verify PostgreSQL with the Compose stack running, run this from the repository
root:

```sh
docker compose run --rm --no-deps \
  -v "$PWD/backend:/app:ro" \
  -v "$PWD/frontend/public/examples:/frontend/public/examples:ro" \
  api python tests/run_postgres.py
```

The test container reaches `db` on the Compose network using the configured
credentials. The runner creates a separate, temporary test database and drops it
when the suite finishes. Your demo database and uploads stay intact. The Compose
PostgreSQL port is private, so `localhost:5432` on your Mac does not reach it.

For a separate PostgreSQL installation, you can instead set `TEST_DATABASE_URL`
to the real connection URL of a dedicated empty test database and run pytest
from `backend`. The fixtures delete application rows in the target database.

Python direct dependency ranges are in requirements.txt and requirements.lock
records the verified environment.

## API and implementation notes

Implemented endpoints: `/api/auth/login`, `/api/auth/logout`, `/api/auth/me`,
`/api/investigations` (GET/POST), `/api/investigations/{id}`,
`/api/investigations/{id}/events`, and the nested event detail route. No health or
parse-errors endpoint. Parse warnings are included in investigation detail.

For curl POST requests, supply `Origin: http://localhost:5173` and use a cookie jar.
API timestamps are UTC; timeline filters use inclusive `from`, exclusive `to`.
Session lifetime is eight hours. Passwords use Argon2id; session tokens are stored
as hashes. Set COOKIE_SECURE=true for HTTPS hosting.

Background work runs in the API process with a separate database session. On
restart, interrupted investigations are marked failed; retry by uploading again.
There is no durable job queue, rate limiter, or automatic retry. Completed results
are persisted. Keep the backend to one process for this prototype.
