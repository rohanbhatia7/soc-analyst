# SOC Analyst

A Tenex assessment prototype for investigating NGINX access logs. Upload a log
to browse an activity timeline and inspect rule findings. An optional local AI model can add
a summary and evidence-linked findings. See [spec.md](spec.md) for the full design.

## Quick start

Open Docker Desktop, then run this from the repository root:

```sh
./start.sh
```

The script starts the app, PostgreSQL, and Ollama. The first run downloads
several gigabytes, including the local AI model. Wait for the ready message.

1. Open [http://localhost:5173](http://localhost:5173).
2. Select **Create an account**, enter an email and password, and sign in automatically.
3. Download **Sample with a finding** from the upload panel and upload it.
   Check **Run local AI assessment** if you want an AI summary for that file.
   Every upload runs the detection rules. Downloading a sample only saves the file.
4. Select a bar on the **Activity timeline** to filter the events by time.
   Click **View evidence** on a finding to see its supporting events, or select an
   event timestamp to read the original log line.

Use `docker compose --profile ai down` to stop the app. Your investigations and
downloaded model are kept. Run `./start.sh` to start it again.

## Anomaly detection

Rules use fixed 60-second UTC windows. Path matching is case-sensitive and
ignores query strings.

| Finding | Trigger | Confidence |
| --- | --- | --- |
| High request volume | At least 100 requests from one IP in a window | 70% |
| Possible path scanning | At least 20 distinct paths returning 404 from one IP in a window | 80% |
| Sensitive path probe | One or more requests to a monitored sensitive path from one IP in a window | 80% |
| Repeated authentication rejections | At least 5 HTTP 401 responses at the same login path from one IP in a window | 80% |
| Repeated rate limiting | At least 10 HTTP 429 responses from one IP in a window | 80% |
| Server error spike | At least 5 HTTP 5xx responses on one path across at least 3 source IPs in a window | 80% |

Scores are fixed heuristics for the strength of each signal. A burst is less
specific because ordinary traffic can spike. Distinct 404s and sensitive paths
provide more specific evidence of probing. The scores do not estimate the
probability of compromise. Fixed windows can split activity across a boundary,
and shared IP addresses can combine traffic from multiple clients.

Download **Sample with three findings** from the upload form to see
authentication rejections, rate limiting, and a server error spike in one
investigation. The sample has 25 events, 20 of which support findings. The
login paths monitored by the rule are `/login` and `/api/login`.
Use authentication or service logs to investigate the cause of 401s and 5xxs.

## How AI assessment works

Ollama runs in Compose with cloud features disabled and no published port.
The model receives aggregate counts, up to 50 rule summaries, and at most 200
normalized events, capped at 64 KiB. Rule-linked events are sampled first. The
payload uses client labels in place of IP addresses and omits raw lines, query
strings, and user agents.

The app validates the structured response and checks that cited events were
included in the sample. An unavailable model, a failed response, or a 60-second
timeout leaves rule findings available. The investigation view labels AI
interpretations. Check model claims against the linked events and computed counts.

## Evaluate AI output

With the app running, evaluate the same local model as a judge against 16
labeled claims about the bundled synthetic logs:

```sh
docker compose run --rm --no-deps \
  -v "$PWD/backend:/app:ro" \
  -v "$PWD/frontend/public/examples:/frontend/public/examples:ro" \
  api python -m evals.judge_claims
```

The runner compares citation validation with the judge and with both checks
together. It reports how often unsupported claims pass and how often supported
claims are rejected. Add `--generate` to also print fresh app assessments for
manual review. The judge runs as a separate local command and only reads the
bundled examples. Uploads use the assessment model directly. The benchmark keeps
its original 30-second budget so results remain comparable.
See [the baseline results](backend/evals/RESULTS.md) for what the judge missed.

To compare the two models on the separate comparison set, download the 4B
model and run both models on the same cases:

```sh
docker compose exec -T ollama ollama pull qwen3.5:4b-q4_K_M
for model in qwen3:1.7b qwen3.5:4b-q4_K_M; do
  docker compose run --rm --no-deps \
    -v "$PWD/backend:/app:ro" \
    api python -m evals.judge_claims --comparison --generate --model "$model"
done
```

## Run the tests

With the app running, run this from the repository root:

```sh
docker compose run --rm --no-deps \
  -v "$PWD/backend:/app:ro" \
  -v "$PWD/frontend/public/examples:/frontend/public/examples:ro" \
  api python tests/run_postgres.py
```

The test runner creates and removes a separate database. Your investigations
remain in the demo database.

## API and implementation notes

Implemented endpoints: `/api/auth/register`, `/api/auth/login`, `/api/auth/logout`, `/api/auth/me`,
`/api/investigations` (GET/POST), `/api/investigations/{id}`,
`/api/investigations/{id}/events`, the nested event detail route, and
`/api/investigations/{id}/findings`, and `/api/investigations/{id}/timeline`. No health or
parse-errors endpoint. Parse warnings are included in investigation detail.

For curl POST requests, supply `Origin: http://localhost:5173` and use a cookie jar.
API timestamps are UTC; timeline filters use inclusive `from`, exclusive `to`.
Session lifetime is eight hours. Passwords use Argon2id; session tokens are stored
as hashes. Set COOKIE_SECURE=true for HTTPS hosting.

Background work runs in the API process with a separate database session. On
restart, interrupted investigations are marked failed; retry by uploading again.
There is no durable job queue, rate limiter, or automatic retry. Completed results
are persisted. Keep the backend to one process for this prototype.
