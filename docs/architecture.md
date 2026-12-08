# Architecture

```mermaid
flowchart LR
    U[Browser] --> W[Nginx and React]
    W --> A[FastAPI]
    A --> D[(PostgreSQL)]
    A --> Q[Bounded in-process queue]
    Q --> S[Linux analyzer container]
    Q --> P[OpenAI or Gemini API]
    Q --> D
    D --> A
    A --> R[Markdown PDF and JSON]
```

The browser sends requests to the same origin. FastAPI validates the source,
applies quotas, and commits the queued record. A response background task hands
the review ID to a bounded thread pool. Each worker uses independent database
sessions, keeps external I/O outside a transaction, and writes results only if
the review still exists. The browser polls the authorized status endpoint and
fetches the full review when it finishes or the user opens the source panel.
History selects review metadata. Dashboard severity totals are aggregated in
the database, and the trend uses UTC calendar days.

## Repository layout

```text
backend/
  app/                 API, settings, models, schemas, analysis, AI, reports, tests
  alembic/             DB migrations
  analyzer-config/     Trusted static analysis rules and lockfile
frontend/
  src/                 Routes, components, hooks, API client, and tests
docker/                Reserved extension points for proxy and database config
docs/                  Architecture, ERD, API, deployment, and testing procedures
scripts/               PowerShell setup, startup, migrations, backups, and checks
samples/               Four source samples and AI response test fixture
.github/workflows/     CI build and smoke workflows
```

## Design decisions

| Decision | Trade-off |
| --- | --- |
| PostgreSQL and Alembic | One migration path for production and CI. SQLite supports lightweight Windows development. |
| BackgroundTasks and a bounded executor | Simple single-worker operation. Lost in-flight work is reported on restart. |
| Separate Linux analyzer worker | Limits access to secrets and host files. Adds one container and a network hop. |
| Structured provider responses and local schema validation | Stronger output contract with bounded retries. Model and provider behavior can still vary. |
| Refresh JWT in an HttpOnly cookie and access JWT in memory | Reduces token exposure in browser storage. Access JWT remains usable until expiry if previously copied. |
| Analyzer and AI output in one shape | The same filters, reports, and scoring work across sources. Per-finding provenance and coverage stay visible. |
| Native PDF generation | Avoids HTML rendering on the server. Some Unicode glyphs may not render in the built-in font. |

Move to Celery or RQ by replacing `ReviewJobs.submit` with publishing a review ID
to a durable queue. Keep the status transition conditional and make the worker
idempotent. An outbox or equivalent transactional publication strategy prevents
committed jobs from going unscheduled. Use leases and a shared rate limiter
before operating multiple API processes. [FastAPI background tasks](https://fastapi.tiangolo.com/tutorial/background-tasks/)

## Findings and AI processing

The canonical JSON Schema is generated from `app.schemas.review.Finding`.
Run this from `backend` after installing requirements:

```powershell
.\.venv\Scripts\python.exe -c 'import json; from app.schemas.review import Finding; print(json.dumps(Finding.model_json_schema(), indent=2))'
```

The AI receives a fixed defensive review instruction and a JSON-encoded,
delimited source chunk with an absolute first-line number. The provider gets
no project secrets, database credentials, execution tools, or other users’
data. The app sends up to 12 chunks of up to 12,000 UTF-8 bytes, each with
a 5,000-token output cap. Calls share an HTTP connection pool and a configurable
processing budget. Overlong lines and discarded out-of-range findings are
reported as incomplete coverage. Each response has a byte bound, transport
timeouts, retry limits, and at most one schema-repair attempt. The server
prefers matching static findings over overlapping AI duplicates and preserves
an attached AI fix.

Fix verification checks an exact range replacement, rescans up to three patches
in the isolated worker, and compares diagnostics near the edited range. It
adjusts later line positions for inserted or removed lines and counts new
diagnostics. An AI-only finding with no matching baseline is inconclusive.
Generated tests are plain source text.

## Quality score

Scoring v2 starts each assessed category at 100, subtracts its deduplicated
severity deductions, and clamps the result to zero. The final score is the
rounded arithmetic mean of assessed categories. Completed engines establish
their tool-specific coverage. A completed AI review covers all five categories.
Partial AI coverage contributes the categories supported by observed findings.

| Severity | Deduction |
| --- | ---: |
| Critical | 24 |
| High | 12 |
| Medium | 6 |
| Low | 2 |
| Info | 0 |

Categories are correctness bugs, security, performance, style, and maintainability.
The result records raw deductions and unassessed categories. A category with
100 or more points of deductions has a score of zero. Informational findings
leave the score unchanged. A low finding can reduce a subscore while the
rounded overall score stays the same. Reports without assessment evidence have
an unavailable overall score. Saved v1 reviews retain their original scores.

The Python worker also traces selected input sources through local statements
to recognized sinks. It validates Python syntax in the isolated subprocess
and produces source, assignment, and sink line numbers. A trace describes
what the scanner observed in the source. It does not establish runtime
reachability, deployment configuration, or exploitability. See
[security review upgrade](security-review-upgrade.md) for the coverage matrix.
