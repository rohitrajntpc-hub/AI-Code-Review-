# AI Code Reviewer & Bug-Fixing Assistant

AI Code Reviewer scans a Python, JavaScript, Java, C, or C++ source file without
executing it. Each review brings together findings, source locations, severity,
and analyzer coverage, so you can trace an alert back to the tool and code that
produced it. Optional OpenAI or Gemini integration adds explanations, proposed
fixes, and unit test drafts.

[Quick start](#quick-start-with-docker) · [How reviews work](#how-reviews-work) · [Validation](#validation) · [Deploy](#public-deployment)

## How reviews work

```mermaid
flowchart LR
    UI["Web editor or file upload"] --> API["FastAPI review service"]
    API --> Worker["Isolated static analysis worker"]
    API -. optional .-> AI["OpenAI or Gemini"]
    Worker --> API
    AI -. suggestions .-> API
    API --> DB[("PostgreSQL review history")]
    API --> Report["Review dashboard and report exports"]
```

Try the [Python sample](samples/python/review.py) to see the workflow end to end.
Open a finding to inspect its source line and evidence, then check the analyzer
status to see which tools completed. Download the same review as Markdown for
sharing, PDF for a report, or JSON for programmatic use.

## Tech stack and language support

| Layer | Stack |
| --- | --- |
| Frontend | React, TypeScript, Vite, Tailwind CSS, and CodeMirror |
| API and data | FastAPI, SQLAlchemy, Alembic, and PostgreSQL |
| Deployment | Docker Compose, Nginx, and an isolated Linux analysis worker |

| Language | Static analysis tools |
| --- | --- |
| Python | Ruff, Bandit, and custom data-flow rules |
| JavaScript | ESLint and custom security rules |
| Java | PMD and custom security rules |
| C and C++ | Cppcheck and language-specific security rules |

## Quick start with Docker

Start in the root of your checkout, where `docker-compose.yml` is located. Docker
Compose starts PostgreSQL and the analysis worker alongside the web app. Static
reviews run with `LLM_PROVIDER=disabled`, the default setting.

### Windows with Docker Desktop

| Prerequisite | PowerShell check |
| --- | --- |
| Git for Windows | `git --version` |
| Docker Desktop with WSL 2 and current Compose | `wsl --status`, `wsl --list --verbose`, `docker version`, `docker compose version` |

If PowerShell blocks local scripts, run `Set-ExecutionPolicy -Scope Process Bypass`
in that session. Install Docker Desktop and start it before following the Docker
instructions.

```powershell
.\scripts\dev-start.ps1
```

The start script generates a local, ignored `.env` with random database and JWT
secrets, builds the images, waits for health checks, and opens the browser.

### Linux with Docker Engine and Compose

On a fresh checkout, copy `.env.example` to `.env`. Generate two separate random
values using `openssl rand -hex 32` and set `POSTGRES_PASSWORD` and
`JWT_SECRET_KEY` in `.env`. Keep the real `.env` private and commit `.env.example`
with placeholders.

```sh
docker compose up --build -d --wait
curl --fail http://localhost:8080/ready
```

Open [http://localhost:8080](http://localhost:8080). Register using an email and a
password of at least 12 characters, open **New review**, and submit
[`samples/python/review.py`](samples/python/review.py). Open the completed review
to see the findings, tool coverage, and report downloads.

Use `docker compose ps` to check the services and `docker compose down` to stop
them. PostgreSQL data persists in the Compose volume.
[Local API reference](http://localhost:8080/api/docs)

## Optional AI features

In the ignored `.env`, set `LLM_PROVIDER` to `openai` or `gemini`, enter a
structured-output-capable model ID available to your provider account as
`LLM_MODEL`, and set only the corresponding API key. Then run:

```powershell
docker compose up --detach backend
```

Re-submit a source file. The review shows provider coverage, explanations,
performance observations, suggested fixes, and generated test text when the
provider returns them. Source is sent to the selected provider only when AI is
enabled. Verify suggestions before using them. [OpenAI structured outputs](https://developers.openai.com/api/docs/guides/structured-outputs) · [Gemini structured outputs](https://ai.google.dev/gemini-api/docs/structured-output)

## Native development without Docker

Install Python and a Node.js version accepted by `frontend/package.json`.
The project Docker images and CI use Python 3.13.

For a local preview, SQLite needs no separate database installation. To develop
against PostgreSQL, create a local database and user via your PostgreSQL
administrator, set `DATABASE_URL` to its SQLAlchemy URL, and skip the SQLite
environment line below. Source checks require the isolated Linux worker. A
plain Windows backend displays unavailable static tools and can use a configured
AI provider independently.

In PowerShell window 1:

```powershell
.\scripts\dev-start.ps1 -PrepareOnly
Set-Location -LiteralPath '.\backend'
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
$env:DATABASE_URL = 'sqlite:///./reviewer-local.db'
$env:COOKIE_SECURE = 'false'
$env:CORS_ORIGINS = 'http://localhost:5173'
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000 --no-access-log
```

From the repository root in PowerShell window 2:

```powershell
Set-Location -LiteralPath '.\frontend'
npm.cmd ci
npm.cmd run dev
```

Open [http://localhost:5173](http://localhost:5173). For an activated Python
environment, run `.\.venv\Scripts\Activate.ps1` from `backend`. Optional
tool installations for developer-owned files include
`winget install --id EclipseAdoptium.Temurin.17.JDK --exact`,
`winget install --id Cppcheck.Cppcheck --exact`, and
`npm.cmd ci --prefix .\backend\analyzer-config`. The shipped analyzer setup
uses pinned PMD, ESLint, Ruff, Bandit, and cppcheck from the Docker image.

## Test, migrate, and back up

From the root, once local dependencies are installed:

```powershell
.\scripts\run-tests.ps1
.\scripts\smoke.ps1 -ExpectAnalyzers
.\scripts\db-migrate.ps1
.\scripts\backup-db.ps1
```

Use `.\scripts\db-migrate.ps1 -Local` for the local venv and database settings.
The smoke test expects a running Docker stack.
The test script runs Ruff, pytest with line coverage, Vitest with coverage, and
the production build. API tests use disposable SQLite files by default.
`TEST_DATABASE_URL` lets the suite use disposable schemas in a PostgreSQL test
database. CI also migrates PostgreSQL, runs five-language accuracy benchmarks,
and runs one Docker smoke review for each language.

## Configuration

| Environment variable | Use |
| --- | --- |
| `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD` | PostgreSQL database, user, and secret |
| `POSTGRES_HOST` or `DATABASE_URL` | Local API database address or complete SQLAlchemy URL |
| `JWT_SECRET_KEY` | Random secret of at least 32 bytes |
| `ACCESS_MINUTES`, `REFRESH_DAYS` | Local API session lifetimes, default 15 minutes and 7 days |
| `WEB_PORT`, `COOKIE_SECURE`, `CORS_ORIGINS` | Host binding, HTTPS cookie flag, and trusted origins |
| `LLM_PROVIDER`, `LLM_MODEL` | Disabled, OpenAI, or Gemini and the selected model |
| `AI_BUDGET_SECONDS` | Shared time budget across AI chunks and retries. Default 120 seconds |
| `OPENAI_API_KEY`, `GEMINI_API_KEY` | Provider credentials used by the API only |
| `MAX_UPLOAD_BYTES` | Default 200,000. Range 1,024 to 1,000,000 |
| `ANALYZER_URL`, `ANALYZER_TIMEOUT` | Internal worker URL and request timeout |
| `REVIEW_CONCURRENCY` | API process analysis slots. Default 2 |
| `EDGE_SUBNET`, `FRONTEND_PROXY_IP` | Compose edge subnet and the trusted nginx proxy IP |

## Public deployment

Run Compose on a Linux host behind an HTTPS reverse proxy. Keep the Compose web
port bound to loopback, set `COOKIE_SECURE=true`, and use the exact public HTTPS
origin in `CORS_ORIGINS`. Provide database and JWT secrets through the host's
environment or private `.env`. Follow the deployment guide for readiness checks,
proxy settings, database backups, and restores. [Deployment guide](docs/deployment.md)

## How the project fits together

- [Architecture, repository layout, and scoring](docs/architecture.md)
- [Database ERD](docs/erd.md)
- [API contract and UI traceability](docs/api-contract.md)
- [Threat model](docs/threat-model.md)
- [Deployment and troubleshooting](docs/deployment.md)
- [Verification by phase](docs/verification.md)
- [Code audit and performance changes](docs/audit.md)
- [Security review, scoring v2, and validation](docs/security-review-upgrade.md)
- [Multi-language security validation and scoring v3](docs/multilanguage-validation.md)
- [Three-report accuracy validation and exact comparison](docs/security-accuracy-validation.md)
- [Five-language benchmark results and limitations](docs/five-language-validation.md)
- [Round 5 reproducible case runner and reports](docs/round5-validation.md)
- [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

## Validation

The latest full Docker worker benchmark ran on **29 labelled files** across the
five supported languages. It classified **26 of 29 files correctly (89.7%)**.
At finding level, it matched **14 ground-truth issues**, had **8 unmatched
findings** (including advisories and overlapping alerts), and missed **0** of the
labelled issues. That yielded **63.6% precision** and **77.8% F1** on this sample.
The sample measures behavior on selected fixtures. Accuracy on real-world
repositories remains unmeasured. [Benchmark method and runner](docs/round5-validation.md)

## Review scope and limitations

- V1 runs one API worker. After a restart, unfinished jobs become failed and
  can be resubmitted. Production multi-worker use needs a durable job queue
  and distributed throttling.
- Native Windows development uses the API and UI. Static analysis needs the
  isolated Linux worker. Live AI verification requires a configured provider
  key and model entitlement.
- Review score is a heuristic based on observed findings. Separate AI chunks
  can miss cross-chunk relationships. Fix checks compare static diagnostics and
  provide no runtime assurance. PDF rendering uses a limited built-in font.
- Single-file review is the supported scope. Multi-file analysis, teams,
  social login, generated-test execution, and billing are outside v1.

Use tool coverage and evidence when interpreting results, especially when a tool
is unavailable or returns an incomplete scan. An empty findings list provides no
assurance that a file is secure.

## License

Released under the [MIT License](LICENSE).
