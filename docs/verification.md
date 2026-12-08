# Verification by phase

Run these commands from `D:\ai-code-reviewer` unless the step changes folders.
The complete file inventory is [repo-tree.txt](repo-tree.txt). Application
phases build on the Windows bootstrap and use the same repository.

## Local verification

The backend suite passed 24 tests with approximately 82% application line
coverage. It ran against SQLite and a disposable PostgreSQL 18 instance.
Alembic applied the migration and found no model/schema differences. The
frontend suite passed three workflow tests with approximately 68% line
coverage under Vitest 5, and the TypeScript production build succeeded.

Chrome exercised registration, source upload, review completion, PDF/JSON
downloads, session refresh, history filtering, deletion, theme, and sign-out.
An HTTP smoke test completed all four language submissions in the Windows
preview. The provider unit tests covered the two request/response contracts,
output repair, and the AI processing budget. Live provider calls require an
eligible API key and model.

In an isolated Docker Desktop stack, all services reached readiness. The
Compose smoke test completed Python, Java, JavaScript, and C++ reviews and
checked findings and JSON reports against Ruff, Bandit, PMD, ESLint, and
cppcheck. Chrome passed registration, upload, review, PDF/JSON downloads,
session reload, history search, deletion, theme, and sign-out through Nginx.
The PowerShell migration script passed the schema check. The backup script
produced a PostgreSQL archive that restored into a fresh test database.

## Phase checks

| Phase | Files and acceptance checks |
| --- | --- |
| 0. Workspace | `scripts/setup-structure.ps1`, root config, and empty-folder markers. Rerun `.\scripts\setup-structure.ps1`, then inspect `git rev-parse --show-toplevel` and `git check-ignore .env`. |
| 1. Architecture | `docs/architecture.md`, `erd.md`, `api-contract.md`, `findings.schema.json`, and `threat-model.md`. Verify diagrams, schema, scoring, and endpoint coverage. |
| 2. Database | `backend/app/models/db.py` and `backend/alembic/`. Run `.\scripts\db-migrate.ps1` and `docker compose exec -T backend alembic check` with the stack up. |
| 3. Backend | `backend/app/api/`, `core/`, and `main.py`. Register two accounts and confirm they cannot see each other's reviews or downloads. Submit valid and invalid uploads. |
| 4. Analysis and AI | `backend/app/analyzers/`, `llm/`, `services/`, and `analyzer-config/`. Run `.\scripts\smoke.ps1 -ExpectAnalyzers`. With AI enabled, inspect provenance, explanations, a fix rescan, AI coverage, and test drafts. |
| 5. Reports | `backend/app/reports/` and report routes. Download Markdown, PDF, and JSON for a completed review and compare review identifiers and summaries. |
| 6. UI | `frontend/src/` and build configuration. Use keyboard navigation, both themes, review and upload forms, history filters, account page, and the review deletion confirmation. |
| 7. Tests | `backend/app/tests/`, `frontend/src/tests/`, and `samples/`. Run `.\scripts\run-tests.ps1`. Read the coverage reports and failing assertions if any. |
| 8. Deployment | Dockerfiles, nginx, Compose, CI, migration and backup scripts, and `docs/deployment.md`. Run `.\scripts\dev-start.ps1 -NoBrowser`, inspect health, and test restoring a backup into a fresh database. |
| 9. Handoff | README, contributing, license, and security policy. Use the private-repository commands in [CONTRIBUTING.md](../CONTRIBUTING.md) after reviewing the Git status. |

## Acceptance checklist

- [ ] Compose builds on the target machine and readiness returns HTTP 200.
- [ ] One account cannot list, read, export, or delete a second account’s review.
- [ ] Python, Java, JavaScript, and C++ produce completed tool-backed results
  when the analyzer image is enabled.
- [ ] Live OpenAI and Gemini calls produce validated results with valid line
  ranges when tested independently with eligible credentials.
- [ ] Findings show their source. A suggested fix displays the before/after
  diff and any static rescan result. Tests are displayed or downloaded as text.
- [ ] History filters update results, dashboard totals match history, and all
  three report formats download for the review owner.
- [ ] Script, migration, integration tests, frontend build, and GitHub CI pass.
- [ ] Staged files exclude local environment secrets, backups, and dev databases.
