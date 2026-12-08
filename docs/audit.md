# Code audit and performance improvements

The 8 December 2026 audit compared the complete project file inventory and
reviewed the API, database, worker, browser, dependencies, and deployment
scripts. Local environment secrets were excluded from the review and package.

| Area | Change and effect |
| --- | --- |
| Review polling | The browser polls an owner-scoped metadata endpoint and retrieves the complete review after completion or on demand. The status payload excludes the source and result JSON. |
| History and deletion | History queries select summary columns. Deletion applies the owner check and deletes in one SQL statement. |
| Dashboard | SQL performs severity totals in a single aggregate query. UTC bucketing consistently covers the current day and the preceding 29 calendar days. |
| AI reviews | Each review shares a provider HTTP client and a configurable time budget across chunks and retries. The review records when findings were omitted for invalid line ranges. |
| Fix validation | The rescan checks the original diagnostic near the edited lines. Other occurrences of the same rule can no longer make a fix appear resolved through a lower global count. |
| Static analysis | The API caps worker response size. Ruff syntax errors receive the bug category and medium severity. PMD has its own CPU and wall-clock allowance for JVM startup, and worker failures log the tool and reason. |
| Docker builds | Analyzer application files are copied after tool installation, allowing Docker to cache the tool layer between application edits. |
| Dependencies | React Router, Vitest, and coverage packages were updated for npm advisories. The frontend and analyzer npm audits and the Python requirements scan reported zero known advisories for the checked versions. |

The new regressions cover SQL projections and owner isolation, dashboard
aggregation, AI time limits, occurrence-specific fix verification, and browser
polling. See [verification](verification.md) for the checks that ran.

The status request adds a small lookup when opening a completed review. In
return, queued reviews no longer transfer the source at each polling interval.
Dashboard queries still scan the owner’s reviews, with aggregation on the
database server. A shared AI budget gives large submissions a predictable
cutoff and exposes partial coverage in the result.

## Verification results

All 24 backend tests and three frontend workflow tests passed. Docker Compose
completed real analysis for Python, Java, JavaScript, and C++. The Chrome
workflow passed through the Docker reverse proxy, and a PostgreSQL backup
restored successfully into an empty database. Coverage was approximately 82%
for the backend and 68% for the frontend.

AI provider contracts were tested with simulated responses. Live OpenAI or
Gemini calls and deployment to a public host still require verification in
the target environment.
