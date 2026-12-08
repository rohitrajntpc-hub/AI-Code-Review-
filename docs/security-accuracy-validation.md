# Security accuracy validation

## Original report replay

The isolated Docker worker analyzed the exact stored source for each attached report with AI disabled. The regenerated PDFs matched the JSON scores, deductions, and coverage state. The submitted programs were treated as source text throughout.

| Language | Overall before → after | Security before → after | Raw security deductions before → after | Security findings before → after |
| --- | ---: | ---: | ---: | ---: |
| Python | 79 → 79 | 0 → 0 | 114 → 160 | 14 → 19 |
| C++ | 77 → 77 | 0 → 0 | 102 → 120 | 10 → 12 |
| Java | 50 → 50 | 0 → 0 | 108 → 126 | 12 → 14 |

The deduction table is 24 critical, 12 high, 6 medium, 2 low, and 0 informational. Unique findings deduct points from their own category. Subscores use a floor of zero. The previous PDFs reached that floor because Python deducted 114 points, C++ 102, and Java 108. Java's old overall score of 50 was the average of Security at 0 and Maintainability at 100. Bug, Performance, and Style were unassessed and excluded from the average.

The new reports show the number of graded categories and distinguish a completed scan with findings, a completed scan with no findings, and unavailable or incomplete analysis. A completed scan with no security findings leaves security ungraded. An incomplete scan can still report the deductions supported by the evidence it collected, with the score marked provisional.

- Python reported 0 traced, 13 potential, 6 pattern. It merged 6 duplicate findings across the review.
- C++ reported 0 traced, 10 potential, 2 pattern. It merged 0 duplicate findings across the review.
- Java reported 0 traced, 12 potential, 2 pattern. It merged 0 duplicate findings across the review.

## Detection changes

- Python reports the unguarded balance subtraction, nested repetition in the supplied regex, presence-only reset token check, hardcoded credentials and credential output. Tests cover stdout, stderr, warnings, formatted logging, file writes, and supported HTTP response helpers.
- C++ reports both hardcoded macros and stream output. The parameter-dependent array index remains potential. Constant out-of-bounds accesses can include the array declaration and access as local evidence. Cppcheck reports use after free and double free with its original identifiers. The submitted helpers have no direct call path from `main` in the analyzed file.
- Java detects the API secret declaration and output. Separate fixtures verify a dynamic URL reaching an outbound connection, a non-null token gate and a role-string comparison. The original Java submission contains no outbound URL or authentication endpoint. The new checks report potential findings where trust depends on runtime context.
- Bandit and the Python local scanner merge known overlaps by location and evidence, retaining corroborating rule identifiers. Excerpts are bounded and credential literals are redacted or omitted.
- Reports show configured engine groups, dispatched custom check groups, emitted diagnostic rule identifiers, and unsupported checks. Ruff, Bandit, Cppcheck, PMD and ESLint do not expose complete per-rule execution traces through these adapters.

## Tests executed

- Backend pytest passed **68 tests**. This includes the reproducible static corpus, severity and score-floor tests, duplicate handling, scoring scope, source locations, and C++ bounds and direct-call tests.
- The corpus passed **62,400 labeled variants**, covering **58,800 distinct source texts** with **256 repeat checks** across **26 rule families**. It included 31,200 risky and 31,200 clean variants. Python contributed 24,000, C++ 14,400, and Java 24,000. These cases called the custom scanners in-process.
- The Docker run exercised all configured analyzers through the application. It covered Python, C/C++, Java and JavaScript smoke reviews, the three exact submissions, three clean controls, malformed Java, Java URL and identity checks, analyzer isolation, browser routes, PostgreSQL migrations, and a disposable backup restore.
- Frontend Vitest passed 4 tests and the production build succeeded. The registration test timed out during the initial concurrent run and passed on rerun. The backend emitted one existing Starlette test-client deprecation warning.

From the project root, reproduce the direct static corpus with `cd backend`, install `requirements-dev.txt`, then run `python -m app.tests.security_corpus` or `python -m pytest -q`. From the root, Docker smoke uses `./scripts/dev-start.ps1 -NoBrowser` followed by `./scripts/smoke.ps1 -ExpectAnalyzers` against localhost.

## Remaining limits

- The sample corpus varies supported source shapes. It does not estimate precision or recall on arbitrary production repositories.
- Custom scanners analyze one file at a time. C++ direct-call reachability has limited support for namespaces, overloads, macros, dynamic dispatch, function pointers, and external callers.
- Python path analysis does not resolve arbitrary output wrappers, runtime logging handlers, or every regex syntax and complexity class. Payment and reset checks recognize selected patterns.
- Java checks cannot verify framework access policy, account binding, token expiry, DNS resolution, redirect behavior, or network egress enforcement. Credential detection uses names and literal patterns, without verifying whether a secret is active.
- External tools and source-size limits constrain coverage. Reviewers should use the evidence and scope shown for each finding.

## Source reports

- Python `review-7c9968a3-2244-4655-91c7-d9b2853a93f9.pdf`
- C++ `review-52e02ec1-426d-4111-a032-c0f1e8e5cd00.pdf`
- Java `review-be28116d-a181-41cc-ad07-2fe1f98a72d5.pdf`
