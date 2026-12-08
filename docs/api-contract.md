# API and interface traceability

The API reference is generated at `/api/docs` and `/api/openapi.json`. Protected
endpoints take an access JWT in the Authorization header. Authentication POST
requests use `X-Review-Client: 1` and an allowed browser origin. Uploads use
multipart form data with `language`, `file`, and optional `title`.

| Method and path | Input | Success | Interface |
| --- | --- | --- | --- |
| POST /api/auth/register | JSON email, password | 201, access JWT and refresh cookie | Create account |
| POST /api/auth/login | JSON email, password | 200, access JWT and refresh cookie | Sign in |
| POST /api/auth/refresh | Refresh cookie | 200, rotated session | Reload and automatic refresh |
| POST /api/auth/logout | Refresh cookie | 204 | Sign out |
| GET /api/auth/me | Bearer JWT | 200, email and join date | Settings / Account |
| POST /api/reviews | JSON language, code, optional title | 202, queued summary | New review / paste |
| POST /api/reviews/upload | Multipart source | 202, queued summary | New review / upload |
| GET /api/reviews | q, language, severity, start, end, limit, offset | 200, summary page | History and recent reviews |
| GET /api/reviews/{id}/status | Review UUID | 200, review metadata and state | Lightweight review polling |
| GET /api/reviews/{id} | Review UUID | 200, state, source, and optional result | Completed review and source view |
| DELETE /api/reviews/{id} | Review UUID | 204 | Confirmed deletion |
| GET /api/reviews/{id}/reports/{kind} | md, pdf, or json | 200, attachment | Download reports |
| GET /api/dashboard | Bearer JWT | 200, aggregate counts and UTC trend | Dashboard |
| GET /health | — | 200 | API liveness |
| GET /ready | — | 200 with a migrated, reachable DB | Readiness and startup |

Review result tabs read the detail response. Theme changes use browser storage.
Test downloads build a local attachment from the reviewed result.

New reviews carry `result.scoring.version = 3`, category-level raw penalties,
assessed and unassessed categories, and the total category count. Score status
can be `assessed`, `scoped` to the categories graded, or `provisional` due to
incomplete or unavailable security coverage. AI coverage distinguishes
disabled, missing configuration, failed, no usable chunks, partial, and complete.
Security findings can contain a CWE, an OWASP 2021 category, and evidence labeled
`traced`, `potential`, or `pattern`. C++ findings can also describe direct-call
reachability from the visible `main`.
Authenticated review detail remains the source view. Downloadable JSON omits
the full submitted file and shares the score and finding data used by the PDF.

`result.security_coverage` reports one of `complete_with_findings`,
`complete_no_findings`, `incomplete`, or `unavailable`. Each engine row names
its configured rule group and execution state. Custom engines report dispatched
check groups in `checks_run`. Completed engines report observed `diagnostic_rules`.
`unsupported_checks` lists known gaps. Complete means the configured
security engines completed. A security score is omitted when there is no
deduction evidence. The API distinguishes `c`, `cpp`, `python`, `java`, and `javascript`.
An old client sending `.c` with `language=cpp` is routed to C. Existing saved reviews
retain their original metadata.

`POST /reviews/upload` can omit `language` for an unambiguous file extension.
Its optional `project_context` multipart field is a JSON object whose keys are
build filenames and whose values are their text. CMake or Makefile hints can
resolve an ambiguous `.h` when they identify a single language. JavaScript
honors `package.json` module type and an applicable JSX hint in `tsconfig.json`
for `.js` uploads while retaining the displayed filename. Maven/Gradle or
package metadata can help route extensionless source. The service neither runs
build metadata nor resolves project dependencies or neighboring source files.

Errors use a JSON `detail` message. A request ID is available as `X-Request-ID`.
Common status codes are 401 for authentication, 403 for origin checks, 404 for
missing or inaccessible records, 409 for duplicate accounts or pending reports,
413 for excessive request size, 422 for invalid input, 429 for throttling, and
503 for temporary service limits. History severity filters the highest reported
severity on each review. Dates are UTC and both date boundaries are inclusive.
