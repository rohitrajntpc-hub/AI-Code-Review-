# Five-language security validation

## Labelled static suites

The custom analyzers passed **145,800 labelled variants** across **141,750 distinct source texts** plus **1,280 repeat checks**. The inputs comprised 72,900 risky variants and 72,900 matched controls. Repeats are excluded from accuracy totals.

| Language | Cases | Distinct source texts | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Python | 32,400 | 32,400 | 16,200 | 0 | 0 | 100.00% | 100.00% | 100.00% |
| C | 18,900 | 18,900 | 9,450 | 0 | 0 | 100.00% | 100.00% | 100.00% |
| C++ | 24,300 | 22,950 | 12,150 | 0 | 0 | 100.00% | 100.00% | 100.00% |
| Java | 27,000 | 24,300 | 13,500 | 0 | 0 | 100.00% | 100.00% | 100.00% |
| JavaScript | 43,200 | 43,200 | 21,600 | 0 | 0 | 100.00% | 100.00% | 100.00% |
| Combined micro | 145,800 | 141,750 | 72,900 | 0 | 0 | 100.00% | 100.00% | 100.00% |
| Combined macro | 145,800 | 141,750 | 72,900 | 0 | 0 | 100.00% | 100.00% | 100.00% |

Python, C, C++ and Java comparisons matched rule identifier, line and severity. JavaScript matched rule identifier and line. A true positive matched an expected finding. An unmatched detection counted as a false positive and a missing label counted as a false negative. Micro metrics pool finding counts. Macro metrics average the five language scores with equal weight. Case counts include mostly generated variations in fixture layout, binding names and control blocks. They measure coverage of the labelled cases and cannot estimate precision or recall on arbitrary repositories.

## Full-pipeline checks

- Backend pytest passed **79** tests. Ruff passed. Frontend Vitest passed **4** tests and the production build succeeded.
- Docker completed authenticated creation, status polling and JSON export for each language. It also verified matched controls, original filenames and line anchors, C memory diagnostics, browser DOM tracing, CommonJS and JSX parsing, and an incomplete malformed JavaScript scan.
- Chrome passed registration, upload, review completion, report downloads, search and cleanup. PostgreSQL upgraded successfully and Alembic found no schema differences. A sample PDF matched the underlying result and included the configured checks and scoring basis.
- Submitted and generated test code was analyzed as source. The fixture programs were never executed and the Docker test stack ran with AI disabled.

## What changed

| Language | Configured engines | Changes and checks |
| --- | --- | --- |
| Python | Ruff, Bandit, Python local flow | Compiled ReDoS candidates, process-ID-based temporary paths and predictable reset randomness, alongside SQL, shell, deserialization, SSRF, paths, archives and sensitive output. The Docker risk fixture exercises the supplied Python patterns with synthetic literals. |
| C | Cppcheck in C mode, C security checks | Independent C selection and routing, bounded local release/dereference evidence, unsafe input, format and buffer checks. Cppcheck still supplies additional memory, leak and arithmetic diagnostics. |
| C++ | Cppcheck in C++ mode, C++ security checks | Fixed-array stream extraction, bounds, narrow local pointer-lifetime checks and direct-call reachability. A dynamic risk remains potential when the standard, caller, or path is unknown. |
| Java | PMD, Java security checks | Verified JDBC, unsafe object reads, network destinations and token/role checks. The prepared-query and cryptographic-randomness controls passed. |
| JavaScript | ESLint, JavaScript AST security checks | Browser and Node.js sources, local data flow, and labelled controls for DOM/response XSS, injection, paths, SSRF, prototype modification, deserialization, JWT, randomness, redirects, ReDoS, credentials, output, and selected configuration risks. |

The first Docker run exposed a C use-after-free that Cppcheck missed through a formatted output call. The local analyzer now records the deallocation and later same-block dereference as potential evidence. A reassignment control verifies that the earlier release does not follow the replacement pointer.

A C++ control also exposed a false divide-by-zero diagnostic after a throwing zero guard. The scanner now checks the adjacent control block, retaining the warning when the branch only logs the error or the path cannot be established.

The browser and server controls exposed an SSRF misclassification. The JavaScript scanner now requires request-shaped input for this server-side rule, and a locally declared variable named `location` no longer counts as a browser URL source.

Uploads route by extension when the language is unambiguous. Optional build metadata can resolve a C/C++ header, guide extensionless Java/JavaScript routing, or select the JavaScript parser for an existing `.js` filename. C and C++ share Cppcheck infrastructure with independent language modes.

## Remaining limits

- The application reviews one source file. It does not perform full-repository builds, cross-module data flow, preprocessing with a complete compilation database, or framework/authentication and dependency resolution. CMake, Makefile, Maven, Gradle, package and TypeScript metadata supply routing or parser hints.
- C/C++ analysis cannot prove arbitrary heap lifetimes, aliases, indirect calls, runtime undefined behavior or language-standard selection. Fixed-array C++ stream extraction can be bounded by newer library overloads, so the finding remains potential without version context.
- Python URL allowlisting still needs redirect and egress controls. Java lexical path validation leaves symlink and filesystem races outside the visible check. A snippet labelled secure can still contain a residual risk.
- JavaScript recognizes selected sources, sinks and simple safeguards. Runtime middleware, URL DNS/redirect policy, CSP and other deployed headers, schema validation, file-upload storage controls, broad control flow and externally implemented sanitizers are outside measured coverage. The header check covers explicit disabling of selected Helmet policies.
- The external analyzer integrations were evaluated on full-pipeline controls. The large corpus measured custom-scanner accuracy. The AI provider was disabled for verification.

## Reproduce

From the project root run `npm ci --prefix backend/analyzer-config --ignore-scripts`. In `backend`, install `requirements-dev.txt` and run `python -m app.tests.five_language_benchmark`. Use `--language c` or another API language key to run a single suite.

With the local Docker app running and AI disabled, run `./scripts/smoke.ps1 -ExpectAnalyzers`. To replay the full-pipeline cases in PowerShell, run `Get-Content -Raw tests/benchmarks/pipeline.py | docker compose exec -T backend python -`.
