# Multi-language security validation

## What the supplied PDFs showed

The Python report showed 10 security findings, including two import warnings,
but no findings for the supplied file-access, archive, payment-validation, or
logging examples. The C++ report showed `getsCalled` as a general bug. Its only
other findings were a resource leak and code-quality notes. The Java report
recorded one completed PMD run with zero findings and assigned 100 to all
categories. Completion of a narrow tool run was treated as category coverage.

The exact original source submissions for all three report IDs were recovered
from the local database with a read-only, ID-filtered lookup. The originals
were used as inert text in the isolated replay and are excluded from this ZIP.

## What changed

- Python retains Ruff and Bandit. Its local flow adapter adds credential
  literals, selected parameter-to-sink paths, sensitive logging, bulk
  extraction, and the specific balance guard that permits negative inputs.
- C/C++ retains Cppcheck. The new token adapter covers selected unsafe
  string and input calls, nonliteral formats, execution calls, known-array
  indexing, divisors, credentials, and file-path patterns. Cppcheck diagnostic
  IDs are preserved for memory faults. `.c` uploads use C language mode.
- Java retains PMD. Its separate token adapter covers selected Statement
  and PreparedStatement SQL, native execution, script evaluation, Java
  deserialization, weak message digests, paths, credentials, sensitive
  logging, SQL-independent URL inputs, and weak token-randomness patterns.
- Scoring v3 attaches a numeric security score to deduction evidence. Reports
  distinguish no configured findings from missing or incomplete coverage.
  Both PDF and JSON use the same result. They list configured rule groups
  and engine statuses, not guessed per-rule execution counts.
- Corroborated evidence preserves tool and rule IDs. Historical Bandit
  credential descriptions are redacted when exported again.

## Limits

The C/C++ and Java adapters use bounded token patterns and local declarations.
They do not type-check complete programs or resolve dependencies. General
cross-file and cross-language taint, JVM bytecode analysis, C++ template
instantiation, numeric-overflow proofs, alias analysis, and full path-constraint
reasoning are outside these adapters. Cppcheck supplies resource and memory
diagnostics where its configured analysis can see them.

Variable array indices, variable divisors, process calls, archive extraction,
and credentials are reported as potential risks when relevant runtime
preconditions are unknown. Explicit fixed formats and selected local checks
are recognized. Session policies, role enforcement, object ownership, and
application-wide transaction invariants still need design context and manual
review. SpotBugs and compiled Java analysis were not added. No model requests
were made during the static regression. Submitted sources were not executed.

## Reproduce

```powershell
Set-Location -LiteralPath 'D:\ai-code-reviewer'
.\scripts\dev-start.ps1
.\scripts\smoke.ps1 -ExpectAnalyzers
.\scripts\run-tests.ps1
Set-Location .\backend
.\.venv\Scripts\python.exe -m app.tests.security_corpus
```

Install the local Python and frontend dependencies from the README before
running the test and corpus commands. The corpus generates matched risky and
clean forms. It calls analyzers on the text without invoking fixture functions.

## Verified results

| Original input | Overall before → after | Security before → after | Security findings before → after | Raw security deductions after |
| --- | ---: | ---: | ---: | ---: |
| Python | 88 → 80 | 40 → 0 | 10 → 16 | 142 |
| C++ | 96 → 78 | 100 → 4 | 0 → 10 | 96 |
| Java | 100 → 50 | 100 → 0 | 0 → 13 | 120 |

These are rescans of identical inputs. A lower score records newly observed risk or a narrower assessed scope. Scores reach zero when raw deductions reach 100.

All three regenerated PDFs matched their JSON totals and security coverage status. Clean Python, C++, and Java controls completed their configured checks with zero security findings and no numeric security grade. The malformed Java case reported incomplete coverage. Docker smoke also covered JavaScript, the authenticated browser workflow, analyzer isolation, and PostgreSQL backup and restore.

The static corpus ran 12,160 labeled variants with 11,200 distinct source texts, including 6,080 risky forms and 6,080 clean controls across 19 rule families. An additional 256 identical-source repeat checks compared diagnostic signatures. These were direct in-process scanner cases. The three exact originals and staged controls also exercised the full Docker pipeline.

The final backend suite passed 62 tests. All four frontend tests and the production build passed. Live LLM calls and public deployment were not part of this validation.

### Security rule locations from the original rescans

- **Python** flow-credential:10:high, B105:11:high, flow-sql:16:high, B324:19:high, flow-shell:26:high, flow-execution:29:high, flow-deserialize:32:high, flow-deserialize:35:high, flow-ssrf:38:high, flow-path:22:medium, B310:38:medium, flow-logging:42:medium, flow-amount:46:medium, flow-archive:53:medium, B403:3:low, B404:5:low.
- **C++** CPP-CREDENTIAL:9:high, CPP-CREDENTIAL:10:high, CPP-UNSAFE-COPY:14:high, CPP-UNSAFE-INPUT:20:high, CPP-SHELL:25:high, CPP-FORMAT:29:high, CPP-DIVIDE:39:medium, CPP-BOUNDS:44:medium, CPP-FILE-PATH:54:medium, CPP-LOGGING:60:medium.
- **Java** JAVA-CREDENTIAL:10:high, JAVA-CREDENTIAL:11:high, JAVA-SQL:25:high, JAVA-HASH:31:high, JAVA-DESERIALIZE:43:high, JAVA-SHELL:50:high, JAVA-EXECUTION:59:high, JAVA-FILE-PATH:65:medium, JAVA-LOGGING:75:medium, JAVA-LOGGING:76:medium, JAVA-AMOUNT:81:medium, JAVA-DIVIDE:87:medium, JAVA-RANDOM:92:medium.

## Files changed

- README.md
- backend/app/analyzers/adapters.py
- backend/app/analyzers/native_security.py
- backend/app/analyzers/python_security.py
- backend/app/analyzers/runner.py
- backend/app/reports/export.py
- backend/app/schemas/review.py
- backend/app/services/reviews.py
- backend/app/services/scoring.py
- backend/app/tests/security_corpus.py
- backend/app/tests/test_api.py
- backend/app/tests/test_multilanguage.py
- backend/app/tests/test_security_review.py
- docs/api-contract.md
- docs/findings.schema.json
- docs/multilanguage-validation.md
- docs/repo-tree.txt
- frontend/src/pages/NewReview.tsx
- frontend/src/pages/ReviewDetail.tsx
- frontend/src/tests/workspace.test.tsx
- frontend/src/types/review.ts
