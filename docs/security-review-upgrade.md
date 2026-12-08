# Security reviewer upgrade

## Root causes

| Symptom | Cause and change |
| --- | --- |
| Security shows 0/100 | Version 1 subtracts 24, 12, 6, 2, or 0 points per finding and clamps any total deduction of 100 or more to zero. Its scoring path counted overlapping input findings. Version 2 merges exact duplicates and narrowly corroborated occurrences, preserves the underlying deduction points, and still clamps legitimate totals at zero. |
| Overall score changed from 92 to 78 | The code averaged rounded category scores after applying its deductions. Version 1 treated categories without completed coverage as 100 whenever any engine completed. The original input and reports for the quoted scores are unavailable, so those specific totals could not be reproduced. |
| AI says disabled or partial | The default configuration disables providers. Missing credentials previously prevented startup when a provider was selected, and failures could appear as partial even with no accepted output. Configuration and failure messages now distinguish those outcomes and the count of successfully reviewed chunks. |
| Security findings lack context | The original path normalized tool labels and line numbers. The Python worker now adds bounded data-flow evidence and selected CWE/OWASP mappings. Pattern-based and AI-only findings carry a potential-risk label. |
| Fixes could look resolved after a weak rescan | Validation compared rule occurrences and counts with limited syntax visibility. It now rejects invalid syntax and newly detected security or high-severity diagnostics. The review keeps its original source available for comparison. |

## Before and after on identical diagnostics

The comparison replays identical normalized findings under both formulas. All
five categories have coverage unless specified. The diagnostics are synthetic
test inputs.

| Input | V1 security / overall | V2 security / overall |
| --- | --- | --- |
| No findings, all categories assessed | 100 / 100 | 100 / 100 |
| One low security finding | 98 / 100 | 98 / 100 |
| One critical security finding | 76 / 95 | 76 / 95 |
| One critical security and one medium bug | 76 / 94 | 76 / 94 |
| Five copies of the same critical security occurrence | 0 / 80 | 76 / 95 |
| Five critical findings at distinct lines | 0 / 80 | 0 / 80 |
| Ruff completed with no findings | 100 / 100 | Unassessed / 100 |

Old reviews keep their recorded scores. Re-review the same source under the
same version and analyzer configuration for a comparison. Dashboard history
can contain results from both scoring versions.

## Coverage

| Area | Current behavior |
| --- | --- |
| Python input tracing | Tracks recognized HTTP and interactive sources through assignments, branches, selected conversions, formatting, and path construction. Reports source, propagation, and sink positions. |
| Python sinks | Recognizes selected SQL execute calls, shell calls, file access, HTTP clients, raw code evaluators, unsafe deserializers, regex patterns, template sources, XPath compilation, and some LDAP filter calls. LDAP and regex evidence remain potential risks. |
| Python security rules | Bandit retains warnings for possible credentials, weak digests, weak randomness, insecure archive use, and additional patterns. Credential-shaped literals are omitted from the corresponding finding text. |
| Contextual AI review | Configured OpenAI and Gemini providers can flag potential ownership, authentication, transaction, reliability, and business-invariant concerns. The provider response is validated and cannot rewrite deterministic severity or evidence. |
| Other languages | Existing tool integrations and fix comparisons continue. The new source trace applies to Python. |
| Fix validation | Exact proposed replacement, isolated syntax and analyzer checks where available, checks for new severe diagnostics, and visible before/after diff. Submitted or generated tests are displayed as source and remain unexecuted. |

Deterministic checks do not establish application-level authorization or
business invariants, including broken role enforcement, cross-account
object access from arbitrary source, duplicate refunds, payment amounts,
double spending, inventory consistency, or races. General interprocedural
taint, arbitrary frameworks, symlink and redirect behavior at runtime,
and deep symbolic regular expression analysis remain outside the verified
coverage. Confidence values are analyzer or model estimates. A traced path
describes source evidence and requires runtime confirmation.

Mappings use OWASP Top 10:2021 categories and CWE identifiers.
[OWASP Top 10:2021](https://top10.owasp.org/2021/) · [Bandit rule index](https://bandit.readthedocs.io/en/latest/plugins/index.html)

## Verified

- 47 backend tests passed, with 85% application line coverage. The cases
  include scoring, duplicate handling, malformed findings, missing coverage,
  clean and risk-indicating Python inputs, rescan rejection, and API ownership.
- Four frontend workflow tests passed, with approximately 68% line coverage.
  TypeScript checks and the production build passed.
- Docker smoke tested Python, Java, JavaScript, and C++ using the installed
  analyzers. An end-to-end Python submission produced a traced finding. Its PDF
  and JSON carried the same 94/100 security score and CWE evidence. The
  analyzer's read-only filesystem, unprivileged UID, memory cap, dropped
  capabilities, and internal network were checked on the running container.
- The browser workflow, PostgreSQL schema check, and disposable database
  backup and restore passed.

## Partially verified

Fix validation has regression tests for removed and persisting diagnostics,
invalid syntax, and newly introduced security findings. Its evidence is static
and depends on analyzer coverage. Submitted source and generated test source
are never executed by the reviewer.

## Not verified

Live OpenAI and Gemini calls were not run because this installation has no
active provider. The request contracts, strict response validation, repair
attempt, and graceful failure are covered with controlled test responses.
Public deployment and deterministic verification of arbitrary application
business rules were outside the checks performed.

## Reproduce

```powershell
Set-Location -LiteralPath 'D:\ai-code-reviewer'
.\scripts\dev-start.ps1
.\scripts\smoke.ps1 -ExpectAnalyzers
.\scripts\run-tests.ps1
```

The test script uses the local Python and Node dependencies described in
the project README. For a real provider check, configure one provider, its
model, and its API key in the ignored environment file. Restart the backend
and submit a benign file that you are authorized to share.

## Files modified

- `README.md`
- `backend/app/analyzers/python_security.py`
- `backend/app/analyzers/runner.py`
- `backend/app/analyzers/security_rules.py`
- `backend/app/api/reviews.py`
- `backend/app/core/config.py`
- `backend/app/llm/provider.py`
- `backend/app/reports/export.py`
- `backend/app/schemas/review.py`
- `backend/app/services/reviews.py`
- `backend/app/services/scoring.py`
- `backend/app/tests/test_api.py`
- `backend/app/tests/test_security_review.py`
- `docs/api-contract.md`
- `docs/architecture.md`
- `docs/findings.schema.json`
- `docs/repo-tree.txt`
- `docs/security-review-upgrade.md`
- `frontend/src/pages/ReviewDetail.tsx`
- `frontend/src/tests/workspace.test.tsx`
- `frontend/src/types/review.ts`
- `samples/fixtures/ai-review.json`
- `samples/fixtures/security_review_source.txt`
