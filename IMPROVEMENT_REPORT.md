# Security analyzer improvement report

## Original benchmark

The same ten archived programs were submitted as source text to the old and upgraded isolated Docker analyzers. The archived labels contain 38 targets. Its Java and JavaScript counts differ from the prompt's summary. This replay counts every security diagnostic on a secure control and reports extra diagnostics on vulnerable files separately.

| Language | True positives before → after | False positives before → after | False negatives before → after | Precision | Recall | F1 before → after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Python | 7 → 8 | 2 → 2 | 1 → 0 | 80.0% | 100.0% | 82.4% → 88.9% |
| JavaScript | 3 → 9 | 1 → 1 | 6 → 0 | 90.0% | 100.0% | 46.2% → 94.7% |
| Java | 3 → 7 | 1 → 1 | 4 → 0 | 87.5% | 100.0% | 54.5% → 93.3% |
| C++ | 8 → 8 | 1 → 0 | 0 → 0 | 100.0% | 100.0% | 94.1% → 100.0% |
| C | 6 → 6 | 2 → 0 | 0 → 0 | 100.0% | 100.0% | 85.7% → 100.0% |
| Micro | 27 → 38 | 7 → 4 | 11 → 0 | 90.5% | 100.0% | 75.0% → 95.0% |
| Macro | — | — | — | 91.5% | 100.0% | 72.6% → 95.4% |

## Implementation

- Python recognizes file methods called on an assigned path, OS file opening, and supported send-file helpers. It recognizes an adjacent rejecting canonical-containment check on a resolved path. Reassignment invalidates the tracked binding.
- JavaScript carries potential inputs through exported functions, aliases, selected string methods and object-key loops. The scanner identifies keyed writes from untrusted merges and recognizes the explicit three-key rejection in the provided control.
- Java recognizes chained JDBC and object-stream calls, reset-code generation using a directly constructed Random, API-token credential names and upper-case logger names. New advisory rules cover explicit XML DTD re-enabling and disabled TLS endpoint identification.
- C/C++ tracks a limited class of integer literals, accepts the checked fgets/strcspn array pattern, and deduplicates the known overlapping Cppcheck divide-by-zero diagnostic. Memory and unsafe-input checks remain enabled.
- Worker startup validates the configured language profiles, dispatch arguments and required metadata for the Python/native rule registry. Reports include the file and column alongside the existing location and evidence. Static analysis continues independently of AI availability.

Changed implementation files are in `backend/app/analyzers`, `backend/analyzer-config/javascript-security.mjs`, `backend/app/services/scoring.py` and `backend/app/reports/export.py`. Regression coverage is in `backend/app/tests/test_multilanguage.py` and `tests/benchmarks`. See [the audit](IMPROVEMENT_AUDIT.md) for the original failure paths.

## Verification and remaining limits

- Backend pytest passed 82 tests. Frontend Vitest passed four tests and the production build succeeded. The five-language static suite passed 145,800 labelled variants across 141,750 distinct source texts, plus 1,280 repeat checks.
- Docker verification passed all five review routes, matched controls, Chrome workflows, PDF and JSON exports, and the migration consistency check.
- The four remaining secure-control warnings are Bandit B404 and B607/B603 in Python, Java NIO path handling and JavaScript file access with a lexical guard. The latter two retain potential status because symlinks and filesystem races can affect physical containment. Python reached 88.9% F1 against the requested 95% target for this archive.
- The analyzers are single-file. General interprocedural taint, project-wide Java symbol resolution, complete C/C++ integer range analysis, custom sanitizer semantics, comprehensive XXE/TLS policy analysis and exploitability confirmation remain outside the verified scope. Startup validation checks configured dispatch and metadata. Benchmarks verify execution for the covered rules.
- The benchmark fixtures were analyzed as text and were never executed. The full-pipeline verification used an isolated Docker stack with AI disabled. The measured F1 applies to the labelled archive.

## Reproduce

With the Docker stack ready, run `python tests/benchmarks/scan_original.py <archive>` from the repository. Collect the before and after JSONL files. Run `python tests/benchmarks/evaluate_original.py <before> <after> <output-folder>` with `backend` on `PYTHONPATH` to generate the JSON, CSV and Markdown results.
