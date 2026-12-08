# Security improvement audit

Reviewed upload routing and filename handling, the five language profiles and worker limits, API review orchestration and scoring, report exports, frontend report rendering, benchmark fixtures, Docker networking, and release scripts. The installed and staged source trees matched before changes.

The original ten-file archive was found locally. Its written ground truth assigns eight Python, six C, eight C++, seven Java and nine JavaScript targets. The provided summary assigns eight each to Java and JavaScript. The evaluator follows the archived labels.

| Area | Observed cause |
| --- | --- |
| Python path traversal | Path construction already propagates input. The sink requires an inline Path receiver, so a local target.read_text() is missed. |
| JavaScript sinks | Browser globals and request members are recognized. Plain function arguments are not tracked as possible input, blocking the labelled XSS, evaluation, command, file and network cases. |
| JavaScript transformations | Randomness metadata stops at string calls. Object.keys loop bindings do not inherit object-key origin. Credential matching misses API_TOKEN. |
| Java chained calls | JDBC and deserialization dispatch relies on the token before the member dot. A closing parenthesis on chained calls hides the receiver type. |
| Java randomness and logging | Weak randomness relies on a named receiver and nearby token/nonce text. The fixture constructs Random directly in a reset-code method. Logger matching assumes lower-case receiver names. |
| C/C++ divisors and indexing | Numeric initializers are not propagated. A narrow adjacent guard recognizer misses common blocks. Range analysis does not infer container-method return ranges. |
| Normalization | Raw and custom findings share a schema. Coverage and confidence are independent of severity. Cross-tool merging must preserve diagnostic identifiers. |
| Deployment | Compose isolates the worker and binds the web port to loopback. Public rollout needs a destination host, domain and TLS edge. |

The archived programs are scanned as text. The evaluator records expected file locations and accepted diagnostic identifiers.
