# Threat model

In scope are the browser, reverse proxy, API, database, analyzer worker, and
selected AI provider. Treat submitted source, filenames, provider output,
and provider error responses as untrusted.

| Risk | Control and remaining exposure |
| --- | --- |
| Cross-user record access | Owner predicates guard every review lookup, list, report, deletion, and aggregate. Integration tests check isolated access. |
| Password theft or guessing | Argon2id, bounded login frequency, and comparable hashing work for missing accounts. The first release has no MFA or email ownership verification. |
| Session hijacking and replay | Short-lived JWTs, one-use refresh rotation, HttpOnly and SameSite cookies, and explicit HTTPS on deployments. Access tokens expire after sign-out. |
| CSRF and unwanted cross-origin requests | A custom header, exact CORS and Origin checks for authentication, and bearer headers for protected actions. |
| Upload path or resource abuse | Language extension allowlist, UTF-8 checks, strict body limits, and a fixed filename in a temporary directory. |
| Analyzer parser compromise | Secret-free separate container, internal network, unprivileged UID, read-only image, temporary storage, seccomp defaults, subprocess and container limits, and no shell interpolation. |
| Indirect prompt injection | Fixed instructions, unpredictable delimiters, data-only requests, no tools, and strict response structure and range validation. Human judgment remains necessary. |
| Unsafe output rendering | React escapes text. Markdown fences untrusted text and PDF escapes ReportLab markup. The API serves reports as attachments. |
| Sensitive source or credential leakage | Server-side credentials, bounded error messages, hidden SQL parameters, structured request-ID logs, and no source in telemetry. Operators control backup access and provider data handling. |
| Flooding and resource exhaustion | Per-user and per-IP throttling, queue and concurrency limits, bounded output, network and subprocess timeouts, and proxy request limits. An internet deployment should enforce additional edge quotas. |
