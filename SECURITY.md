# Security

Use the latest reviewed version. For deployed instances use HTTPS, a unique
JWT key, private database and analyzer networks, and access controls appropriate
for the source code you store. Review the [threat model](docs/threat-model.md).

If this project is hosted on GitHub, contact the maintainers through its
private vulnerability reporting feature when enabled. Otherwise use the
maintainer's established private contact. Include the affected version or
commit, impact, and a concise description. Keep credentials, proprietary code,
and account details out of public issues.

Uploads and generated tests are treated as text. Serve the analyzer in the
isolated worker, retain its resource limits, and run the API with one worker
until durable queuing and distributed throttling are configured.
