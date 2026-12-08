# Deployment and operations

## Single-host deployment with HTTPS

1. Use a Linux VPS with Docker Engine and Compose. Transfer the source or pull
   a private repository into the VPS. Connect from PowerShell with `ssh`. The
   initial image build requires access to package registries and GitHub.
2. Generate `.env` using the setup step before transferring configuration, or
   supply the values through your deployment secret store. Set `COOKIE_SECURE=true`
   and `CORS_ORIGINS=https://review.example.com` using your actual domain. Keep
   Compose’s web port on host loopback. Only the HTTPS reverse proxy should be
   reachable publicly.
3. Use a host Nginx reverse proxy with a managed certificate. Forward all
   paths to `http://127.0.0.1:8080`, preserve the public Host header, and
   set the body limit to match the application. Keep TLS and HSTS at the public
   proxy. The container proxy replaces forwarded client IPs with its direct
   peer address. With an additional host proxy, configure an edge per-client
   rate limit there. The application's IP limit otherwise sees the proxy as
   a single client. [Docker Compose networking](https://docs.docker.com/compose/how-tos/networking/)
4. Start, check readiness, then register and submit all five sample languages.
   Docker runs migrations before each API start. Treat startup failures as
   release failures and inspect the logs before routing user traffic.

Commands initiated from PowerShell, once the source and environment are set up
on the host:

```powershell
ssh ops@review.example.com 'cd /srv/ai-code-reviewer && docker compose up --build -d --wait'
ssh ops@review.example.com 'cd /srv/ai-code-reviewer && docker compose ps'
Invoke-RestMethod -Uri 'https://review.example.com/ready'
```

Set `EDGE_SUBNET` and `FRONTEND_PROXY_IP` together if the default Docker network
range overlaps another network. Leave the database and analyzer worker on
their private networks.

## Database backups and upgrades

Run `.\scripts\backup-db.ps1` on a Windows host running the stack. It creates a
PostgreSQL custom-format archive in the ignored `backups` directory and checks
that PostgreSQL can read its archive list. Treat archives as sensitive because
they include source code and account data. Restrict access to the directory
and schedule encrypted off-host copies according to your retention policy.

Verify restore in an existing empty recovery database before relying on a
backup. From the project root, replace the archive filename and use the
credentials belonging to that recovery instance:

```powershell
docker compose cp '.\backups\archive.dump' 'db:/tmp/reviewer-restore.dump'
docker compose exec -T db pg_restore --exit-on-error --no-owner -U code_reviewer -d reviewer_restore /tmp/reviewer-restore.dump
docker compose exec -T db rm -f /tmp/reviewer-restore.dump
```

Before upgrading, create a backup, review the new migrations, and test them on
a copy. Startup migrations use the application's database role. In tighter
deployments use a separate migration role in a release step, then grant the
runtime role only the table permissions it needs.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Docker command unavailable or server unreachable | Confirm WSL 2 and Docker Desktop are installed and running. |
| Backend restarts before becoming ready | Run `docker compose logs backend db` and check migrations, database credentials, and JWT secret length. Initial Postgres environment values do not reset credentials on an existing volume. |
| Login works, but reload loses the session | Use `COOKIE_SECURE=false` only for loopback HTTP and `true` for deployed HTTPS. Ensure the exact browser origin is in `CORS_ORIGINS`. |
| UI port is occupied | Update `WEB_PORT` and `CORS_ORIGINS` together, then restart Compose. |
| Analyzer unavailable or failed | Confirm the isolated worker is configured, inspect `docker compose ps`, and run `.\scripts\smoke.ps1 -ExpectAnalyzers`. |
| No AI output | Check provider coverage, model ID, and corresponding key. Static results remain available when completed. |
| HTTP 429 or 503 | Inspect edge and API rate limits and concurrent review load. Retry after the service's indicated delay. |
