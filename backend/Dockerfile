FROM python:3.13-slim-bookworm AS dependencies
WORKDIR /build
COPY requirements.txt .
RUN python -m venv /venv && /venv/bin/pip install --no-cache-dir -r requirements.txt

FROM node:22-bookworm-slim AS js-tools
WORKDIR /opt/reviewer
COPY analyzer-config/package*.json ./
RUN npm ci --omit=dev --ignore-scripts

FROM debian:bookworm-slim AS java-tools
ARG PMD_VERSION=7.24.0
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip \
    && curl --fail --silent --show-error --location \
       "https://github.com/pmd/pmd/releases/download/pmd_releases/${PMD_VERSION}/pmd-dist-${PMD_VERSION}-bin.zip" \
       --output /tmp/pmd.zip \
    && unzip -q /tmp/pmd.zip -d /opt \
    && mv "/opt/pmd-bin-${PMD_VERSION}" /opt/pmd

FROM python:3.13-slim-bookworm AS runtime
ENV PATH="/venv/bin:$PATH" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
RUN groupadd --gid 10001 reviewer && useradd --uid 10001 --gid 10001 --no-create-home reviewer
COPY --from=dependencies /venv /venv

FROM runtime AS analyzer
ENV PATH="/opt/pmd/bin:$PATH"
USER root
RUN apt-get update && apt-get install -y --no-install-recommends cppcheck openjdk-17-jre-headless \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir ruff==0.17.6 bandit==1.9.4
COPY --from=js-tools /usr/local/bin/node /usr/local/bin/node
COPY --from=js-tools /opt/reviewer/node_modules /opt/reviewer/node_modules
COPY --from=java-tools /opt/pmd /opt/pmd
COPY analyzer-config/eslint.config.mjs analyzer-config/javascript-security.mjs analyzer-config/bandit.yaml analyzer-config/pmd.xml /opt/reviewer/
RUN ln -s /opt/reviewer/node_modules/.bin/eslint /usr/local/bin/eslint
COPY app /app/app
USER 10001:10001
CMD ["uvicorn", "app.analyzers.worker:app", "--host", "0.0.0.0", "--port", "8100", "--limit-concurrency", "12", "--no-proxy-headers", "--no-access-log"]

FROM runtime AS api
COPY app /app/app
COPY alembic.ini /app/
COPY alembic /app/alembic
COPY docker-entrypoint.sh /app/
USER 10001:10001
ENTRYPOINT ["sh", "/app/docker-entrypoint.sh"]
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--limit-concurrency", "80", "--no-access-log"]
