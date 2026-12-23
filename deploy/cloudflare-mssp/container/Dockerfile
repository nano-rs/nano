# Production Cloudflare Container image for a Nano Cloud customer enclave
# Bundles nanosiem-api + nano-spool in stateless R2 + PgSegmentCatalog + bounded NvmeLruCache mode.
# Base release images are pinned to explicit tags (never :latest) and share the exact
# debian:trixie-slim runtime base digest used by the root Dockerfile.
ARG NANO_API_IMAGE=us-central1-docker.pkg.dev/nano-rs/nanosiem/nanosiem-api@sha256:2e195a21007f37ec9572df7209da86b11bb86baec4816f9c303e84a5c89a42fe
ARG NANO_JOBS_IMAGE=us-central1-docker.pkg.dev/nano-rs/nanosiem/nanosiem-jobs@sha256:848b5117f23eb6875bf780b4883467ee1111d5f9f564189c1a6f62a04108127e
ARG NANO_CONNECTOR_IMAGE=us-central1-docker.pkg.dev/nano-rs/nanosiem/nanosiem-connector-runner@sha256:e842cf786bc57b0001edc0d55ea5ab5b0c7765005e7f982709049a54ce10ce5e
ARG NANO_SPOOL_IMAGE=us-central1-docker.pkg.dev/nano-rs/nanosiem/nanosiem-ocsf@sha256:45e93202858c6923fa4c2e355aefe6d697710fc46b636c975212ec1fb01733bc
ARG NANO_WEB_IMAGE=us-central1-docker.pkg.dev/nano-rs/nanosiem/nanosiem-enclave-web@sha256:d6920d432e1096b90f79c872e20a78b0271abc7b8e9b7e095d01d0763950a64c

FROM ${NANO_API_IMAGE} AS api_bin
FROM ${NANO_JOBS_IMAGE} AS jobs_bin
FROM ${NANO_CONNECTOR_IMAGE} AS connector_bin
FROM ${NANO_SPOOL_IMAGE} AS spool_bin
FROM ${NANO_WEB_IMAGE} AS web_dist

FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl libstdc++6 nginx tini \
    && rm -rf /var/lib/apt/lists/*

COPY --from=api_bin /usr/local/bin/nanosiem-api /usr/local/bin/nanosiem-api
COPY --from=api_bin /usr/local/bin/clickhouse_migrator /usr/local/bin/clickhouse_migrator
COPY --from=jobs_bin /usr/local/bin/nanosiem-jobs /usr/local/bin/nanosiem-jobs
COPY --from=connector_bin /usr/local/bin/nano-connector-runner /usr/local/bin/nano-connector-runner
COPY --from=spool_bin /usr/local/bin/nano-spool /usr/local/bin/nano-spool
COPY --from=spool_bin /etc/nanosiem/parsers /etc/nanosiem/parsers
COPY --from=web_dist /usr/share/nginx/html /usr/share/nano/web
COPY enclave-nginx.conf /etc/nano/enclave-nginx.conf
COPY spool-mirror-nginx.conf /etc/nano/spool-mirror-nginx.conf
COPY entrypoint.sh /usr/local/bin/enclave-entrypoint.sh
RUN chmod +x /usr/local/bin/enclave-entrypoint.sh \
    && mkdir -p \
         /app/config/vector/staging \
         /app/config/vector/backup \
         /app/config/vector/credentials \
         /app/config/vector/sources/parsers \
         /app/config/vector/sources/configs \
         /app/vector-validation \
         /app/data \
         /tmp/nginx \
         /tmp/nano-lru-cache \
         /tmp/nano-spool-data \
         /tmp/nano-scratch \
         /tmp/nano-exports \
         /tmp/nano-license-witness \
         /tmp/nano-content-channels \
         /tmp/nano-platform-feeds \
         /tmp/nano-connector \
         /tmp/nano-secrets \
    && useradd --system --uid 10001 --home /tmp --shell /usr/sbin/nologin nano \
    && chown -R nano:nano \
         /usr/local/bin/nano-connector-runner \
         /app/config \
         /app/vector-validation \
         /app/data \
         /etc/nanosiem/parsers \
         /usr/share/nano/web \
         /tmp/nginx \
         /tmp/nano-lru-cache \
         /tmp/nano-spool-data \
         /tmp/nano-scratch \
         /tmp/nano-exports \
         /tmp/nano-license-witness \
         /tmp/nano-content-channels \
         /tmp/nano-platform-feeds \
         /tmp/nano-connector \
         /tmp/nano-secrets \
    && chmod 700 \
         /tmp/nano-content-channels \
         /tmp/nano-platform-feeds \
         /tmp/nano-connector \
         /tmp/nano-secrets

USER 10001:10001
ENV PORT=8080 \
    API_HOST=0.0.0.0 \
    API_PORT=8080 \
    AUTH_ENABLED=true \
    LOOKUP_STORAGE_BACKEND=postgres \
    NANO_SCHEMA_PROFILE=ocsf \
    NANO_OCSF_DATA_DIR=/tmp/nano-spool-data \
    NANO_PARSERS_DIR=/etc/nanosiem/parsers \
    NANO_OCSF_URL=http://127.0.0.1:18080 \
    NANO_SPOOL_INGEST_URL=http://127.0.0.1:18080 \
    NANO_COLD_TIER_PROVIDER=r2 \
    NANO_COLD_TIER_REGION=auto \
    NANO_COLD_TIER_PATH_STYLE=true \
    PG_MAX_CONNECTIONS=5 \
    PG_MIN_CONNECTIONS=0 \
    PG_IDLE_TIMEOUT=30 \
    PG_TEST_BEFORE_ACQUIRE=false \
    DATABASE_MAX_CONNECTIONS=5 \
    DATABASE_MIN_CONNECTIONS=0 \
    DATABASE_IDLE_TIMEOUT=30 \
    DATABASE_TEST_BEFORE_ACQUIRE=false \
    NANO_CATALOG_MAX_CONNECTIONS=2 \
    NANO_SHARED_STATE_MAX_CONNECTIONS=1 \
    NANO_CACHE_DIR=/tmp/nano-lru-cache \
    NANO_CACHE_MAX_BYTES=4294967296 \
    NANO_OCSF_SCRATCH_DIR=/tmp/nano-scratch \
    NANO_EXPORTS_DIR=/tmp/nano-exports \
    NANO_LICENSE_WITNESS_DIR=/tmp/nano-license-witness \
    MALLOC_ARENA_MAX=2

EXPOSE 8080 18080
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/enclave-entrypoint.sh"]
