# Production Cloudflare Container image for a Nano Cloud customer enclave
# Bundles nanosiem-api + nano-spool in stateless R2 + PgSegmentCatalog + bounded NvmeLruCache mode.
# Base release images are pinned to explicit tags (never :latest) and share the exact
# debian:trixie-slim runtime base digest used by the root Dockerfile.
ARG NANO_API_IMAGE=ghcr.io/nano-rs/nanosiem-api:v2.7.1
ARG NANO_SPOOL_IMAGE=ghcr.io/nano-rs/nano-spool:v2.7.1

FROM ${NANO_API_IMAGE} AS api_bin
FROM ${NANO_SPOOL_IMAGE} AS spool_bin

FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl libstdc++6 tini \
    && rm -rf /var/lib/apt/lists/*

COPY --from=api_bin /usr/local/bin/nanosiem-api /usr/local/bin/nanosiem-api
COPY --from=api_bin /usr/local/bin/clickhouse_migrator /usr/local/bin/clickhouse_migrator
COPY --from=spool_bin /usr/local/bin/nano-spool /usr/local/bin/nano-spool
COPY --from=spool_bin /etc/nanosiem/parsers /etc/nanosiem/parsers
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
         /tmp/nano-lru-cache \
         /tmp/nano-spool-data \
         /tmp/nano-scratch \
         /tmp/nano-exports \
         /tmp/nano-license-witness \
         /tmp/nano-secrets \
    && useradd --system --uid 10001 --home /tmp --shell /usr/sbin/nologin nano \
    && chown -R nano:nano \
         /app/config \
         /app/vector-validation \
         /app/data \
         /etc/nanosiem/parsers \
         /tmp/nano-lru-cache \
         /tmp/nano-spool-data \
         /tmp/nano-scratch \
         /tmp/nano-exports \
         /tmp/nano-license-witness \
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
    DATABASE_MAX_CONNECTIONS=5 \
    NANO_CATALOG_MAX_CONNECTIONS=4 \
    NANO_CACHE_DIR=/tmp/nano-lru-cache \
    NANO_CACHE_MAX_BYTES=4294967296 \
    NANO_OCSF_SCRATCH_DIR=/tmp/nano-scratch \
    NANO_EXPORTS_DIR=/tmp/nano-exports \
    NANO_LICENSE_WITNESS_DIR=/tmp/nano-license-witness \
    MALLOC_ARENA_MAX=2

EXPOSE 8080 18080
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/enclave-entrypoint.sh"]
