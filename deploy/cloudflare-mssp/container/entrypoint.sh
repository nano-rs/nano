#!/usr/bin/env bash
set -euo pipefail

# Ephemeral container disk directories clamped safely below CF Container disk budget.
mkdir -p \
  "${NANO_CACHE_DIR:-/tmp/nano-lru-cache}" \
  /tmp/nano-spool-data \
  "${NANO_OCSF_SCRATCH_DIR:-/tmp/nano-scratch}" \
  "${NANO_EXPORTS_DIR:-/tmp/nano-exports}" \
  "${NANO_LICENSE_WITNESS_DIR:-/tmp/nano-license-witness}" \
  /tmp/nano-secrets
chmod 700 /tmp/nano-secrets

if [ -z "${DATABASE_URL:-}" ]; then
  echo "ERROR: DATABASE_URL (isolated PlanetScale Postgres DB/role) is required" >&2
  exit 1
fi

if [ -z "${NANO_COLD_TIER_BUCKET:-}" ]; then
  echo "ERROR: NANO_COLD_TIER_BUCKET (per-enclave R2 bucket) is required" >&2
  exit 1
fi

# Materialize signed child lease & parent C05 license files if supplied via DO secrets env.
if [ -n "${NANO_CHILD_LEASE_JWT:-}" ]; then
  umask 077
  printf '%s' "${NANO_CHILD_LEASE_JWT}" > /tmp/nano-secrets/child-lease.jwt
  export NANO_CHILD_LEASE_FILE="/tmp/nano-secrets/child-lease.jwt"
fi
if [ -n "${NANO_PARENT_LICENSE_JSON:-}" ]; then
  umask 077
  printf '%s' "${NANO_PARENT_LICENSE_JSON}" > /tmp/nano-secrets/parent-license.c05.json
  export NANO_PARENT_LICENSE_FILE="/tmp/nano-secrets/parent-license.c05.json"
fi

SPOOL_PID=""
API_PID=""
CLEANED_UP=0

cleanup() {
  if [ "${CLEANED_UP}" -eq 1 ]; then
    return 0
  fi
  CLEANED_UP=1
  echo "SIGTERM/exit received — draining nanosiem-api before flushing nano-spool" >&2
  if [ -n "${API_PID}" ]; then
    kill -TERM "${API_PID}" 2>/dev/null || true
    wait "${API_PID}" 2>/dev/null || true
  fi
  if [ -n "${SPOOL_PID}" ]; then
    kill -TERM "${SPOOL_PID}" 2>/dev/null || true
    wait "${SPOOL_PID}" 2>/dev/null || true
  fi
}
trap cleanup TERM INT

# Run PostgreSQL-only schema migrations idempotently before booting nanosiem-api.
# NANO_OCSF_DATA_DIR disables ClickHouse so clickhouse_migrator applies only core + enterprise
# PostgreSQL migrations under an advisory lock (no-op in ~20ms on subsequent scale-to-zero wakes).
export NANO_OCSF_DATA_DIR="${NANO_OCSF_DATA_DIR:-/tmp/nano-spool-data}"
export NANO_SCHEMA_PROFILE="${NANO_SCHEMA_PROFILE:-ocsf}"
# Keep combined api + spool Postgres pool sizes strictly below per-enclave ROLE CONNECTION LIMIT.
export PG_MAX_CONNECTIONS="${PG_MAX_CONNECTIONS:-5}"
export DATABASE_MAX_CONNECTIONS="${DATABASE_MAX_CONNECTIONS:-5}"
export NANO_CATALOG_MAX_CONNECTIONS="${NANO_CATALOG_MAX_CONNECTIONS:-4}"

if [ -x /usr/local/bin/clickhouse_migrator ]; then
  /usr/local/bin/clickhouse_migrator
fi

# Start nano-spool in Multi-VM ingest role (binds 0.0.0.0:18080 inside Cloudflare's private
# zero-public-IP container network; accepts authenticated POST /internal/wal/ingest-batch from
# EnclaveContainerDO and writes immutable .seg objects directly to per-enclave R2 + PgSegmentCatalog).
/usr/local/bin/nano-spool serve \
  --role ingest \
  --node-id "${NANO_ENCLAVE_SLUG:-enclave}-cf-0" \
  --addr 0.0.0.0:18080 \
  --parsers-dir "${NANO_PARSERS_DIR:-/etc/nanosiem/parsers}" \
  --out-dir /tmp/nano-spool-data \
  --catalog-url "${NANO_CATALOG_URL:-$DATABASE_URL}" \
  --cache-dir "${NANO_CACHE_DIR:-/tmp/nano-lru-cache}" \
  --cache-max-bytes "${NANO_CACHE_MAX_BYTES:-4294967296}" \
  --cold-tier-provider r2 \
  --cold-tier-bucket "${NANO_COLD_TIER_BUCKET}" \
  --cold-tier-endpoint "${NANO_COLD_TIER_ENDPOINT}" \
  --cold-tier-prefix "${NANO_COLD_TIER_PREFIX:-enclaves/${NANO_ENCLAVE_ID:-default}}" \
  --cold-tier-region "${NANO_COLD_TIER_REGION:-auto}" \
  --cold-tier-path-style true \
  --flush-secs "${NANO_OCSF_FLUSH_SECS:-2}" &
SPOOL_PID=$!

# Start nanosiem-api on API_PORT (default 8080) with in-process NanoOcsfBackend reading directly
# from PgSegmentCatalog + per-enclave R2 + bounded NvmeLruCache.
export API_HOST="0.0.0.0"
export API_PORT="${PORT:-8080}"
export NANO_OCSF_URL="http://127.0.0.1:18080"
export NANO_SPOOL_INGEST_URL="http://127.0.0.1:18080"
export NANO_CATALOG_URL="${NANO_CATALOG_URL:-$DATABASE_URL}"
/usr/local/bin/nanosiem-api &
API_PID=$!

EXIT_CODE=0
wait -n "${SPOOL_PID}" "${API_PID}" || EXIT_CODE=$?
cleanup
exit "${EXIT_CODE}"
