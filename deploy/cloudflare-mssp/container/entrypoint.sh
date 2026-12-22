#!/usr/bin/env bash
set -euo pipefail

# Ephemeral container disk directories clamped safely below CF Container disk budget.
mkdir -p \
  /tmp/nginx \
  "${NANO_CACHE_DIR:-/tmp/nano-lru-cache}" \
  /tmp/nano-spool-data \
  "${NANO_OCSF_SCRATCH_DIR:-/tmp/nano-scratch}" \
  "${NANO_EXPORTS_DIR:-/tmp/nano-exports}" \
  "${NANO_LICENSE_WITNESS_DIR:-/tmp/nano-license-witness}" \
  "${CONTENT_CHANNELS_WORK_DIR:-/tmp/nano-content-channels}" \
  "${PLATFORM_FEEDS_WORK_DIR:-/tmp/nano-platform-feeds}" \
  /tmp/nano-secrets
chmod 700 \
  /tmp/nano-secrets \
  "${CONTENT_CHANNELS_WORK_DIR:-/tmp/nano-content-channels}" \
  "${PLATFORM_FEEDS_WORK_DIR:-/tmp/nano-platform-feeds}"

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
  export CONTENT_CHANNELS_LICENSE_FILE="/tmp/nano-secrets/parent-license.c05.json"
  export PLATFORM_FEEDS_LICENSE_FILE="/tmp/nano-secrets/parent-license.c05.json"
fi
export CONTENT_CHANNELS_WORK_DIR="${CONTENT_CHANNELS_WORK_DIR:-/tmp/nano-content-channels}"
export PLATFORM_FEEDS_WORK_DIR="${PLATFORM_FEEDS_WORK_DIR:-/tmp/nano-platform-feeds}"

# Configure localhost nginx mirror for SHA-256 ingest token sync to Cloudflare Edge.
if [ -n "${NANO_EDGE_TOKEN_SYNC_URL:-}" ] && [[ "${NANO_EDGE_TOKEN_SYNC_URL}" =~ ^https?://[A-Za-z0-9._:/-]+$ ]]; then
  cat > /tmp/nginx/edge-sync.conf <<EOF
proxy_pass ${NANO_EDGE_TOKEN_SYNC_URL};
proxy_http_version 1.1;
proxy_ssl_server_name on;
proxy_ssl_verify on;
proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
proxy_ssl_verify_depth 3;
proxy_connect_timeout 5s;
proxy_read_timeout 10s;
EOF
else
  printf 'return 204;\n' > /tmp/nginx/edge-sync.conf
fi

SPOOL_PID=""
MIRROR_PID=""
API_PID=""
JOBS_PID=""
NGINX_PID=""
CLEANED_UP=0

stop_pids_bounded() {
  local timeout_secs="$1"
  shift
  local live=()
  local pid
  for pid in "$@"; do
    if [ -n "${pid}" ] && kill -0 "${pid}" 2>/dev/null; then
      kill -TERM "${pid}" 2>/dev/null || true
      live+=("${pid}")
    fi
  done
  if [ "${#live[@]}" -eq 0 ]; then
    return 0
  fi
  local deadline=$((SECONDS + timeout_secs))
  while [ "${SECONDS}" -lt "${deadline}" ]; do
    local remaining=0
    for pid in "${live[@]}"; do
      if kill -0 "${pid}" 2>/dev/null; then
        remaining=1
        break
      fi
    done
    if [ "${remaining}" -eq 0 ]; then
      break
    fi
    sleep 0.2
  done
  for pid in "${live[@]}"; do
    if kill -0 "${pid}" 2>/dev/null; then
      kill -KILL "${pid}" 2>/dev/null || true
    fi
    wait "${pid}" 2>/dev/null || true
  done
}

cleanup() {
  if [ "${CLEANED_UP}" -eq 1 ]; then
    return 0
  fi
  CLEANED_UP=1
  echo "SIGTERM/exit received — draining nginx, nanosiem-jobs & nanosiem-api in parallel before flushing nano-spool" >&2
  # Stop front-end & worker processes concurrently with a bounded grace window so
  # Cloudflare scale-to-zero / env-refresh restarts finish in seconds instead of hanging.
  stop_pids_bounded 5 "${NGINX_PID}" "${JOBS_PID}" "${API_PID}" "${MIRROR_PID}"
  stop_pids_bounded 5 "${SPOOL_PID}"
}
trap cleanup TERM INT

# Run PostgreSQL-only schema migrations idempotently before booting nanosiem-api.
# NANO_OCSF_DATA_DIR disables ClickHouse so clickhouse_migrator applies only core + enterprise
# PostgreSQL migrations under an advisory lock (no-op in ~20ms on subsequent scale-to-zero wakes).
export NANO_OCSF_DATA_DIR="${NANO_OCSF_DATA_DIR:-/tmp/nano-spool-data}"
export NANO_SCHEMA_PROFILE="${NANO_SCHEMA_PROFILE:-ocsf}"
# Keep combined api + jobs + spool Postgres pool sizes strictly below per-enclave ROLE CONNECTION LIMIT
# while releasing idle sockets within 60s so PlanetScale cluster capacity stays lean across enclaves.
export PG_MAX_CONNECTIONS="${PG_MAX_CONNECTIONS:-6}"
export PG_MIN_CONNECTIONS="${PG_MIN_CONNECTIONS:-0}"
export PG_IDLE_TIMEOUT="${PG_IDLE_TIMEOUT:-60}"
export DATABASE_MAX_CONNECTIONS="${DATABASE_MAX_CONNECTIONS:-6}"
export DATABASE_IDLE_TIMEOUT="${DATABASE_IDLE_TIMEOUT:-60}"
export NANO_CATALOG_MAX_CONNECTIONS="${NANO_CATALOG_MAX_CONNECTIONS:-2}"
export NANO_SHARED_STATE_MAX_CONNECTIONS="${NANO_SHARED_STATE_MAX_CONNECTIONS:-1}"

if [ -x /usr/local/bin/clickhouse_migrator ]; then
  /usr/local/bin/clickhouse_migrator
fi

# Start nano-spool in Multi-VM ingest role (binds 0.0.0.0:18080 inside Cloudflare's private
# zero-public-IP container network; accepts authenticated POST /internal/wal/ingest-batch from
# EnclaveContainerDO and writes immutable .seg objects directly to per-enclave R2 + PgSegmentCatalog).
NANO_CATALOG_MAX_CONNECTIONS=2 NANO_SHARED_STATE_MAX_CONNECTIONS=1 \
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

# Localhost-only mirror proxy on 127.0.0.1:18081 -> 127.0.0.1:18080 (mirrors SHA-256 ingest
# token syncs to Cloudflare Edge without exposing port 8080 before nanosiem-api is healthy).
nginx -c /etc/nano/spool-mirror-nginx.conf -g "daemon off;" &
MIRROR_PID=$!

# Start nanosiem-api on local loopback 127.0.0.1:8081 behind nginx (0.0.0.0:8080) so
# port 8080 serves both the compiled Enterprise React SPA (`/t/<slug>/*`, `/enclave-assets/*`)
# and proxies `/api/*` + `/health` to nanosiem-api.
export API_HOST="127.0.0.1"
export API_PORT="8081"
export PORT="8081"
export NANO_OCSF_URL="http://127.0.0.1:18081"
export NANO_SPOOL_INGEST_URL="http://127.0.0.1:18081"
export NANO_CATALOG_URL="${NANO_CATALOG_URL:-$DATABASE_URL}"
PG_MAX_CONNECTIONS=6 DATABASE_MAX_CONNECTIONS=6 PG_MIN_CONNECTIONS=0 PG_IDLE_TIMEOUT=60 DATABASE_IDLE_TIMEOUT=60 NANO_CATALOG_MAX_CONNECTIONS=1 NANO_SHARED_STATE_MAX_CONNECTIONS=1 \
/usr/local/bin/nanosiem-api &
API_PID=$!

# Wait until BOTH nanosiem-api (:8081) AND nano-spool (:18080) are listening & healthy BEFORE
# binding nginx on port 8080 so Cloudflare Container `startAndWaitForPorts(8080)` never reports
# ready while nano-spool is still compiling VRL parsers (which otherwise causes immediate
# `10.0.0.1:18080 not listening` WAL flush retries on cold wake).
API_READY=0
SPOOL_READY=0
for _ in $(seq 1 360); do
  if ! kill -0 "${API_PID}" 2>/dev/null; then
    echo "ERROR: nanosiem-api exited before becoming ready" >&2
    cleanup
    exit 1
  fi
  if ! kill -0 "${SPOOL_PID}" 2>/dev/null; then
    echo "ERROR: nano-spool exited before becoming ready" >&2
    cleanup
    exit 1
  fi
  if [ "${API_READY}" -ne 1 ] && curl -sf --max-time 2 http://127.0.0.1:8081/health >/dev/null 2>&1; then
    API_READY=1
  fi
  if [ "${SPOOL_READY}" -ne 1 ] && curl -sf --max-time 2 http://127.0.0.1:18080/health >/dev/null 2>&1; then
    SPOOL_READY=1
  fi
  if [ "${API_READY}" -eq 1 ] && [ "${SPOOL_READY}" -eq 1 ]; then
    break
  fi
  sleep 0.5
done

if [ "${API_READY}" -ne 1 ]; then
  echo "ERROR: nanosiem-api did not pass /health within 180s" >&2
  cleanup
  exit 1
fi
if [ "${SPOOL_READY}" -ne 1 ]; then
  echo "ERROR: nano-spool did not pass /health on :18080 within 180s" >&2
  cleanup
  exit 1
fi

# Start single-node background jobs (MITRE ATT&CK sync, app.nano.rs content channels for
# rules/parsers/playbooks/feeds, scheduled detection engine, headroom monitor, and real-time signal processor).
# Combined worst-case burst Postgres connections across spool (5) + api (9) + jobs (10) = 24 <= 28 role limit,
# with PG_MIN_CONNECTIONS=0 + PG_IDLE_TIMEOUT=60 keeping steady-state open sockets around ~3-5 per enclave.
# Sizing nanosiem-jobs to 8 prevents normal 3-way background scheduler overlaps from hitting 100% CRITICAL headroom.
if [ -x /usr/local/bin/nanosiem-jobs ]; then
  JOBS_PORT=3003 \
  LEADER_ELECTION_ENABLED=false \
  JOBS_SINGLE_NODE=true \
  NANO_JOBS_WORKER_THREADS="${NANO_JOBS_WORKER_THREADS:-2}" \
  NANO_JOBS_MAX_BLOCKING_THREADS="${NANO_JOBS_MAX_BLOCKING_THREADS:-8}" \
  PG_MAX_CONNECTIONS=8 \
  PG_MIN_CONNECTIONS=0 \
  PG_IDLE_TIMEOUT=60 \
  DATABASE_MAX_CONNECTIONS=8 \
  DATABASE_IDLE_TIMEOUT=60 \
  NANO_CATALOG_MAX_CONNECTIONS=1 \
  NANO_SHARED_STATE_MAX_CONNECTIONS=1 \
  /usr/local/bin/nanosiem-jobs &
  JOBS_PID=$!
fi

nginx -c /etc/nano/enclave-nginx.conf -g "daemon off;" &
NGINX_PID=$!

EXIT_CODE=0
if [ -n "${JOBS_PID}" ]; then
  wait -n "${SPOOL_PID}" "${MIRROR_PID}" "${API_PID}" "${JOBS_PID}" "${NGINX_PID}" || EXIT_CODE=$?
else
  wait -n "${SPOOL_PID}" "${MIRROR_PID}" "${API_PID}" "${NGINX_PID}" || EXIT_CODE=$?
fi
cleanup
exit "${EXIT_CODE}"
