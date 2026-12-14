#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# NAN-5993: 1-Command Live Dev Launcher for Zero-ClickHouse / Zero-Vector `nano-ocsf` Mode.
#
# Boots:
#   1. `nano-spool serve` (Auto-OCSF HTTP/HEC/Tenzir front door + NVMe WAL + atomic manifest
#      + Day-1 IPinfo/IOC enricher + periodic 2s flush + L0->L1 compactor) on :18080
#   2. `nanosiem-search` backed by `NANO_OCSF_DATA_DIR` (Two-Gear Pure-Rust + Embedded DuckDB,
#      ClickHouse OFF, Vector OFF!) on :3002
#
# Modes:
#   ./scripts/dev-nano-ocsf.sh              # Connects local Postgres if reachable (for real UI login
#                                           # with nanosiem-api + nanosiem-web), else auto-falls back
#                                           # to --standalone (zero-Postgres, zero-ClickHouse!)
#   ./scripts/dev-nano-ocsf.sh --standalone # Instant zero-Postgres, zero-ClickHouse, zero-Vector API mode
#   ./scripts/dev-nano-ocsf.sh --help       # Show all options

set -euo pipefail
set -m

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "$ROOT_DIR"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# Load .env if present (matching scripts/start-microservices-dev.sh)
if [ "${SKIP_DOTENV:-0}" != "1" ] && [ -f "$ROOT_DIR/.env" ]; then
    set -a
    # shellcheck disable=SC1091
    source "$ROOT_DIR/.env"
    set +a
fi

# Defaults
STANDALONE="${NANO_OCSF_STANDALONE:-0}"
REQUIRE_POSTGRES=0
DATA_DIR="${NANO_OCSF_DATA_DIR:-/tmp/nano-ocsf-live}"
INGEST_PORT="${NANO_OCSF_INGEST_PORT:-18080}"
SEARCH_PORT="${SEARCH_PORT:-3002}"
FLUSH_SECS="${NANO_OCSF_FLUSH_SECS:-2}"
COMPACT_THRESHOLD="${NANO_OCSF_COMPACT_THRESHOLD:-8}"
L2_COMPACT_THRESHOLD="${NANO_OCSF_L2_COMPACT_THRESHOLD:-4}"
RETENTION_DAYS="${NANO_OCSF_RETENTION_DAYS:-0}"
GC_GRACE_SECS="${NANO_OCSF_GC_GRACE_SECS:-30}"
ORPHAN_MIN_AGE_SECS="${NANO_OCSF_ORPHAN_MIN_AGE_SECS:-3600}"
MAX_DATA_BYTES="${NANO_OCSF_MAX_DATA_BYTES:-0}"
MAX_WAL_BYTES="${NANO_OCSF_MAX_WAL_BYTES:-}"
DUCKDB_MAX_TEMP_SIZE="${NANO_OCSF_DUCKDB_MAX_TEMP_SIZE:-10GB}"
IPINFO_MMDB="${NANO_OCSF_IPINFO_MMDB:-}"
IOC_JSON="${NANO_OCSF_IOC_JSON:-}"
ENRICHMENT_FEEDS_DIR="${NANO_OCSF_ENRICHMENT_FEEDS_DIR:-${NANO_ENRICHMENT_FEEDS_DIR:-}}"
PARSERS_DIR="${NANO_PARSERS_DIR:-${NANO_OCSF_PARSERS_DIR:-}}"
BUILD_PROFILE="${NANO_OCSF_PROFILE:-release}"
NO_BUILD=0
CLEAN_DATA=0
WITH_UI=0
WITH_JOBS=0
NO_JOBS=0
WITH_CONNECTOR=0
NO_CONNECTOR=0
SKIP_MIGRATE=0
API_PORT="${API_PORT:-3000}"
JOBS_PORT="${JOBS_PORT:-3001}"
UI_PORT="${UI_PORT:-5173}"
SCRATCH_DIR="${NANO_OCSF_SCRATCH_DIR:-}"
LICENSE_WITNESS_DIR="${NANO_LICENSE_WITNESS_DIR:-}"
CACHE_MAX_BYTES="${NANO_CACHE_MAX_BYTES:-4294967296}"

usage() {
    cat <<EOF
Usage: ./scripts/dev-nano-ocsf.sh [OPTIONS]

1-Command Live Dev Launcher for stateless nano-ocsf (ClickHouse OFF, Vector OFF).

Options:
  --standalone              Zero-Postgres, zero-ClickHouse, zero-Vector instant API mode
                            (sets NANO_OCSF_STANDALONE=1 AUTH_ENABLED=false)
  --require-postgres        Fail if PostgreSQL is unreachable instead of falling back to --standalone
  --data-dir <PATH>         Segment/WAL/manifest directory (default: \$NANO_OCSF_DATA_DIR or /tmp/nano-ocsf-live)
  --ingest-port <PORT>      nano-spool ingest HTTP port (default: 18080)
  --search-port <PORT>      nanosiem-search HTTP port (default: 3002)
  --jobs-port <PORT>        nanosiem-jobs HTTP health port (default: 3001)
  --flush-secs <SECS>       Periodic live segment flush interval in seconds (default: 2)
  --compact-threshold <N>   L0->L1 compaction threshold (default: 8)
  --l2-compact-threshold <N> L1->L2 compaction threshold (default: 4)
  --retention-days <DAYS>   Segment TTL retention in days (default: 0 = disabled)
  --gc-grace-secs <SECS>    Tombstone GC grace period in seconds (default: 30; values below the 30 s safety floor are raised to it)
  --orphan-min-age-secs <S> Minimum age in seconds before sweeping orphan .seg/.tmp files (default: 3600)
  --max-data-bytes <BYTES>  Hard NVMe data cap triggering FIFO oldest-segment eviction (default: 0 = unlimited)
  --max-wal-bytes <BYTES>   Max WAL bytes on disk before ingest backpressure activates (default: 2 GiB)
  --ipinfo-mmdb <PATH>      Real IPinfo Lite / GeoLite2 .mmdb file (hot-reloaded on rename)
  --ioc-json <PATH>         Real IOC JSON feed file (hot-reloaded on rename)
  --enrichment-feeds-dir <P> Shared writable dir for extracted .nanfeed artifacts (default: <data-dir>/enrichment_feeds)
  --parsers-dir <PATH>      Override OCSF VRL parsers directory (default: deploy/parsers-ocsf or /etc/nanosiem/parsers)
  --license-witness-dir <P> Dedicated writable directory for sovereign .license_witness
                            (default: ~/.local/state/nano-ocsf-dev/license-witness when --data-dir is in /tmp, else <data-dir>/license-witness)
  --release                 Build & run release binaries (default)
  --debug                   Build & run debug binaries
  --no-build                Skip cargo build when binaries already exist
  --clean                   Wipe --data-dir before starting
  --with-ui                 Also boot nanosiem-api (:3000) + nanosiem-jobs (:3001) + nano-connector-runner + nanosiem-web Vite (:5173)
  --with-jobs               Also boot nanosiem-jobs (:3001) background scheduler (Postgres mode)
  --no-jobs                 Do not auto-start nanosiem-jobs when --with-ui is specified
  --with-connector          Also boot nano-connector-runner (Cloud Pull + SaaS connector feeds, Postgres mode)
  --no-connector            Do not auto-start nano-connector-runner when --with-ui is specified
  --skip-migrate            Skip running PostgreSQL-only schema migrations before starting services
  -h, --help                Show this help text

Environment overrides:
  NANO_OCSF_DATA_DIR, NANO_OCSF_SCRATCH_DIR, NANO_CACHE_MAX_BYTES, NANO_LICENSE_WITNESS_DIR,
  NANO_PARSERS_DIR, NANO_INGEST_TOKEN, NANO_INTERNAL_CONTROL_TOKEN,
  NANO_OCSF_STANDALONE, NANO_OCSF_INGEST_PORT, SEARCH_PORT, API_PORT, JOBS_PORT,
  LOOKUP_STORAGE_BACKEND, NANO_OCSF_FLUSH_SECS, NANO_OCSF_COMPACT_THRESHOLD,
  NANO_OCSF_L2_COMPACT_THRESHOLD, NANO_OCSF_RETENTION_DAYS, NANO_OCSF_GC_GRACE_SECS,
  NANO_OCSF_ORPHAN_MIN_AGE_SECS, NANO_OCSF_MAX_DATA_BYTES, NANO_OCSF_MAX_WAL_BYTES,
  NANO_OCSF_DUCKDB_MAX_TEMP_SIZE, NANO_ENRICHMENT_FEEDS_DIR, NANO_OCSF_ENRICHMENT_FEEDS_DIR,
  NANO_OCSF_IPINFO_MMDB, NANO_OCSF_IOC_JSON, DATABASE_URL, AUTH_ENABLED, CORS_ORIGINS, RUST_LOG
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --standalone)
            STANDALONE=1
            shift
            ;;
        --require-postgres)
            REQUIRE_POSTGRES=1
            shift
            ;;
        --data-dir)
            DATA_DIR="$2"
            shift 2
            ;;
        --ingest-port)
            INGEST_PORT="$2"
            shift 2
            ;;
        --search-port)
            SEARCH_PORT="$2"
            shift 2
            ;;
        --jobs-port)
            JOBS_PORT="$2"
            shift 2
            ;;
        --flush-secs)
            FLUSH_SECS="$2"
            shift 2
            ;;
        --compact-threshold)
            COMPACT_THRESHOLD="$2"
            shift 2
            ;;
        --l2-compact-threshold)
            L2_COMPACT_THRESHOLD="$2"
            shift 2
            ;;
        --retention-days)
            RETENTION_DAYS="$2"
            shift 2
            ;;
        --gc-grace-secs)
            GC_GRACE_SECS="$2"
            shift 2
            ;;
        --orphan-min-age-secs)
            ORPHAN_MIN_AGE_SECS="$2"
            shift 2
            ;;
        --max-data-bytes)
            MAX_DATA_BYTES="$2"
            shift 2
            ;;
        --max-wal-bytes)
            MAX_WAL_BYTES="$2"
            shift 2
            ;;
        --ipinfo-mmdb)
            IPINFO_MMDB="$2"
            shift 2
            ;;
        --ioc-json)
            IOC_JSON="$2"
            shift 2
            ;;
        --enrichment-feeds-dir)
            ENRICHMENT_FEEDS_DIR="$2"
            shift 2
            ;;
        --parsers-dir)
            PARSERS_DIR="$2"
            shift 2
            ;;
        --license-witness-dir)
            LICENSE_WITNESS_DIR="$2"
            shift 2
            ;;
        --release)
            BUILD_PROFILE="release"
            shift
            ;;
        --debug)
            BUILD_PROFILE="debug"
            shift
            ;;
        --no-build)
            NO_BUILD=1
            shift
            ;;
        --clean)
            CLEAN_DATA=1
            shift
            ;;
        --with-ui)
            WITH_UI=1
            shift
            ;;
        --with-jobs)
            WITH_JOBS=1
            shift
            ;;
        --no-jobs)
            NO_JOBS=1
            shift
            ;;
        --with-connector)
            WITH_CONNECTOR=1
            shift
            ;;
        --no-connector)
            NO_CONNECTOR=1
            shift
            ;;
        --skip-migrate)
            SKIP_MIGRATE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo -e "${RED}Unknown option: $1${NC}" >&2
            usage >&2
            exit 1
            ;;
    esac
done

case "$STANDALONE" in
    1|true|TRUE|yes|YES) STANDALONE=1 ;;
    *) STANDALONE=0 ;;
esac

LOG_DIR="$ROOT_DIR/logs/nano-ocsf"
mkdir -p "$LOG_DIR"

if [ "$CLEAN_DATA" -eq 1 ]; then
    echo -e "${YELLOW}Cleaning data directory: ${DATA_DIR}${NC}"
    rm -rf "$DATA_DIR"
fi
mkdir -p "$DATA_DIR"
if [ -z "$SCRATCH_DIR" ]; then
    SCRATCH_DIR="${DATA_DIR}/scratch"
fi
mkdir -p "${SCRATCH_DIR}/nvme_cache"
if [ -z "$LICENSE_WITNESS_DIR" ]; then
    case "$DATA_DIR" in
        /tmp/*|/private/tmp/*)
            LICENSE_WITNESS_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/nano-ocsf-dev/license-witness"
            ;;
        *)
            LICENSE_WITNESS_DIR="${DATA_DIR}/license-witness"
            ;;
    esac
fi
case "$LICENSE_WITNESS_DIR" in
    /tmp/*|/private/tmp/*)
        echo -e "${YELLOW}Warning: --license-witness-dir (${LICENSE_WITNESS_DIR}) is inside /tmp and will be wiped on reboot, triggering sovereign license clock-recovery.${NC}" >&2
        ;;
esac
mkdir -p "$LICENSE_WITNESS_DIR"
chmod 700 "$LICENSE_WITNESS_DIR" 2>/dev/null || true
if [ -z "$ENRICHMENT_FEEDS_DIR" ]; then
    ENRICHMENT_FEEDS_DIR="${DATA_DIR}/enrichment_feeds"
fi
mkdir -p "$ENRICHMENT_FEEDS_DIR"
if [ -z "$IPINFO_MMDB" ]; then
    IPINFO_MMDB="${ENRICHMENT_FEEDS_DIR}/ipinfo.mmdb"
fi
if [ -z "$IOC_JSON" ]; then
    IOC_JSON="${ENRICHMENT_FEEDS_DIR}/ioc.json"
fi
if [ -z "$PARSERS_DIR" ]; then
    if [ -d "$ROOT_DIR/deploy/parsers-ocsf" ]; then
        PARSERS_DIR="$ROOT_DIR/deploy/parsers-ocsf"
    elif [ -d "/etc/nanosiem/parsers" ]; then
        PARSERS_DIR="/etc/nanosiem/parsers"
    fi
fi

INGEST_PID=""
SEARCH_PID=""
API_PID=""
JOBS_PID=""
CONNECTOR_PID=""
UI_PID=""

cleanup() {
    local exit_code=$?
    trap - SIGINT SIGTERM EXIT
    echo -e "\n${YELLOW}Shutting down nano-ocsf dev stack...${NC}"
    for pid in "$UI_PID" "$CONNECTOR_PID" "$JOBS_PID" "$API_PID" "$SEARCH_PID" "$INGEST_PID"; do
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
        fi
    done
    local waited=0
    while [ "$waited" -lt 20 ]; do
        local still_up=0
        for pid in "$UI_PID" "$CONNECTOR_PID" "$JOBS_PID" "$API_PID" "$SEARCH_PID" "$INGEST_PID"; do
            if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
                still_up=1
            fi
        done
        [ "$still_up" -eq 0 ] && break
        sleep 0.2
        waited=$((waited + 1))
    done
    for pid in "$UI_PID" "$CONNECTOR_PID" "$JOBS_PID" "$API_PID" "$SEARCH_PID" "$INGEST_PID"; do
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill -KILL -- "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
        fi
    done
    wait 2>/dev/null || true
    echo -e "${GREEN}All nano-ocsf services stopped cleanly.${NC}"
    exit "$exit_code"
}

trap 'exit 130' SIGINT
trap 'exit 143' SIGTERM
trap cleanup EXIT

# Probe whether PostgreSQL is reachable at DATABASE_URL without failing under set -e.
postgres_is_reachable() {
    local url="$1"
    if command -v pg_isready >/dev/null 2>&1; then
        pg_isready -d "$url" -t 2 >/dev/null 2>&1 && return 0
    fi
    # Fallback: quick TCP probe on parsed host:port (handles postgres://user:pass@host:port/db)
    local hostport host port
    hostport="${url#*://}"
    hostport="${hostport#*@}"
    hostport="${hostport%%/*}"
    hostport="${hostport%%\?*}"
    host="${hostport%%:*}"
    if [ "$hostport" != "$host" ]; then
        port="${hostport#*:}"
    else
        port="5432"
    fi
    [ -z "$host" ] && host="localhost"
    (exec 3<>"/dev/tcp/${host}/${port}") >/dev/null 2>&1 && { exec 3>&- 3<&-; return 0; }
    return 1
}

echo -e "${BOLD}${GREEN}nano-ocsf Live Dev Launcher (ClickHouse OFF, Vector OFF)${NC}"
echo "================================================================"

# Resolve mode: Postgres UI mode vs Standalone zero-DB mode
MODE_LABEL="standalone"
export DATABASE_URL="${DATABASE_URL:-postgres://nanosiem:nanosiem@localhost:5432/nanosiem}"
export CORS_ORIGINS="${CORS_ORIGINS:-http://localhost:5173,http://localhost:3000,http://localhost:3002}"
export LOOKUP_STORAGE_BACKEND="${LOOKUP_STORAGE_BACKEND:-postgres}"
export NANO_OCSF_SCRATCH_DIR="$SCRATCH_DIR"
export NANO_CACHE_DIR="${SCRATCH_DIR}/nvme_cache"
export NANO_CACHE_MAX_BYTES="$CACHE_MAX_BYTES"
export NANO_LICENSE_WITNESS_DIR="$LICENSE_WITNESS_DIR"
export NANO_ENRICHMENT_FEEDS_DIR="$ENRICHMENT_FEEDS_DIR"
export NANO_OCSF_ENRICHMENT_FEEDS_DIR="$ENRICHMENT_FEEDS_DIR"
export NANO_OCSF_IPINFO_MMDB="$IPINFO_MMDB"
export NANO_OCSF_IOC_JSON="$IOC_JSON"
if [ -n "$PARSERS_DIR" ]; then
    export NANO_PARSERS_DIR="$PARSERS_DIR"
fi

# Ensure ClickHouse is explicitly disabled for nanosiem-search
unset CLICKHOUSE_URL || true

if [ "$STANDALONE" -eq 1 ]; then
    MODE_LABEL="standalone"
    echo -e "${CYAN}Mode:${NC}           --standalone (ZERO ClickHouse, ZERO PostgreSQL, ZERO Vector)"
else
    if postgres_is_reachable "$DATABASE_URL"; then
        MODE_LABEL="postgres"
        echo -e "${CYAN}Mode:${NC}           UI + PostgreSQL (ZERO ClickHouse, ZERO Vector)"
        # Load/generate dev JWT secret matching scripts/start-microservices-dev.sh
        DEV_SECRETS_FILE="${NANO_DEV_SECRETS_FILE:-$ROOT_DIR/.nano-dev-secrets}"
        if [ -z "${JWT_SECRET:-}" ]; then
            if [ ! -f "$DEV_SECRETS_FILE" ]; then
                (umask 077; {
                    printf 'DEV_JWT_SECRET=%s\n' "$(openssl rand -hex 32)"
                    printf 'DEV_VECTOR_AUTH_TOKEN=%s\n' "$(openssl rand -hex 24)"
                } > "$DEV_SECRETS_FILE")
                echo -e "${YELLOW}Generated dev secrets in ${DEV_SECRETS_FILE}${NC}"
            fi
            # shellcheck disable=SC1090
            . "$DEV_SECRETS_FILE"
            export JWT_SECRET="${JWT_SECRET:-$DEV_JWT_SECRET}"
        fi
        export AUTH_ENABLED="${AUTH_ENABLED:-true}"
        export NANOSIEM_ALLOW_DEFAULT_KEYS="${NANOSIEM_ALLOW_DEFAULT_KEYS:-true}"
        export NANOSIEM_DEV_MODE="${NANOSIEM_DEV_MODE:-true}"
    elif [ "$REQUIRE_POSTGRES" -eq 1 ]; then
        echo -e "${RED}PostgreSQL is not reachable at ${DATABASE_URL} (--require-postgres set).${NC}" >&2
        exit 1
    else
        MODE_LABEL="standalone"
        echo -e "${YELLOW}PostgreSQL not reachable at ${DATABASE_URL} — falling back to --standalone mode.${NC}"
        echo -e "${CYAN}Mode:${NC}           standalone fallback (ZERO ClickHouse, ZERO PostgreSQL, ZERO Vector)"
    fi
fi

# Build binaries (memory-capped via scripts/capped-run.sh)
if [ "$BUILD_PROFILE" = "release" ]; then
    CARGO_PROFILE_FLAG="--release"
    TARGET_SUBDIR="release"
else
    CARGO_PROFILE_FLAG=""
    TARGET_SUBDIR="debug"
fi

INGEST_BIN="$ROOT_DIR/target/${TARGET_SUBDIR}/nano-spool"
SEARCH_BIN="$ROOT_DIR/target/${TARGET_SUBDIR}/nanosiem-search"
API_BIN="$ROOT_DIR/target/${TARGET_SUBDIR}/nanosiem-api"
JOBS_BIN="$ROOT_DIR/target/${TARGET_SUBDIR}/nanosiem-jobs"
CONNECTOR_BIN="$ROOT_DIR/target/${TARGET_SUBDIR}/nano-connector-runner"
MIGRATOR_BIN="$ROOT_DIR/target/${TARGET_SUBDIR}/clickhouse_migrator"

# In --with-ui Postgres mode, start nanosiem-jobs and nano-connector-runner by default unless disabled.
if [ "$WITH_UI" -eq 1 ] && [ "$NO_JOBS" -eq 0 ] && [ "$MODE_LABEL" = "postgres" ]; then
    WITH_JOBS=1
fi
if [ "$WITH_UI" -eq 1 ] && [ "$NO_CONNECTOR" -eq 0 ] && [ "$MODE_LABEL" = "postgres" ]; then
    WITH_CONNECTOR=1
fi

BUILD_PKGS=(-p nano-spool -p nanosiem-search)
NEED_BUILD=0
if [ "$NO_BUILD" -eq 0 ] || [ ! -x "$INGEST_BIN" ] || [ ! -x "$SEARCH_BIN" ]; then
    NEED_BUILD=1
fi
if [ "$MODE_LABEL" = "postgres" ] && { [ "$WITH_UI" -eq 1 ] || [ "$WITH_JOBS" -eq 1 ]; }; then
    BUILD_PKGS+=(-p nanosiem-api)
    if [ "$NO_BUILD" -eq 0 ] || [ ! -x "$API_BIN" ] || [ ! -x "$JOBS_BIN" ] || [ ! -x "$MIGRATOR_BIN" ]; then
        NEED_BUILD=1
    fi
fi
if [ "$MODE_LABEL" = "postgres" ] && [ "$WITH_CONNECTOR" -eq 1 ]; then
    BUILD_PKGS+=(-p nano-connector)
    if [ "$NO_BUILD" -eq 0 ] || [ ! -x "$CONNECTOR_BIN" ]; then
        NEED_BUILD=1
    fi
fi

if [ "$NEED_BUILD" -eq 0 ]; then
    echo -e "${GREEN}Using existing ${TARGET_SUBDIR} binaries (--no-build)${NC}"
else
    echo -e "${YELLOW}Building ${BUILD_PKGS[*]} (${TARGET_SUBDIR})...${NC}"
    # shellcheck disable=SC2086
    "$ROOT_DIR/scripts/capped-run.sh" cargo build $CARGO_PROFILE_FLAG "${BUILD_PKGS[@]}"
    echo -e "${GREEN}Build complete.${NC}"
fi

# Run PostgreSQL-only schema migrations cleanly before booting Postgres-backed services.
if [ "$MODE_LABEL" = "postgres" ] && [ "$SKIP_MIGRATE" -eq 0 ] && [ -x "$MIGRATOR_BIN" ]; then
    echo -e "${YELLOW}Running PostgreSQL-only schema migrations (ClickHouse skipped)...${NC}"
    if ! NANO_OCSF_DATA_DIR="$DATA_DIR" \
        NANO_SCHEMA_PROFILE="${NANO_SCHEMA_PROFILE:-ocsf}" \
        DATABASE_URL="$DATABASE_URL" \
        RUST_LOG="${RUST_LOG:-info}" \
        "$MIGRATOR_BIN" > "$LOG_DIR/migrator.log" 2>&1; then
        echo -e "${RED}PostgreSQL schema migration failed. Last 30 lines of ${LOG_DIR}/migrator.log:${NC}" >&2
        tail -n 30 "$LOG_DIR/migrator.log" >&2 || true
        exit 1
    fi
    echo -e "  PostgreSQL schema migrations ${GREEN}OK${NC}"
fi

# 1. Start nano-spool serve
DEV_INGEST_TOKEN="${NANO_INGEST_TOKEN:-dev-local-token}"
DEV_INTERNAL_TOKEN="${NANO_INTERNAL_CONTROL_TOKEN:-dev-local-internal-control-token}"
INGEST_ARGS=(
    serve
    --addr "127.0.0.1:${INGEST_PORT}"
    --out-dir "$DATA_DIR"
    --enrich
    --flush-secs "$FLUSH_SECS"
    --wal true
    --compact-threshold "$COMPACT_THRESHOLD"
    --l2-compact-threshold "$L2_COMPACT_THRESHOLD"
    --retention-days "$RETENTION_DAYS"
    --gc-grace-secs "$GC_GRACE_SECS"
    --orphan-min-age-secs "$ORPHAN_MIN_AGE_SECS"
    --max-data-bytes "$MAX_DATA_BYTES"
)
if [ -n "$MAX_WAL_BYTES" ]; then
    INGEST_ARGS+=(--max-wal-bytes "$MAX_WAL_BYTES")
fi
if [ -n "$PARSERS_DIR" ]; then
    INGEST_ARGS+=(--parsers-dir "$PARSERS_DIR")
fi
if [ -n "$IPINFO_MMDB" ]; then
    INGEST_ARGS+=(--ipinfo-mmdb "$IPINFO_MMDB")
fi
if [ -n "$IOC_JSON" ]; then
    INGEST_ARGS+=(--ioc-json "$IOC_JSON")
fi

echo -e "${YELLOW}Starting nano-spool serve on 127.0.0.1:${INGEST_PORT}...${NC}"
FORGE_PROFILES_DIR="${NANO_FORGE_PROFILES_DIR:-${DATA_DIR}/forge-profiles}"
mkdir -p "$FORGE_PROFILES_DIR"
# NAN-6097: nano-spool reads SENTRY_DSN (no nanosiem-core dep). Forward NANO_SENTRY_DSN
# scoped to nano-spool only so nanosiem-api/jobs/search don't double-report via both SDKs.
INGEST_SENTRY_DSN="${SENTRY_DSN:-${NANO_SENTRY_DSN:-}}"
INGEST_SENTRY_ENV="${SENTRY_ENVIRONMENT:-${NANO_SENTRY_ENVIRONMENT:-local}}"
INGEST_SENTRY_REL="${SENTRY_RELEASE:-${NANO_SENTRY_RELEASE:-}}"
NANO_OCSF_DATA_DIR="$DATA_DIR" \
NANO_FORGE_PROFILES_DIR="$FORGE_PROFILES_DIR" \
NANO_PARSERS_DIR="$PARSERS_DIR" \
NANO_ENRICHMENT_FEEDS_DIR="$ENRICHMENT_FEEDS_DIR" \
NANO_OCSF_ENRICHMENT_FEEDS_DIR="$ENRICHMENT_FEEDS_DIR" \
NANO_OCSF_IPINFO_MMDB="$IPINFO_MMDB" \
NANO_OCSF_IOC_JSON="$IOC_JSON" \
NANO_INGEST_TOKEN="$DEV_INGEST_TOKEN" \
NANO_INTERNAL_CONTROL_TOKEN="$DEV_INTERNAL_TOKEN" \
NANO_OCSF_DISK_HIGH_WATER_PCT="${NANO_OCSF_DISK_HIGH_WATER_PCT:-98}" \
NANO_OCSF_DISK_LOW_WATER_PCT="${NANO_OCSF_DISK_LOW_WATER_PCT:-95}" \
NANO_OCSF_DISK_EMERGENCY_PAUSE_PCT="${NANO_OCSF_DISK_EMERGENCY_PAUSE_PCT:-99}" \
SENTRY_DSN="$INGEST_SENTRY_DSN" \
SENTRY_ENVIRONMENT="$INGEST_SENTRY_ENV" \
SENTRY_RELEASE="$INGEST_SENTRY_REL" \
RUST_LOG="${RUST_LOG:-info}" \
    "$INGEST_BIN" "${INGEST_ARGS[@]}" \
    > "$LOG_DIR/ingest.log" 2>&1 &
INGEST_PID=$!

# 2. Start nanosiem-search (ClickHouse OFF, Vector OFF)
echo -e "${YELLOW}Starting nanosiem-search on 127.0.0.1:${SEARCH_PORT} (NANO_OCSF_DATA_DIR=${DATA_DIR})...${NC}"
if [ "$MODE_LABEL" = "standalone" ]; then
    SEARCH_PORT="$SEARCH_PORT" \
    LOOKUP_STORAGE_BACKEND="$LOOKUP_STORAGE_BACKEND" \
    NANO_OCSF_DATA_DIR="$DATA_DIR" \
    NANO_OCSF_SCRATCH_DIR="$SCRATCH_DIR" \
    NANO_CACHE_DIR="${SCRATCH_DIR}/nvme_cache" \
    NANO_CACHE_MAX_BYTES="$CACHE_MAX_BYTES" \
    NANO_OCSF_INGEST_URL="http://127.0.0.1:${INGEST_PORT}" \
    NANO_OCSF_INGEST_URLS="http://127.0.0.1:${INGEST_PORT}" \
    NANO_INGEST_TOKEN="$DEV_INGEST_TOKEN" \
    NANO_INTERNAL_CONTROL_TOKEN="$DEV_INTERNAL_TOKEN" \
    NANO_OCSF_DUCKDB_MAX_TEMP_SIZE="$DUCKDB_MAX_TEMP_SIZE" \
    NANO_OCSF_STANDALONE=1 \
    AUTH_ENABLED=false \
    CORS_ORIGINS="$CORS_ORIGINS" \
    RUST_LOG="${RUST_LOG:-info}" \
        "$SEARCH_BIN" \
        > "$LOG_DIR/search.log" 2>&1 &
    SEARCH_PID=$!
else
    SEARCH_PORT="$SEARCH_PORT" \
    LOOKUP_STORAGE_BACKEND="$LOOKUP_STORAGE_BACKEND" \
    NANO_OCSF_DATA_DIR="$DATA_DIR" \
    NANO_OCSF_SCRATCH_DIR="$SCRATCH_DIR" \
    NANO_CACHE_DIR="${SCRATCH_DIR}/nvme_cache" \
    NANO_CACHE_MAX_BYTES="$CACHE_MAX_BYTES" \
    NANO_OCSF_INGEST_URL="http://127.0.0.1:${INGEST_PORT}" \
    NANO_OCSF_INGEST_URLS="http://127.0.0.1:${INGEST_PORT}" \
    NANO_INGEST_TOKEN="$DEV_INGEST_TOKEN" \
    NANO_INTERNAL_CONTROL_TOKEN="$DEV_INTERNAL_TOKEN" \
    NANO_OCSF_DUCKDB_MAX_TEMP_SIZE="$DUCKDB_MAX_TEMP_SIZE" \
    NANO_OCSF_STANDALONE=0 \
    DATABASE_URL="$DATABASE_URL" \
    JWT_SECRET="${JWT_SECRET:-}" \
    AUTH_ENABLED="$AUTH_ENABLED" \
    NANOSIEM_ALLOW_DEFAULT_KEYS="$NANOSIEM_ALLOW_DEFAULT_KEYS" \
    NANOSIEM_DEV_MODE="$NANOSIEM_DEV_MODE" \
    CORS_ORIGINS="$CORS_ORIGINS" \
    RUST_LOG="${RUST_LOG:-info}" \
        "$SEARCH_BIN" \
        > "$LOG_DIR/search.log" 2>&1 &
    SEARCH_PID=$!
fi

wait_for_health() {
    local name="$1"
    local url="$2"
    local pid="$3"
    local log_file="$4"
    local retries=0
    local max_retries=60

    printf "  Waiting for %s (%s)" "$name" "$url"
    while [ "$retries" -lt "$max_retries" ]; do
        if ! kill -0 "$pid" 2>/dev/null; then
            echo -e " ${RED}EXITED${NC}"
            echo -e "${RED}${name} exited prematurely. Last 30 lines of ${log_file}:${NC}" >&2
            tail -n 30 "$log_file" >&2 || true
            return 1
        fi
        if curl -sf "$url" >/dev/null 2>&1; then
            echo -e " ${GREEN}OK${NC}"
            return 0
        fi
        printf "."
        sleep 0.5
        retries=$((retries + 1))
    done
    echo -e " ${RED}TIMEOUT${NC}"
    tail -n 30 "$log_file" >&2 || true
    return 1
}

wait_for_health "nano-spool ingest" "http://127.0.0.1:${INGEST_PORT}/health" "$INGEST_PID" "$LOG_DIR/ingest.log"
wait_for_health "nanosiem-search" "http://127.0.0.1:${SEARCH_PORT}/health" "$SEARCH_PID" "$LOG_DIR/search.log"

if [ "$WITH_UI" -eq 1 ]; then
    if [ "$MODE_LABEL" = "postgres" ]; then
        echo -e "${YELLOW}Starting nanosiem-api on 127.0.0.1:${API_PORT} (PostgreSQL + nano-ocsf, ZERO ClickHouse/Vector)...${NC}"
        API_HOST="127.0.0.1" \
        API_PORT="$API_PORT" \
        NANO_PIPE_PREVIEW_ENABLED="${NANO_PIPE_PREVIEW_ENABLED:-true}" \
        LOOKUP_STORAGE_BACKEND="$LOOKUP_STORAGE_BACKEND" \
        NANO_PARSERS_DIR="$PARSERS_DIR" \
        NANO_FORGE_PROFILES_DIR="$FORGE_PROFILES_DIR" \
        NANO_ETCH_AUTO_HEAL_ENABLED="${NANO_ETCH_AUTO_HEAL_ENABLED:-}" \
        NANO_OCSF_DATA_DIR="$DATA_DIR" \
        NANO_OCSF_SCRATCH_DIR="$SCRATCH_DIR" \
        NANO_CACHE_DIR="${SCRATCH_DIR}/nvme_cache" \
        NANO_CACHE_MAX_BYTES="$CACHE_MAX_BYTES" \
        NANO_LICENSE_WITNESS_DIR="$LICENSE_WITNESS_DIR" \
        NANO_ENRICHMENT_FEEDS_DIR="$ENRICHMENT_FEEDS_DIR" \
        NANO_OCSF_ENRICHMENT_FEEDS_DIR="$ENRICHMENT_FEEDS_DIR" \
        NANO_OCSF_INGEST_URL="http://127.0.0.1:${INGEST_PORT}" \
        NANO_OCSF_INGEST_URLS="http://127.0.0.1:${INGEST_PORT}" \
        NANO_INGEST_PUBLIC_BASE_URL="${NANO_INGEST_PUBLIC_BASE_URL:-http://localhost:${INGEST_PORT}}" \
        NANO_INGEST_HEC_PORT="${NANO_INGEST_HEC_PORT:-${INGEST_PORT}}" \
        NANO_INGEST_TOKEN="$DEV_INGEST_TOKEN" \
        NANO_INTERNAL_CONTROL_TOKEN="$DEV_INTERNAL_TOKEN" \
        NANO_OCSF_DUCKDB_MAX_TEMP_SIZE="$DUCKDB_MAX_TEMP_SIZE" \
        NANO_SCHEMA_PROFILE="${NANO_SCHEMA_PROFILE:-ocsf}" \
        DATABASE_URL="$DATABASE_URL" \
        REDIS_URL="${REDIS_URL:-}" \
        JWT_SECRET="${JWT_SECRET:-}" \
        AUTH_ENABLED="$AUTH_ENABLED" \
        NANOSIEM_ALLOW_DEFAULT_KEYS="$NANOSIEM_ALLOW_DEFAULT_KEYS" \
        NANOSIEM_DEV_MODE="$NANOSIEM_DEV_MODE" \
        NANOSIEM_ENCRYPTION_KEY="${NANOSIEM_ENCRYPTION_KEY:-}" \
        NANO_AGENTLANE_INTERNAL_CIDRS="${NANO_AGENTLANE_INTERNAL_CIDRS:-10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,fc00::/7}" \
        SEARCH_SERVICE_URL="http://127.0.0.1:${SEARCH_PORT}" \
        INGEST_SERVICE_URL="http://127.0.0.1:${INGEST_PORT}/health" \
        CORS_ORIGINS="$CORS_ORIGINS" \
        RUST_LOG="${RUST_LOG:-info}" \
            "$API_BIN" \
            > "$LOG_DIR/api.log" 2>&1 &
        API_PID=$!
        wait_for_health "nanosiem-api" "http://127.0.0.1:${API_PORT}/health" "$API_PID" "$LOG_DIR/api.log"
    else
        echo -e "${YELLOW}--with-ui in --standalone mode skips nanosiem-api (no Postgres). Starting Vite UI on :${UI_PORT}...${NC}"
    fi
fi

if [ "$WITH_JOBS" -eq 1 ]; then
    if [ "$MODE_LABEL" = "postgres" ]; then
        echo -e "${YELLOW}Starting nanosiem-jobs on 127.0.0.1:${JOBS_PORT} (PostgreSQL + nano-ocsf, LOOKUP_STORAGE_BACKEND=${LOOKUP_STORAGE_BACKEND})...${NC}"
        JOBS_PORT="$JOBS_PORT" \
        JOBS_BIND_ADDR="127.0.0.1" \
        LEADER_ELECTION_ENABLED="true" \
        LOOKUP_STORAGE_BACKEND="$LOOKUP_STORAGE_BACKEND" \
        NANO_PARSERS_DIR="$PARSERS_DIR" \
        NANO_FORGE_PROFILES_DIR="$FORGE_PROFILES_DIR" \
        NANO_ETCH_AUTO_HEAL_ENABLED="${NANO_ETCH_AUTO_HEAL_ENABLED:-}" \
        NANO_OCSF_DATA_DIR="$DATA_DIR" \
        NANO_OCSF_SCRATCH_DIR="$SCRATCH_DIR" \
        NANO_CACHE_DIR="${SCRATCH_DIR}/nvme_cache" \
        NANO_CACHE_MAX_BYTES="$CACHE_MAX_BYTES" \
        NANO_LICENSE_WITNESS_DIR="$LICENSE_WITNESS_DIR" \
        NANO_ENRICHMENT_FEEDS_DIR="$ENRICHMENT_FEEDS_DIR" \
        NANO_OCSF_ENRICHMENT_FEEDS_DIR="$ENRICHMENT_FEEDS_DIR" \
        NANO_OCSF_INGEST_URL="http://127.0.0.1:${INGEST_PORT}" \
        NANO_OCSF_INGEST_URLS="http://127.0.0.1:${INGEST_PORT}" \
        NANO_INGEST_PUBLIC_BASE_URL="${NANO_INGEST_PUBLIC_BASE_URL:-http://localhost:${INGEST_PORT}}" \
        NANO_INGEST_HEC_PORT="${NANO_INGEST_HEC_PORT:-${INGEST_PORT}}" \
        NANO_INGEST_TOKEN="$DEV_INGEST_TOKEN" \
        NANO_INTERNAL_CONTROL_TOKEN="$DEV_INTERNAL_TOKEN" \
        NANO_OCSF_DUCKDB_MAX_TEMP_SIZE="$DUCKDB_MAX_TEMP_SIZE" \
        NANO_SCHEMA_PROFILE="${NANO_SCHEMA_PROFILE:-ocsf}" \
        DATABASE_URL="$DATABASE_URL" \
        REDIS_URL="${REDIS_URL:-}" \
        JWT_SECRET="${JWT_SECRET:-}" \
        NANOSIEM_ALLOW_DEFAULT_KEYS="$NANOSIEM_ALLOW_DEFAULT_KEYS" \
        NANOSIEM_DEV_MODE="$NANOSIEM_DEV_MODE" \
        NANOSIEM_ENCRYPTION_KEY="${NANOSIEM_ENCRYPTION_KEY:-}" \
        NANO_AGENTLANE_INTERNAL_CIDRS="${NANO_AGENTLANE_INTERNAL_CIDRS:-10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,fc00::/7}" \
        SEARCH_SERVICE_URL="http://127.0.0.1:${SEARCH_PORT}" \
        NANO_HUNTS_RUNNER_CIDR="${NANO_OCSF_HUNTS_RUNNER_CIDR:-127.0.0.1/32}" \
        RUST_LOG="${RUST_LOG:-info}" \
            "$JOBS_BIN" \
            > "$LOG_DIR/jobs.log" 2>&1 &
        JOBS_PID=$!
        wait_for_health "nanosiem-jobs" "http://127.0.0.1:${JOBS_PORT}/health" "$JOBS_PID" "$LOG_DIR/jobs.log"
    else
        echo -e "${YELLOW}--with-jobs in --standalone mode skipped (requires PostgreSQL).${NC}"
    fi
fi

if [ "$WITH_CONNECTOR" -eq 1 ]; then
    if [ "$MODE_LABEL" = "postgres" ]; then
        if [ -z "${NANOSIEM_ENCRYPTION_KEY:-}" ] && [ -z "${NANOSIEM_ENCRYPTION_KEY_FILE:-}" ]; then
            echo -e "${YELLOW}Skipping nano-connector-runner (NANOSIEM_ENCRYPTION_KEY not set — Cloud Pull requires the API credential key).${NC}"
        elif [ ! -x "$CONNECTOR_BIN" ]; then
            echo -e "${YELLOW}Skipping nano-connector-runner (${CONNECTOR_BIN} not found).${NC}"
        else
            echo -e "${YELLOW}Starting nano-connector-runner (Cloud Pull Supervisor + SaaS connectors -> http://127.0.0.1:${INGEST_PORT})...${NC}"
            DATABASE_URL="$DATABASE_URL" \
            NANOSIEM_ENCRYPTION_KEY="${NANOSIEM_ENCRYPTION_KEY:-}" \
            NANOSIEM_ENCRYPTION_KEY_FILE="${NANOSIEM_ENCRYPTION_KEY_FILE:-}" \
            NANO_OCSF_DATA_DIR="$DATA_DIR" \
            NANO_OCSF_INGEST_URL="http://127.0.0.1:${INGEST_PORT}" \
            NANO_OCSF_INGEST_URLS="http://127.0.0.1:${INGEST_PORT}" \
            NANO_INGEST_TOKEN="$DEV_INGEST_TOKEN" \
            NANO_CLOUD_PULL_ENABLED="${NANO_CLOUD_PULL_ENABLED:-true}" \
            NANO_CLOUD_PULL_POLL_SECS="${NANO_CLOUD_PULL_POLL_SECS:-3}" \
            NANO_CONNECTOR_SECCOMP="${NANO_CONNECTOR_SECCOMP:-prefer}" \
            NANO_CONNECTOR_CGROUP="${NANO_CONNECTOR_CGROUP:-prefer}" \
            CONNECTOR_ALLOW_HTTP_INGEST="1" \
            RUST_LOG="${RUST_LOG:-info}" \
                "$CONNECTOR_BIN" \
                > "$LOG_DIR/connector-runner.log" 2>&1 &
            CONNECTOR_PID=$!
            sleep 1
            if kill -0 "$CONNECTOR_PID" 2>/dev/null; then
                echo -e "  nano-connector-runner ${GREEN}OK${NC} (PID ${CONNECTOR_PID})"
            else
                echo -e "  ${RED}nano-connector-runner exited prematurely. Last 20 lines of ${LOG_DIR}/connector-runner.log:${NC}" >&2
                tail -n 20 "$LOG_DIR/connector-runner.log" >&2 || true
                CONNECTOR_PID=""
            fi
        fi
    else
        echo -e "${YELLOW}--with-connector in --standalone mode skipped (requires PostgreSQL).${NC}"
    fi
fi

if [ "$WITH_UI" -eq 1 ]; then
    echo -e "${YELLOW}Starting nanosiem-web Vite UI on http://localhost:${UI_PORT}...${NC}"
    (cd "$ROOT_DIR/nanosiem-web" && VITE_EDITION="${VITE_EDITION:-open}" npm run dev -- --host --port "$UI_PORT") \
        > "$LOG_DIR/web.log" 2>&1 &
    UI_PID=$!
    wait_for_health "nanosiem-web UI" "http://localhost:${UI_PORT}/" "$UI_PID" "$LOG_DIR/web.log"
fi

BLASTER_BIN="./target/release/log-blaster"
if [ ! -x "$ROOT_DIR/target/release/log-blaster" ]; then
    BLASTER_BIN="cargo run --release -p log-blaster --"
fi

NOW_START="$(date -u -v-1H +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d '1 hour ago' +%Y-%m-%dT%H:%M:%SZ)"
NOW_END="$(date -u -v+1H +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d '1 hour' +%Y-%m-%dT%H:%M:%SZ)"

echo ""
echo -e "${GREEN}================================================================${NC}"
echo -e "${BOLD}${GREEN}nano-ocsf Live Dev Stack Ready! (ClickHouse OFF, Vector OFF)${NC}"
echo -e "${GREEN}================================================================${NC}"
echo ""
echo -e "${BLUE}Active Services:${NC}"
echo "  Ingest Front Door: http://127.0.0.1:${INGEST_PORT}  (PID ${INGEST_PID}, --enrich, WAL=on, flush=${FLUSH_SECS}s, l1=${COMPACT_THRESHOLD}, l2=${L2_COMPACT_THRESHOLD}, ttl=${RETENTION_DAYS}d, gc_grace=${GC_GRACE_SECS}s, max_data=${MAX_DATA_BYTES}B)"
if [ -n "$IPINFO_MMDB" ]; then
    echo "  IPinfo MMDB Feed:  ${IPINFO_MMDB} (hot-reload)"
fi
if [ -n "$IOC_JSON" ]; then
    echo "  IOC JSON Feed:     ${IOC_JSON} (hot-reload)"
fi
echo "  Search Service:    http://127.0.0.1:${SEARCH_PORT}   (PID ${SEARCH_PID}, mode=${MODE_LABEL}, lookup=${LOOKUP_STORAGE_BACKEND})"
if [ -n "$API_PID" ]; then
    echo "  API Service:       http://127.0.0.1:${API_PORT}   (PID ${API_PID})"
fi
if [ -n "$JOBS_PID" ]; then
    echo "  Jobs Scheduler:    http://127.0.0.1:${JOBS_PORT}   (PID ${JOBS_PID}, Tier-0/1 detections, SOAR, reports)"
fi
if [ -n "$CONNECTOR_PID" ]; then
    echo "  Connector Runner:  PID ${CONNECTOR_PID}   (Cloud Pull Supervisor + SaaS connectors -> :${INGEST_PORT})"
fi
echo "  Data Directory:    ${DATA_DIR}"
echo "  Scratch Directory: ${SCRATCH_DIR}"
echo "  License Witness:   ${LICENSE_WITNESS_DIR}"
echo "  Enrichment Feeds:  ${ENRICHMENT_FEEDS_DIR}"
if [ -n "$PARSERS_DIR" ]; then
    echo "  Parsers Directory: ${PARSERS_DIR}"
fi
echo "  Logs:              ${LOG_DIR}/{ingest,search,api,jobs,connector-runner,migrator}.log"
echo ""
echo -e "${BLUE}NanoSIEM Web UI:${NC}"
echo "  UI URL:            http://localhost:5173  (Vite proxies /api/search -> http://localhost:${SEARCH_PORT})"
if [ "$MODE_LABEL" = "postgres" ]; then
    echo "  Start UI + API:    cd nanosiem-web && npm run dev   (plus nanosiem-api on :3000 for login)"
else
    echo "  Note:              Running in --standalone (zero-Postgres). For full UI login, start Postgres"
    echo "                     and re-run without --standalone (plus nanosiem-api on :3000 & npm run dev)."
fi
echo ""
echo -e "${BLUE}Blast Live Real Telemetry with log-blaster:${NC}"
echo "  # 1. Vector HTTP JSON (POST /ingest)"
echo "  ${BLASTER_BIN} --vector http://127.0.0.1:${INGEST_PORT} --dev --token \"\${NANO_INGEST_TOKEN:-dev-local-token}\" --blast --eps 25000 --duration-secs 5"
echo ""
echo "  # 2. Splunk HEC NDJSON (POST /services/collector/event)"
echo "  ${BLASTER_BIN} --vector http://127.0.0.1:${INGEST_PORT} --hec --token \"\${NANO_INGEST_TOKEN:-dev-local-token}\" --blast --eps 25000 --duration-secs 5"
echo ""
echo "  # 3. Raw NDJSON (POST / — requires Authorization: Bearer token when NANO_INGEST_TOKEN is set;"
echo "  #    log-blaster --tenzir sends no auth header and is only for unauthenticated dev listeners)"
echo "  curl -sS -X POST http://127.0.0.1:${INGEST_PORT}/ -H \"Authorization: Bearer \${NANO_INGEST_TOKEN:-dev-local-token}\" -H 'Content-Type: application/x-ndjson' --data '{\"message\":\"hello from nano-spool\"}'"
echo ""
echo -e "${BLUE}Quick curl Sanity Checks:${NC}"
echo "  curl -s http://127.0.0.1:${SEARCH_PORT}/health | jq ."
echo "  curl -s http://127.0.0.1:${SEARCH_PORT}/ready | jq ."
echo "  curl -s -X POST http://127.0.0.1:${SEARCH_PORT}/api/search \\"
echo "    -H 'Content-Type: application/json' \\"
echo "    -d '{\"query\":\"* | stats count by class_uid\",\"time_range\":{\"start\":\"${NOW_START}\",\"end\":\"${NOW_END}\"},\"include_sql\":true}' | jq ."
echo "  curl -s -X POST http://127.0.0.1:${SEARCH_PORT}/api/search/explain \\"
echo "    -H 'Content-Type: application/json' \\"
echo "    -d '{\"query\":\"* | stats count by class_uid\",\"time_range\":{\"start\":\"${NOW_START}\",\"end\":\"${NOW_END}\"}}' | jq ."
echo "  curl -s -X POST http://127.0.0.1:${SEARCH_PORT}/api/search/field-inventory \\"
echo "    -H 'Content-Type: application/json' \\"
echo "    -d '{\"query\":\"*\",\"start\":\"${NOW_START}\",\"end\":\"${NOW_END}\"}' | jq ."
echo ""
echo -e "${YELLOW}Press Ctrl+C to stop both services cleanly.${NC}"

wait
