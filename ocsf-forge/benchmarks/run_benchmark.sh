#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Reproducible runner for the `ocsf-forge` Torture Benchmark Suite.
# Supports:
#   - 40-feed core baseline (`--suite core40`, default)
#   - 100+ feed committed curated corpus (`--suite all` / `--all`)
#   - 250-350+ feed on-demand external corpus (`--full-external`)
#   - Custom external corpus directory (`--corpus-dir <dir>`)
#   - Offline deterministic `$0` mode and provider/model-agnostic `--live` LLM mode.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
IMPORTER="${SCRIPT_DIR}/import_external_corpus.py"
GCS_TOOL="${SCRIPT_DIR}/gcs_corpus.py"
DEFAULT_CORPUS_DIR="${SCRIPT_DIR}/corpus"

MODE="deterministic"
WRITE_RESULTS="${FORGE_BENCH_WRITE_RESULTS:-0}"
PROVIDER="${FORGE_BENCH_PROVIDER:-}"
MODEL="${FORGE_BENCH_MODEL:-}"
BASE_URL="${FORGE_BENCH_BASE_URL:-}"
API_KEY="${FORGE_BENCH_API_KEY:-}"
FILTER="${FORGE_BENCH_FILTER:-}"
MAX_ROUNDS="${FORGE_BENCH_MAX_ROUNDS:-4}"
CONCURRENCY="${FORGE_BENCH_CONCURRENCY:-}"
SUITE="${FORGE_BENCH_SUITE:-}"
CORPUS_DIR="${FORGE_BENCH_CORPUS_DIR:-}"
IMPORT_EXTERNAL="0"
FULL_EXTERNAL="0"
IMPORT_ONLY="0"
GCS_BUCKET=""
GCS_VERSION="v1"
CARGO_PROFILE="release"

usage() {
  cat <<'EOF'
Usage: ocsf-forge/benchmarks/run_benchmark.sh [OPTIONS]

Modes:
  --offline, --deterministic   Run the $0 offline deterministic benchmark (default)
  --live                       Run the live LLM benchmark (provider/model-agnostic)

Corpus Selection & External Import:
  --suite <core40|all|enterprise|complete>
                               Feed suite: core40 (feeds 01..40, default), all (committed 120 feeds),
                               enterprise (committed 1,190 hardware/XDR/OT/CWPP/Google SecOps parity feeds), or complete (1,310 feeds)
  --all                        Shorthand for --suite all (runs all committed 120 feeds)
  --enterprise                 Shorthand for --suite enterprise (runs all 1,190 enterprise feeds)
  --complete                   Shorthand for --suite complete (runs corpus + enterprise_corpus = 1,310 feeds)
  --corpus-dir <path>          Override corpus directory (sets FORGE_BENCH_CORPUS_DIR, implies --suite all)
  --import-external            Refresh curated MIT/Apache-2.0 feeds (41_*..120_*) from pinned upstream SHAs, then run --suite all
  --full-external              Materialize ALL 1,000+ MIT/Apache-2.0 upstream feeds into /tmp/forge-full-corpus (or --corpus-dir), then run
  --gcs [gs://bucket]          Fetch SHA-256-verified corpus from GCS (default: gs://nano-ocsf-corpus) into /tmp/nano-ocsf-corpus, then run
  --gcs-version <ver>          GCS corpus version prefix (default: v1)
  --import-only                Run --import-external, --full-external, or --gcs without invoking cargo test

Options:
  --release                    Build/run cargo test in release profile (default; fast & avoids target/debug disk bloat)
  --debug                      Build/run cargo test in debug profile
  --write-results              Write scorecard JSON into benchmarks/results/ (deterministic mode)
  --provider <name>            Live provider: openai | openai-compat | ollama | vllm | local | melod | anthropic | gemini | escalating
  --model <id>                 Live model identifier (required in --live mode; never hardcoded)
  --base-url <url>             API base URL (e.g. http://127.0.0.1:11434/v1 for local Ollama/vLLM or gateway URL)
  --api-key-file <path>        Read API key from file (avoids process argv exposure; or set FORGE_BENCH_API_KEY)
  --filter <regex>             Regex/substring filter matching feed id or category
  --max-rounds <n>             Maximum CEGIS repair rounds in live mode (default: 4)
  --concurrency <n>            Max concurrent feed workers (default: min(cpus,4) offline, 1 live)
  -h, --help                   Show this help message

Examples:
  # 1. Fast 40-feed core baseline (updates results/deterministic_scorecard.json)
  ./ocsf-forge/benchmarks/run_benchmark.sh --offline --write-results

  # 2. Expanded 100+ feed committed corpus (core 40 + curated MIT/Apache-2.0 vendor feeds)
  ./ocsf-forge/benchmarks/run_benchmark.sh --offline --all

  # 3. Massive 250-350+ feed external benchmark on demand (auto-cleans temp clones)
  ./ocsf-forge/benchmarks/run_benchmark.sh --offline --full-external

  # 4. Run against a custom corpus directory or filter to imported feeds
  ./ocsf-forge/benchmarks/run_benchmark.sh --offline --all --filter "crowdsec|panther|tenzir|splunk"

  # 5. Live local OpenAI-compatible model (Ollama / vLLM / llama.cpp) on full external corpus
  ./ocsf-forge/benchmarks/run_benchmark.sh --live --full-external \
    --provider openai \
    --base-url http://127.0.0.1:11434/v1 \
    --model "<your-local-model>"
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --offline|--deterministic)
      MODE="deterministic"
      shift
      ;;
    --live)
      MODE="live"
      shift
      ;;
    --suite)
      [[ $# -ge 2 ]] || { echo "error: --suite requires an argument (core40|all|enterprise|complete)" >&2; exit 2; }
      SUITE="$2"
      shift 2
      ;;
    --all)
      SUITE="all"
      shift
      ;;
    --enterprise)
      SUITE="enterprise"
      shift
      ;;
    --complete)
      SUITE="complete"
      shift
      ;;
    --corpus-dir)
      [[ $# -ge 2 ]] || { echo "error: --corpus-dir requires a path" >&2; exit 2; }
      CORPUS_DIR="$2"
      shift 2
      ;;
    --import-external)
      IMPORT_EXTERNAL="1"
      shift
      ;;
    --full-external)
      FULL_EXTERNAL="1"
      shift
      ;;
    --gcs)
      if [[ $# -ge 2 && "$2" != --* ]]; then
        GCS_BUCKET="$2"
        shift 2
      else
        GCS_BUCKET="gs://nano-ocsf-corpus"
        shift
      fi
      ;;
    --gcs-version)
      [[ $# -ge 2 ]] || { echo "error: --gcs-version requires a version (e.g. v1)" >&2; exit 2; }
      GCS_VERSION="$2"
      shift 2
      ;;
    --release)
      CARGO_PROFILE="release"
      shift
      ;;
    --debug)
      CARGO_PROFILE="debug"
      shift
      ;;
    --import-only)
      IMPORT_ONLY="1"
      shift
      ;;
    --write-results)
      WRITE_RESULTS="1"
      shift
      ;;
    --provider)
      [[ $# -ge 2 ]] || { echo "error: --provider requires an argument" >&2; exit 2; }
      PROVIDER="$2"
      shift 2
      ;;
    --model)
      [[ $# -ge 2 ]] || { echo "error: --model requires an argument" >&2; exit 2; }
      MODEL="$2"
      shift 2
      ;;
    --base-url)
      [[ $# -ge 2 ]] || { echo "error: --base-url requires an argument" >&2; exit 2; }
      BASE_URL="$2"
      shift 2
      ;;
    --api-key-file)
      [[ $# -ge 2 ]] || { echo "error: --api-key-file requires a path" >&2; exit 2; }
      [[ -r "$2" ]] || { echo "error: --api-key-file is not readable: $2" >&2; exit 2; }
      API_KEY="$(tr -d '\r\n' < "$2")"
      shift 2
      ;;
    --api-key)
      echo "error: --api-key is disallowed to prevent secret exposure in process argv; use FORGE_BENCH_API_KEY env var or --api-key-file <path>" >&2
      exit 2
      ;;
    --filter)
      [[ $# -ge 2 ]] || { echo "error: --filter requires an argument" >&2; exit 2; }
      FILTER="$2"
      shift 2
      ;;
    --max-rounds)
      [[ $# -ge 2 ]] || { echo "error: --max-rounds requires an argument" >&2; exit 2; }
      MAX_ROUNDS="$2"
      shift 2
      ;;
    --concurrency)
      [[ $# -ge 2 ]] || { echo "error: --concurrency requires an argument" >&2; exit 2; }
      CONCURRENCY="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "${IMPORT_EXTERNAL}" == "1" && "${FULL_EXTERNAL}" == "1" ]]; then
  echo "error: --import-external and --full-external are mutually exclusive" >&2
  exit 2
fi

if [[ "${IMPORT_EXTERNAL}" == "1" || "${FULL_EXTERNAL}" == "1" || -n "${GCS_BUCKET}" ]]; then
  command -v python3 >/dev/null 2>&1 || {
    echo "error: python3 is required for --import-external / --full-external / --gcs" >&2
    exit 2
  }
fi

if [[ "${IMPORT_EXTERNAL}" == "1" ]]; then
  TARGET_DIR="${CORPUS_DIR:-${DEFAULT_CORPUS_DIR}}"
  echo "Refreshing curated MIT/Apache-2.0 external corpus into ${TARGET_DIR}..."
  python3 "${IMPORTER}" --tier curated --clean-imported --out-dir "${TARGET_DIR}"
  if [[ -z "${SUITE}" ]]; then
    SUITE="all"
  fi
fi

if [[ "${FULL_EXTERNAL}" == "1" ]]; then
  CORPUS_DIR="${CORPUS_DIR:-/tmp/forge-full-corpus}"
  echo "Materializing full MIT/Apache-2.0 external corpus (1,000+ feeds) into ${CORPUS_DIR}..."
  python3 "${IMPORTER}" \
    --tier full \
    --clean-imported \
    --include-core-dir "${DEFAULT_CORPUS_DIR}" \
    --out-dir "${CORPUS_DIR}"
  SUITE="all"
fi

if [[ -n "${GCS_BUCKET}" ]]; then
  CORPUS_DIR="${CORPUS_DIR:-/tmp/nano-ocsf-corpus}"
  echo "Fetching SHA-256-verified corpus from ${GCS_BUCKET}/${GCS_VERSION} into ${CORPUS_DIR}..."
  python3 "${GCS_TOOL}" fetch --bucket "${GCS_BUCKET}" --version "${GCS_VERSION}" --out-dir "${CORPUS_DIR}"
  SUITE="all"
fi

if [[ -n "${CORPUS_DIR}" && ! -d "${CORPUS_DIR}" ]]; then
  echo "error: --corpus-dir does not exist or is not a directory: ${CORPUS_DIR}" >&2
  exit 2
fi

if [[ "${IMPORT_ONLY}" == "1" ]]; then
  if [[ "${IMPORT_EXTERNAL}" != "1" && "${FULL_EXTERNAL}" != "1" && -z "${GCS_BUCKET}" ]]; then
    echo "error: --import-only requires --import-external, --full-external, or --gcs" >&2
    exit 2
  fi
  exit 0
fi

run_cargo() {
  if [[ -x "${REPO_ROOT}/scripts/capped-run.sh" ]]; then
    "${REPO_ROOT}/scripts/capped-run.sh" cargo "$@"
  else
    cargo "$@"
  fi
}

cd "${REPO_ROOT}"

CARGO_PROFILE_ARGS=()
if [[ "${CARGO_PROFILE}" == "release" ]]; then
  CARGO_PROFILE_ARGS=(--release)
fi

if [[ -n "${CONCURRENCY}" ]]; then
  export FORGE_BENCH_CONCURRENCY="${CONCURRENCY}"
fi
if [[ -n "${CORPUS_DIR}" ]]; then
  export FORGE_BENCH_CORPUS_DIR="${CORPUS_DIR}"
fi
if [[ -n "${SUITE}" ]]; then
  export FORGE_BENCH_SUITE="${SUITE}"
fi

EFFECTIVE_SUITE="${SUITE:-$([[ -n "${CORPUS_DIR}" ]] && echo "all" || echo "core40")}"

if [[ "${MODE}" == "deterministic" ]]; then
  export FORGE_BENCH_WRITE_RESULTS="${WRITE_RESULTS}"
  if [[ -n "${FILTER}" ]]; then
    export FORGE_BENCH_FILTER="${FILTER}"
  fi
  echo "Running ocsf-forge deterministic torture benchmark (suite=${EFFECTIVE_SUITE}, corpus=${CORPUS_DIR:-default}, profile=${CARGO_PROFILE})..."
  run_cargo test "${CARGO_PROFILE_ARGS[@]}" --offline -p ocsf-forge --test torture_benchmark -- --nocapture
else
  if [[ -z "${PROVIDER}" ]]; then
    echo "error: --live requires --provider or FORGE_BENCH_PROVIDER" >&2
    exit 2
  fi
  if [[ "${PROVIDER}" != "escalating" && -z "${MODEL}" ]]; then
    echo "error: --live requires --model or FORGE_BENCH_MODEL (zero hardcoded LLM names)" >&2
    exit 2
  fi
  export FORGE_BENCH_LIVE="1"
  export FORGE_BENCH_PROVIDER="${PROVIDER}"
  if [[ -n "${MODEL}" ]]; then
    export FORGE_BENCH_MODEL="${MODEL}"
  fi
  if [[ -n "${BASE_URL}" ]]; then
    export FORGE_BENCH_BASE_URL="${BASE_URL}"
  fi
  if [[ -n "${API_KEY}" ]]; then
    export FORGE_BENCH_API_KEY="${API_KEY}"
  fi
  if [[ -n "${FILTER}" ]]; then
    export FORGE_BENCH_FILTER="${FILTER}"
  fi
  export FORGE_BENCH_MAX_ROUNDS="${MAX_ROUNDS}"

  echo "Running ocsf-forge live LLM torture benchmark (suite=${EFFECTIVE_SUITE}, provider=${PROVIDER}, model=${MODEL:-escalating}, max_rounds=${MAX_ROUNDS}, profile=${CARGO_PROFILE})..."
  run_cargo test "${CARGO_PROFILE_ARGS[@]}" --offline -p ocsf-forge --test torture_benchmark -- --ignored live_llm_torture_benchmark --nocapture
fi
