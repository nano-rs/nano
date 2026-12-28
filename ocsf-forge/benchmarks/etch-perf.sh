#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# NAN-6180: reproducible performance baseline for Etch and the shipped parsers.
# Reads the repo; writes only to --out and target/.
#
#   ocsf-forge/benchmarks/etch-perf.sh --out DIR [--etch-cache FILE] [--no-build]
#                                      [--only hot,lane,compile,forge,deploy,fingerprint]
#
#   hot          per-event time and allocations: shipped, Etch and garbage input
#   lane         per-transform VRL cost of the rendered HTTP lane, few and all parsers
#   compile      VRL compile cost against live locals
#   forge        parser synthesis latency
#   deploy       cold / warm tree render
#   fingerprint  compile results, diagnostics and masked outputs, for diffing two builds
#
# Compare two runs (give both the same --etch-cache so they time the same parsers):
#   python3 -I ocsf-forge/benchmarks/etch_perf_summary.py AFTER BEFORE
#   diff BEFORE/fingerprint.txt AFTER/fingerprint.txt
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="" CACHE="" BUILD=1 ONLY=hot,lane,compile,forge,deploy,fingerprint
while [ $# -gt 0 ]; do case "$1" in
  --out) OUT="$2"; shift 2;; --etch-cache) CACHE="$2"; shift 2;;
  --no-build) BUILD=0; shift;; --only) ONLY="$2"; shift 2;;
  *) echo "unknown option $1" >&2; exit 2;; esac; done
[ -n "$OUT" ] || { echo "--out DIR is required" >&2; exit 2; }
mkdir -p "$OUT/lane"; OUT="$(cd "$OUT" && pwd)"; CACHE="${CACHE:-$OUT/etch-parsers.json}"
cd "$REPO"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
EX="${CARGO_TARGET_DIR:-$REPO/target}/release/examples"; BIN="$EX/etch_harness"
want() { [[ ",$ONLY," == *",$1,"* ]]; }
if [ "$BUILD" = 1 ]; then
  ./scripts/capped-run.sh cargo build --release --locked -p ocsf-forge --example etch_harness
  ./scripts/capped-run.sh cargo build --release --locked -p nanosiem-parsers --example parser_deploy_profile --example vector_stage_profile
fi
pids=(); bg() { "$@" & pids+=($!); }
join() { local p rc=0; for p in ${pids[@]+"${pids[@]}"}; do wait "$p" || rc=1; done; pids=(); return $rc; }
to() { local f="$1"; shift; "$@" > "$f"; }
{ git rev-parse HEAD; git status --short | head; rustc --version; uptime; } > "$OUT/env.txt" 2>&1 || true
[ -s "$CACHE" ] || "$BIN" cache "$REPO" --etch-cache "$CACHE"

if want hot; then
  for i in 0 1 2; do bg to "$OUT/hot-shipped$i.jsonl" "$BIN" hot "$REPO" --ms 200 --group shipped --part "$i/3"; done
  bg to "$OUT/hot-etch.jsonl" "$BIN" hot "$REPO" --ms 200 --group etch --etch-cache "$CACHE"
  join
fi

# These share a source_type with another shipped parser; a deploy refuses the pair.
SETS="$OUT/sets"; rm -rf "$SETS"; mkdir -p "$SETS/all" "$SETS/few"
for p in deploy/parsers-ocsf/*/; do
  n=$(basename "$p")
  case $n in windows_event_text|windows_event_xml|windows_sysmon) ;; *) ln -s "$REPO/deploy/parsers-ocsf/$n" "$SETS/all/$n";; esac
done
for n in aws_guardduty aws_vpc_flow azure_signin checkpoint cisco_asa aws_cloudtrail okta zscaler_zia; do
  [ ! -d "$SETS/all/$n" ] || ln -s "$REPO/deploy/parsers-ocsf/$n" "$SETS/few/$n"
done
deploy() {
  local n; n="$(find "$SETS/$1" -mindepth 1 -maxdepth 1 | wc -l | tr -d ' ')"
  "$EX/parser_deploy_profile" "$SETS/$1" config/vector "$n" --emit "$OUT/rendered-$1" > "$OUT/deploy-$1.jsonl"
}
if want deploy || want lane; then deploy all; deploy few; fi
if want compile; then "$BIN" compile "$REPO" > "$OUT/compile.jsonl"; fi
if want forge; then
  for f in 01 20 23 '(04|29)'; do bg to "$OUT/forge-${f//[^0-9]/}.jsonl" "$BIN" forge "$REPO" --filter "^${f}_"; done
  join
fi
if want lane; then
  for n in okta aws_cloudtrail cisco_asa zscaler_zia; do
    "$BIN" samples "$REPO" "$n" > "$OUT/lane/$n.json"
    # Two at a time: running all of them at once inflates the timings by about 40%.
    for s in all few; do bg to "$OUT/lane/$n-$s.txt" "$EX/vector_stage_profile" config/vector "$OUT/rendered-$s" "$OUT/lane/$n.json" "$n" 300; done
    join
  done
  "$BIN" prepare "$REPO" --rendered "$OUT/rendered-all" > "$OUT/prepare.jsonl"
fi
if want fingerprint; then
  for i in 0 1 2 3; do bg to "$OUT/fingerprint.$i" "$BIN" fingerprint "$REPO" --etch-cache "$CACHE" --part "$i/4"; done
  join; sort "$OUT"/fingerprint.[0-3] > "$OUT/fingerprint.txt"; rm -f "$OUT"/fingerprint.[0-3]
fi
uptime >> "$OUT/env.txt"; echo "results: $OUT"
