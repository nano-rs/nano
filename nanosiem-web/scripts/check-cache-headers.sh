#!/bin/sh
# Run from any directory; docker build also runs --local inside the final image.
set -eu
if [ "${1:-}" != --local ]; then
    exec docker build --progress=plain -t nanosiem-web:cache-check "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
fi

scratch=$(mktemp -d)
nginx -g 'daemon off;' >"$scratch/nginx.log" 2>&1 &
nginx_pid=$!
cleanup() {
    kill "$nginx_pid" 2>/dev/null || true
    wait "$nginx_pid" 2>/dev/null || true
    rm -rf "$scratch"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
base=http://127.0.0.1:5173
ready=false
for attempt in 1 2 3 4 5; do
    if curl -fsS "$base/index.html" -o "$scratch/index.html" 2>/dev/null; then
        ready=true
        break
    fi
    sleep 1
done
if [ "$ready" != true ]; then cat "$scratch/nginx.log"; exit 1; fi

check() {
    path=$1 expected=$2 status=${3:-200}
    actual_status=$(curl -sS --max-time 10 -D "$scratch/headers" -o "$scratch/body" -w '%{http_code}' "$base$path")
    actual=$(awk 'tolower($1) == "cache-control:" {sub(/^[^:]*: */, ""); sub(/\r$/, ""); print}' "$scratch/headers")
    if [ "$actual_status" != "$status" ] || [ "$actual" != "$expected" ]; then
        echo "FAIL $path: status=$actual_status Cache-Control='$actual' (expected $status '$expected')" >&2
        exit 1
    fi
    echo "PASS $path: $status Cache-Control: ${actual:-<absent>}"
}
for path in / /index.html /cache-check/deep/route; do
    check "$path" no-cache
    cmp "$scratch/index.html" "$scratch/body"
    # NAN-5235: every app document isolates its browsing context from other origins.
    coop=$(awk 'tolower($1) == "cross-origin-opener-policy:" {sub(/^[^:]*: */, ""); sub(/\r$/, ""); print}' "$scratch/headers")
    [ "$coop" = same-origin ] || { echo "FAIL $path: Cross-Origin-Opener-Policy='$coop' (expected same-origin)" >&2; exit 1; }
    echo "PASS $path: Cross-Origin-Opener-Policy: same-origin"
done
# Check every shipped non-hashed entry (includes manifest / service worker if added).
find /usr/share/nginx/html -type f ! -path '*/assets/*' | while IFS= read -r file; do
    check "${file#/usr/share/nginx/html}" no-cache
done
asset=$(find /usr/share/nginx/html/assets -type f -name '*.js' | head -n 1)
[ -n "$asset" ] || { echo 'No built JavaScript asset found' >&2; exit 1; }
check "${asset#/usr/share/nginx/html}" 'public, max-age=31536000, immutable'
# NAN-6183: the entry script goes out compressed, also through a proxy that adds
# Via (CDNs, cloud load balancers), and plain to a client that cannot unzip it.
entry=$(sed -n 's/.*<script[^>]*src="[^"]*\(\/assets\/[^"]*\.js\)".*/\1/p' "$scratch/index.html" | head -n 1)
[ -n "$entry" ] || { echo 'No entry script in index.html' >&2; exit 1; }
header() { awk -v name="$1:" 'tolower($1) == name {sub(/^[^:]*: */, ""); sub(/\r$/, ""); print}' "$scratch/headers"; }
check_encoding() {
    label=$1 expected=$2
    shift 2
    curl -fsS --max-time 10 -D "$scratch/headers" -o "$scratch/body" "$@" "$base$entry"
    if [ "$(header content-encoding)" != "$expected" ] || [ "$(header vary)" != Accept-Encoding ]; then
        echo "FAIL $entry ($label): Content-Encoding='$(header content-encoding)' Vary='$(header vary)' (expected '$expected', Accept-Encoding)" >&2
        exit 1
    fi
    if [ "$expected" = gzip ]; then gunzip -c <"$scratch/body" >"$scratch/plain"; else cp "$scratch/body" "$scratch/plain"; fi
    cmp "$scratch/plain" "/usr/share/nginx/html$entry"
    echo "PASS $entry ($label): Content-Encoding: ${expected:-<absent>}, Vary: Accept-Encoding"
}
check_encoding 'gzip client' gzip -H 'Accept-Encoding: gzip'
check_encoding 'gzip client behind a proxy' gzip -H 'Accept-Encoding: gzip' -H 'Via: 1.1 proxy'
check_encoding 'plain client' ''
# The MSSP edges rewrite index.html, so it must never have a compressed copy.
[ ! -e /usr/share/nginx/html/index.html.gz ] || { echo 'FAIL index.html.gz must not exist' >&2; exit 1; }
# A removed chunk must be a 404, never immutable HTML from the SPA fallback.
check /assets/cache-check-missing.js '' 404
etag=$(curl -sSI "$base/index.html" | awk 'tolower($1) == "etag:" {sub(/^[^:]*: */, ""); sub(/\r$/, ""); print}')
[ -n "$etag" ]
status=$(curl -sS --max-time 10 -D "$scratch/headers" -o /dev/null -w '%{http_code}' -H "If-None-Match: $etag" "$base/index.html")
[ "$status" = 304 ]
awk 'tolower($0) == "cache-control: no-cache\r" {found=1} END {exit !found}' "$scratch/headers"
echo 'PASS /index.html: 304 Cache-Control: no-cache'
