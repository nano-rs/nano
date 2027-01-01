# shellcheck shell=bash
# In-place ClickHouse <-> nanostore storage switch for a single-host compose install
# (R2 E1, round 3 #1). Sourced by install.sh; scripts/tests/storage-cutover.test.sh sources it
# directly with a fake docker and curl.
#
# It works on the INSTALLED compose project only: the same docker-compose.opensource.yml, the
# same .env (and COMPOSE_PROJECT_NAME), the overlays recorded in NANO_COMPOSE_OVERLAYS, and
# the same Postgres / Dragonfly volumes and TLS certs. It never starts a second stack.
# deploy/compose/docker-compose.inplace-nanostore.yml is layered on top while nanostore serves.
#
# Cutover steps, each recorded in the journal <install_dir>/.cutover-state.json after it
# completes, so a run killed at any point resumes at the next step on the next ./install.sh:
#   preflight        checks only; changes nothing
#   start_nanostore  nanostore engine up on its own volume (nanostore_data), /readyz healthy;
#                    ClickHouse, Vector and the app still serve
#   switch           Vector stops (it drains first), the ingest edge and api/search/jobs move
#                    to nanostore, a canary event goes in through the host ingest port and must
#                    come back from a nanostore query; only then ClickHouse stops. A failed
#                    canary switches back to ClickHouse + Vector and aborts.
#   commit           NANO_STORAGE_ENGINE=nanostore is written to .env LAST
# Rollback reads the same journal: ClickHouse up and healthy, app and Vector back, .env
# restored, nanostore stopped. The nanostore_data volume is never removed.
#
# A lock directory (<install_dir>/.cutover.lock/, `mkdir` is atomic, its `pid` file names the
# holder) stops two runs at once; a lock whose PID is gone (SIGKILL, power loss) is stale and is
# taken over under a second, short-lived mkdir lock so two runs never both take it (Wave 6B,
# R3-a1-6). A lock file from an older release (a plain file holding the PID) is still honored.
#
# Expects from the caller: log, ok, warn, fail; nano_cutover_env_set KEY=VALUE...
# (rewrites .env atomically); nano_cutover_ensure_tokens (creates NANO_INGEST_TOKEN /
# NANO_INTERNAL_CONTROL_TOKEN in .env if missing). The current directory is the install dir.

NANO_CUTOVER_BASE_COMPOSE="${NANO_CUTOVER_BASE_COMPOSE:-docker-compose.opensource.yml}"
NANO_CUTOVER_OVERLAY="${NANO_CUTOVER_OVERLAY:-deploy/compose/docker-compose.inplace-nanostore.yml}"
NANO_CUTOVER_APP_SERVICES=(nano-api nano-search nano-jobs)
# R3-a1-3: the overlay's copy in the install dir, recorded in NANO_COMPOSE_OVERLAYS on commit so
# every other compose entry point (scripts/nano restart, upgrades) keeps rendering nanostore.
NANO_CUTOVER_OVERLAY_NAME="${NANO_CUTOVER_OVERLAY_NAME:-docker-compose.inplace-nanostore.yml}"

nano_cutover_state_file() { printf '%s/.cutover-state.json' "${NANO_INSTALL_DIR:-$PWD}"; }
nano_cutover_lock_file() { printf '%s/.cutover.lock' "${NANO_INSTALL_DIR:-$PWD}"; }

# --- lock ---------------------------------------------------------------------------------
# PID recorded in the lock: <lock>/pid, or the old single-file lock.
nano_cutover_lock_pid() {
    local lock="$1"
    if [[ -d "$lock" ]]; then
        head -n 1 "$lock/pid" 2>/dev/null | tr -cd '0-9'
    elif [[ -f "$lock" ]]; then
        head -n 1 "$lock" 2>/dev/null | tr -cd '0-9'
    fi
}

nano_cutover_lock_acquire() {
    local lock pid tries=0 takeover
    lock=$(nano_cutover_lock_file)
    takeover="${lock}.takeover"
    while :; do
        if mkdir "$lock" 2>/dev/null; then
            if ! { printf '%s\n' "$$" > "$lock/pid.tmp.$$" && mv -f "$lock/pid.tmp.$$" "$lock/pid"; }; then
                rm -rf "$lock"
                fail "Could not write the storage-switch lock $lock. Nothing was changed."
            fi
            nano_cutover_arm_exit_trap
            return 0
        fi
        pid=$(nano_cutover_lock_pid "$lock")
        if [[ -z "$pid" && -d "$lock" && $tries -lt 20 ]]; then
            # Another run made the directory a moment ago and is writing its PID.
            tries=$((tries + 1))
            sleep 0.1
            continue
        fi
        if [[ -n "$pid" && "$pid" != "$$" ]] && kill -0 "$pid" 2>/dev/null; then
            fail "Another storage switch is running (PID $pid holds $lock). Wait for it to finish. Nothing was changed."
        fi
        # Stale. Only the run holding the takeover lock may clear it, and it re-reads the PID
        # under that lock: a run that took the lock over in between is never removed.
        if ! mkdir "$takeover" 2>/dev/null; then
            # A takeover in progress (or one that died: older than a minute is cleared).
            if [[ -n "$(find "$takeover" -maxdepth 0 -mmin +1 2>/dev/null)" ]]; then
                rm -rf "$takeover"
            fi
            tries=$((tries + 1))
            (( tries < 200 )) || fail "Could not take the storage-switch lock $lock (a takeover by another run did not finish). Nothing was changed."
            sleep 0.1
            continue
        fi
        if [[ "$(nano_cutover_lock_pid "$lock")" == "$pid" ]]; then
            warn "Taking over a stale storage-switch lock (PID ${pid:-unknown} is not running); continuing from the journal."
            rm -rf "$lock"
        fi
        rmdir "$takeover" 2>/dev/null || rm -rf "$takeover"
        tries=0
    done
}

# Release the lock on any normal exit, including `fail` (SIGKILL still leaves it, which the
# stale-PID check covers). Chains to the caller's existing EXIT trap instead of replacing it.
NANO_CUTOVER_PREV_EXIT_TRAP=""
nano_cutover_on_exit() {
    nano_cutover_lock_release
    [[ -n "$NANO_CUTOVER_PREV_EXIT_TRAP" ]] && eval "$NANO_CUTOVER_PREV_EXIT_TRAP"
    return 0
}
nano_cutover_arm_exit_trap() {
    local prev
    prev=$(trap -p EXIT)
    prev=${prev#"trap -- '"}
    prev=${prev%"' EXIT"}
    [[ "$prev" == nano_cutover_on_exit ]] && return 0
    NANO_CUTOVER_PREV_EXIT_TRAP="$prev"
    trap nano_cutover_on_exit EXIT
}

nano_cutover_lock_release() {
    local lock pid
    lock=$(nano_cutover_lock_file)
    pid=$(nano_cutover_lock_pid "$lock")
    [[ "$pid" == "$$" ]] && rm -rf "$lock"
    return 0
}

# --- journal ------------------------------------------------------------------------------
# One JSON object; values are plain words (no quotes), so reading needs no JSON parser.
# Flush a file (and its directory entry) to disk. GNU sync takes file arguments; elsewhere a
# full sync does it.
nano_cutover_fsync() {
    sync -- "$@" 2>/dev/null || sync
}

nano_cutover_journal_write() {
    local action="$1" step="$2" note="${3:-}" f tmp
    f=$(nano_cutover_state_file)
    tmp="${f}.tmp.$$"
    note=$(printf '%s' "$note" | tr -d '"\\\n\r')
    # Wave 6B (R3-a1-12): the new journal is on disk before it replaces the old one, and the
    # rename is on disk before the next step runs (a power cut cannot leave an empty journal).
    if ! { printf '{"version":1,"action":"%s","step":"%s","pid":%s,"updated_at":"%s","note":"%s"}\n' \
        "$action" "$step" "$$" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$note" > "$tmp" \
        && chmod 600 "$tmp" && nano_cutover_fsync "$tmp" && mv -f "$tmp" "$f"; }; then
        rm -f "$tmp"
        fail "Could not write the storage-switch journal $f."
    fi
    nano_cutover_fsync "$f" "$(dirname "$f")"
}

# The journal exists but cannot be read: empty, cut short, or not ours (Wave 6B, R3-a1-12).
nano_cutover_journal_damaged() {
    local f
    f=$(nano_cutover_state_file)
    [[ -f "$f" ]] || return 1
    ! grep -Eq '^\{"version":[0-9]+,"action":"(cutover|rollback)","step":"[a-z_]+".*\}$' "$f"
}

nano_cutover_journal_check() {
    nano_cutover_journal_damaged || return 0
    fail "The storage-switch journal $(nano_cutover_state_file) is empty or damaged (a crash while it was written?). Nothing was changed. Check what this install runs (docker compose ps: nano-spool and nanostore-edge mean nanostore serves). Then move the journal aside and re-run --cutover-to-nanostore (it resumes safely) or --rollback-to-clickhouse."
}

nano_cutover_journal_get() {
    local f
    f=$(nano_cutover_state_file)
    [[ -f "$f" ]] || return 0
    sed -n 's/.*"'"$1"'":"\{0,1\}\([^",}]*\)"\{0,1\}[,}].*/\1/p' "$f" | sed -n 1p
}

# Position of a cutover step, for "already done?" checks.
nano_cutover_step_index() {
    case "$1" in
        preflight) echo 1 ;; start_nanostore) echo 2 ;; switch) echo 3 ;; committed) echo 4 ;;
        *) echo 0 ;;
    esac
}

# The journal names an unfinished action (one a plain ./install.sh should resume), or nothing.
nano_cutover_pending_action() {
    local action step
    # A damaged journal is not "nothing to resume": the run that opens it says so and stops.
    if nano_cutover_journal_damaged; then
        printf 'cutover'
        return 0
    fi
    action=$(nano_cutover_journal_get action)
    step=$(nano_cutover_journal_get step)
    case "$action:$step" in
        cutover:committed|cutover:aborted|rollback:"done"|:*) return 0 ;;
    esac
    printf '%s' "$action"
}

# --- .env -----------------------------------------------------------------------------------
# Wave 6B (R3-a1-13): read KEY from an env file the way docker compose does: `export KEY=v`,
# spaces around `=`, "double" (with \" \\ \n escapes) or 'single' quoted values, and an
# unquoted value's ` #` comment. The last definition wins. Prints nothing when KEY is unset.
nano_cutover_env_file_value() {
    local file="$1" key="$2"
    [[ -f "$file" ]] || return 0
    awk -v k="$key" '
        function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
        {
            line = $0
            sub(/\r$/, "", line)
            l = line
            sub(/^[ \t]+/, "", l)
            if (l == "" || substr(l, 1, 1) == "#") next
            if (l ~ /^export[ \t]+/) sub(/^export[ \t]+/, "", l)
            eq = index(l, "=")
            if (eq == 0) next
            if (trim(substr(l, 1, eq - 1)) != k) next
            v = substr(l, eq + 1)
            sub(/^[ \t]+/, "", v)
            q = substr(v, 1, 1)
            if (q == "\"") {
                out = ""; i = 2; n = length(v)
                while (i <= n) {
                    c = substr(v, i, 1)
                    if (c == "\\" && i < n) {
                        d = substr(v, i + 1, 1)
                        if (d == "n") out = out "\n"; else if (d == "t") out = out "\t"; else out = out d
                        i += 2; continue
                    }
                    if (c == "\"") break
                    out = out c; i++
                }
                v = out
            } else if (q == "\047") {
                rest = substr(v, 2)
                e = index(rest, "\047")
                v = (e > 0) ? substr(rest, 1, e - 1) : rest
            } else {
                if (match(v, /[ \t]#/)) v = substr(v, 1, RSTART - 1)
                v = trim(v)
            }
            value = v
            seen = 1
        }
        END { if (seen) print value }
    ' "$file"
}

nano_cutover_env_value() { nano_cutover_env_file_value .env "$1"; }

# --- compose ------------------------------------------------------------------------------
# ClickHouse-only overlays (e.g. enterprise Agent Lane gate, which joins `service:clickhouse-netns`)
# cannot be rendered alongside the in-place nanostore overlay because clickhouse-netns is moved
# behind the `clickhouse-engine` profile. They are excluded while nanostore serves, saved in
# NANO_CUTOVER_SAVED_CH_OVERLAYS on commit, and restored on --rollback-to-clickhouse.
nano_cutover_is_ch_only_overlay() {
    case "${1:-}" in
        docker-compose.agentlane-gate.yml|docker-compose.agentlane-imported-tls.yml) return 0 ;;
        *) return 1 ;;
    esac
}

nano_cutover_compose_files() {
    local mode="${1:-}"
    local -a files=(-f "$NANO_CUTOVER_BASE_COMPOSE")
    local o seen=" "
    for o in $(nano_cutover_env_value NANO_COMPOSE_OVERLAYS); do
        # The recorded in-place overlay is this library's own: added below for nanostore mode
        # (from the install's current deploy/ copy), never in ClickHouse mode (rollback).
        [[ "$o" == "$NANO_CUTOVER_OVERLAY_NAME" ]] && continue
        [[ "$mode" == "nanostore" ]] && nano_cutover_is_ch_only_overlay "$o" && continue
        [[ "$seen" == *" $o "* ]] && continue
        seen+="$o "
        [[ -f "$o" ]] && files+=(-f "$o")
    done
    if [[ "$mode" == "clickhouse" ]]; then
        for o in $(nano_cutover_env_value NANO_CUTOVER_SAVED_CH_OVERLAYS); do
            [[ "$seen" == *" $o "* ]] && continue
            seen+="$o "
            [[ -f "$o" ]] && files+=(-f "$o")
        done
    fi
    [[ "$mode" == "nanostore" ]] && files+=(-f "$NANO_CUTOVER_OVERLAY")
    printf '%s\n' "${files[@]}"
}

# nano_cutover_dc clickhouse|nanostore <compose args...>
nano_cutover_dc() { nano_cutover_dc_stdin "$@" </dev/null; }

# The same, passing this function's stdin on (how secrets reach a command in a container).
nano_cutover_dc_stdin() {
    local mode="$1"
    shift
    local -a files=()
    local line
    while IFS= read -r line; do files+=("$line"); done < <(nano_cutover_compose_files "$mode")
    docker compose --env-file .env "${files[@]}" "$@"
}

# 0 when `svc` is defined in the rendered compose config for `mode`.
nano_cutover_has_service() {
    local mode="$1" svc="$2" services
    services=$(nano_cutover_dc "$mode" config --services 2>/dev/null) || return 1
    services="${services//$'\r'/}"
    [[ $'\n'"$services"$'\n' == *$'\n'"$svc"$'\n'* ]]
}

# Health of a service's container: healthy | unhealthy | starting | running | missing.
nano_cutover_service_state() {
    local mode="$1" svc="$2" id st
    id=$(nano_cutover_dc "$mode" ps -q "$svc" 2>/dev/null | sed -n 1p)
    [[ -n "$id" ]] || { echo missing; return 0; }
    st=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$id" 2>/dev/null)
    echo "${st:-missing}"
}

# Wait until each service is healthy (or running when it has no healthcheck).
nano_cutover_wait_services() {
    local mode="$1" wait_secs="$2"
    shift 2
    local deadline svc st pending
    deadline=$(( $(date +%s) + wait_secs ))
    while :; do
        pending=""
        for svc in "$@"; do
            st=$(nano_cutover_service_state "$mode" "$svc")
            [[ "$st" == healthy || "$st" == running ]] || pending+=" $svc=$st"
        done
        [[ -z "$pending" ]] && return 0
        (( $(date +%s) < deadline )) || { printf '%s' "${pending# }"; return 1; }
        sleep "${NANO_CUTOVER_POLL_SECS:-2}"
    done
}

nano_cutover_nanostore_ready() {
    local wait_secs="$1" deadline
    deadline=$(( $(date +%s) + wait_secs ))
    while :; do
        if nano_cutover_dc nanostore exec -T nano-spool \
            curl -fsS --max-time 5 http://127.0.0.1:18080/readyz >/dev/null 2>&1; then
            return 0
        fi
        (( $(date +%s) < deadline )) || return 1
        sleep "${NANO_CUTOVER_POLL_SECS:-2}"
    done
}

# Overlays list without (or with) the in-place overlay name.
nano_cutover_overlays_without_inplace() {
    local o out=""
    for o in $(nano_cutover_env_value NANO_COMPOSE_OVERLAYS); do
        [[ "$o" == "$NANO_CUTOVER_OVERLAY_NAME" ]] || out+="${out:+ }$o"
    done
    printf '%s' "$out"
}

# R3-a1-3: record the overlay so scripts/nano restart and upgrades render nanostore too. The
# install dir copy is refreshed from deploy/ on every run (overlay names must be plain files).
# ClickHouse-only overlays (e.g. docker-compose.agentlane-gate.yml) are moved out of
# NANO_COMPOSE_OVERLAYS into NANO_CUTOVER_SAVED_CH_OVERLAYS so Compose renders cleanly and
# --rollback-to-clickhouse can restore them verbatim.
nano_cutover_record_overlay() {
    local o rest="" saved=""
    cp -f "$NANO_CUTOVER_OVERLAY" "$NANO_CUTOVER_OVERLAY_NAME.tmp.$$" \
        && chmod 644 "$NANO_CUTOVER_OVERLAY_NAME.tmp.$$" \
        && mv -f "$NANO_CUTOVER_OVERLAY_NAME.tmp.$$" "$NANO_CUTOVER_OVERLAY_NAME" || return 1
    saved=$(nano_cutover_env_value NANO_CUTOVER_SAVED_CH_OVERLAYS)
    for o in $(nano_cutover_overlays_without_inplace); do
        if nano_cutover_is_ch_only_overlay "$o"; then
            case " $saved " in *" $o "*) ;; *) saved+="${saved:+ }$o" ;; esac
        else
            rest+="${rest:+ }$o"
        fi
    done
    if [[ -n "$saved" ]]; then
        nano_cutover_env_set \
            "NANO_COMPOSE_OVERLAYS=${rest:+$rest }$NANO_CUTOVER_OVERLAY_NAME" \
            "NANO_CUTOVER_SAVED_CH_OVERLAYS=$saved"
    else
        nano_cutover_env_set "NANO_COMPOSE_OVERLAYS=${rest:+$rest }$NANO_CUTOVER_OVERLAY_NAME"
    fi
}

nano_cutover_unrecord_overlay() {
    local o restored saved
    restored=$(nano_cutover_overlays_without_inplace)
    saved=$(nano_cutover_env_value NANO_CUTOVER_SAVED_CH_OVERLAYS)
    for o in $saved; do
        case " $restored " in *" $o "*) ;; *) restored+="${restored:+ }$o" ;; esac
    done
    nano_cutover_env_set "NANO_COMPOSE_OVERLAYS=$restored" "NANO_CUTOVER_SAVED_CH_OVERLAYS=" || return 1
    rm -f "$NANO_CUTOVER_OVERLAY_NAME"
}

# R3-a1-3: is the live app actually the overlay's (nanostore) app? Compose labels each container
# with the files it was rendered from; a restart from the base file alone drops the overlay.
nano_cutover_app_on_nanostore() {
    local svc id files
    for svc in "${NANO_CUTOVER_APP_SERVICES[@]}"; do
        id=$(nano_cutover_dc nanostore ps -q "$svc" 2>/dev/null | sed -n 1p)
        [[ -n "$id" ]] || return 1
        files=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.config_files"}}' "$id" 2>/dev/null)
        [[ "$files" == *inplace-nanostore* ]] || return 1
    done
    return 0
}

# POST one request; prints the HTTP code.
nano_cutover_post() {
    local url="$1" auth="$2" ctype="$3" body="$4"
    nano_cutover_curl_header Authorization "$auth" \
        | curl -sS --noproxy '*' --max-time 10 -o /dev/null -w '%{http_code}' -X POST "$url" \
            -K - -H "Content-Type: ${ctype}" --data-binary "$body" 2>/dev/null || true
}

# A curl config line (`curl -K -`) carrying a secret header, so the secret goes over stdin and
# never shows in the process list.
nano_cutover_curl_header() {
    local value="${2//[$'\r\n']/}"
    value="${value//\\/\\\\}"
    printf 'header = "%s: %s"\n' "$1" "${value//\"/\\\"}"
}

# Canary: one event through the host ingest port (the senders' path, via nanostore-edge), then
# a nanostore query must return it. Also checks that HEC (8088) and OTLP/HTTP (4318) answer
# through the edge with a sender token (R3-a1-1). Prints the canary id.
nano_cutover_canary() {
    local id token port code hec_port otlp_port sender before
    id="nanocutovercanary$(date +%s)$$"
    token=$(nano_cutover_env_value NANO_INGEST_TOKEN)
    port="${NANO_CUTOVER_INGEST_PORT:-8080}"
    printf '%s' "$id"
    before=$(nano_cutover_stats_events)
    code=$(nano_cutover_post "http://127.0.0.1:${port}/ingest" "Bearer ${token}" application/json \
        "{\"message\":\"${id}\",\"nano_cutover_canary\":\"${id}\"}")
    if [[ "$code" != 2[0-9][0-9] ]]; then
        printf ' (ingest through port %s answered HTTP %s)' "$port" "${code:-none}"
        return 1
    fi
    # Senders keep Vector's token; it must work on HEC and OTLP/HTTP too.
    sender=$(nano_cutover_env_value VECTOR_AUTH_TOKEN)
    sender="${sender:-$token}"
    hec_port="${NANO_CUTOVER_HEC_PORT:-8088}"
    code=$(nano_cutover_post "http://127.0.0.1:${hec_port}/services/collector/event" "Splunk ${sender}" \
        application/json "{\"event\":\"${id}-hec\"}")
    if [[ "$code" != 2[0-9][0-9] ]]; then
        printf ' (HEC through port %s answered HTTP %s)' "$hec_port" "${code:-none}"
        return 1
    fi
    otlp_port="${NANO_CUTOVER_OTLP_PORT:-4318}"
    # An empty ExportLogsServiceRequest: authentication and routing only, nothing stored.
    code=$(nano_cutover_post "http://127.0.0.1:${otlp_port}/v1/logs" "Bearer ${sender}" \
        application/x-protobuf "")
    if [[ "$code" != 2[0-9][0-9] ]]; then
        printf ' (OTLP/HTTP through port %s answered HTTP %s)' "$otlp_port" "${code:-none}"
        return 1
    fi
    nano_cutover_canary_verify "$id" "$before"
}

# Wave 6B (R3-a1-5, a1-14): prove the canary landed, over HTTP only (the old check ran the
# query CLI on the live data dir without the manifest lock). With a search API key
# (NANO_CUTOVER_SEARCH_API_KEY, from the environment or .env), nano-search must return it: the
# same path the app queries. Without one, nanostore's own counters must show the event parsed
# (and the operator is told the query path was not checked).
nano_cutover_stats_events() {
    nano_cutover_dc nanostore exec -T nano-spool sh -c '
        tok=$(printf "%s" "${NANO_INTERNAL_CONTROL_TOKEN:-}" | tr -d "\r\n" | sed -e "s/\\\\/\\\\\\\\/g" -e "s/\"/\\\\\"/g")
        printf "header = \"X-Nano-Internal-Token: %s\"\n" "$tok" \
            | curl -fsS --max-time 5 -K - http://127.0.0.1:18080/stats
    ' 2>/dev/null \
        | sed -n 's/.*"total_events":\([0-9][0-9]*\).*/\1/p' | sed -n 1p
}

nano_cutover_canary_verify() {
    local id="$1" before="$2" deadline key out now_s from_iso end_iso after
    key="${NANO_CUTOVER_SEARCH_API_KEY:-$(nano_cutover_env_value NANO_CUTOVER_SEARCH_API_KEY)}"
    deadline=$(( $(date +%s) + ${NANO_CUTOVER_CANARY_WAIT:-90} ))
    while :; do
        if [[ -n "$key" ]]; then
            # Carbon-20 P1-1: /api/search expects RFC3339 `start`/`end`, not `start_ms`/`end_ms`.
            now_s=$(date +%s)
            from_iso=$(date -u -d "@$((now_s - 1800))" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -r "$((now_s - 1800))" +%Y-%m-%dT%H:%M:%SZ)
            end_iso=$(date -u -d "@$((now_s + 600))" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -r "$((now_s + 600))" +%Y-%m-%dT%H:%M:%SZ)
            out=$(nano_cutover_curl_header X-API-Key "$key" | nano_cutover_dc_stdin nanostore exec -T nano-spool \
                curl -sS --max-time 10 -K - -X POST http://nano-search:3002/api/search \
                -H 'X-Tenant-Id: default' -H 'Content-Type: application/json' \
                --data "{\"query\":\"${id}\",\"time_range\":{\"start\":\"${from_iso}\",\"end\":\"${end_iso}\"},\"limit\":5,\"skip_histogram\":true,\"skip_field_stats\":true,\"use_cache\":false}" \
                2>/dev/null || true)
            if [[ "$out" == *"$id"* ]]; then
                return 0
            fi
        else
            after=$(nano_cutover_stats_events)
            if [[ -n "$after" && -n "$before" ]] && (( after > before )); then
                printf ' (parsed by nanostore; set NANO_CUTOVER_SEARCH_API_KEY to also check it through nano-search)'
                return 0
            fi
        fi
        (( $(date +%s) < deadline )) || {
            if [[ -n "$key" ]]; then
                printf ' (accepted but not found through nano-search /api/search)'
            else
                printf ' (accepted but nanostore did not count it: /stats total_events %s -> %s)' "${before:-?}" "${after:-?}"
            fi
            return 1
        }
        sleep "${NANO_CUTOVER_POLL_SECS:-2}"
    done
}

# App and ingest back on ClickHouse + Vector (used by a failed canary and by rollback).
# Wave 6B (R3-a1-8): the edge holds Vector's ports, so a failed stop is an error, never ignored
# (a compose profile such as COMPOSE_PROFILES=tenzir can make `stop` fail). Prints why on failure.
nano_cutover_back_to_clickhouse_containers() {
    if ! nano_cutover_dc nanostore stop nanostore-edge >/dev/null 2>&1; then
        printf 'could not stop nanostore-edge (it holds the ingest ports Vector needs; check COMPOSE_PROFILES and: docker compose stop nanostore-edge)'
        return 1
    fi
    if [[ "$(nano_cutover_service_state nanostore nanostore-edge)" != missing ]]; then
        printf 'nanostore-edge is still running after stop'
        return 1
    fi
    nano_cutover_dc clickhouse up -d --no-deps vector >/dev/null \
        || { printf 'could not start Vector'; return 1; }
    nano_cutover_dc clickhouse up -d --no-deps --force-recreate "${NANO_CUTOVER_APP_SERVICES[@]}" >/dev/null \
        || { printf 'could not recreate the app on ClickHouse'; return 1; }
    nano_cutover_reopen_ingest
    # Cutover stops vector-tap alongside Vector; bring it back when defined so rollback and
    # failed-switch aborts do not leave nano-vector-tap exited (breaking later upgrade verify).
    if nano_cutover_has_service clickhouse vector-tap; then
        nano_cutover_dc clickhouse up -d --no-deps vector-tap >/dev/null \
            || { printf 'could not start vector-tap'; return 1; }
    fi
    return 0
}

# NAN-5566: load the Vector close / drain / stop helpers (scripts/lib/vector-quiesce.sh) for
# this install's ClickHouse compose project. 0 when available.
nano_cutover_load_vq() {
    declare -F nano_vq_close >/dev/null 2>&1 && return 0
    local lib="${NANO_INSTALL_DIR:-$PWD}/scripts/lib/vector-quiesce.sh"
    [[ -r "$lib" ]] || return 1
    nano_vq_compose_text() { printf 'cd %q && docker compose (with this install'"'"'s .env and overlays)' "${NANO_INSTALL_DIR:-$PWD}"; }
    # shellcheck source=scripts/lib/vector-quiesce.sh
    . "$lib" || return 1
    nano_vq_compose() {
        if [[ -n "${NANO_VQ_LIMIT:-}" ]] && command -v timeout >/dev/null 2>&1; then
            local -a files=()
            local line
            while IFS= read -r line; do files+=("$line"); done < <(nano_cutover_compose_files clickhouse)
            timeout "$NANO_VQ_LIMIT" docker compose --env-file .env "${files[@]}" "$@"
        else
            nano_cutover_dc clickhouse "$@"
        fi
    }
}

# Reopen ingest at nginx (and Vector's gate if it runs) after a close; harmless otherwise.
nano_cutover_reopen_ingest() {
    if declare -F nano_vq_reopen >/dev/null 2>&1; then
        nano_vq_reopen 30 >/dev/null 2>&1 || true
    fi
    return 0
}


# A failed switch goes back to ClickHouse + Vector. If even that fails, say so and stop: the
# journal stays at start_nanostore so --rollback-to-clickhouse (or a retry) finishes the job.
nano_cutover_switch_back_or_fail() {
    local why="$1" err
    if ! err=$(nano_cutover_back_to_clickhouse_containers); then
        nano_cutover_reopen_ingest
        fail "The switch failed ($why) and switching back to ClickHouse also failed: ${err}. Ingest may be down. Fix that, then run: ./install.sh --rollback-to-clickhouse"
    fi
    nano_cutover_journal_write cutover aborted "$why"
}

# Run scripts/nano-cutover-preflight.py (Checks 1-9) strictly read-only.
# Modes:
#   standalone (--cutover-preflight): returns the script's exact exit code (0/1/2).
#   cutover    (--cutover-to-nanostore): runs only when python3 + script exist; probes DB
#              reachability first (--probe-connectivity: 0=reachable, 3=unreachable, 1=config error)
#              so genuine offline/mock environments skip with a warning while ANY config, auth,
#              runtime, SQL, or preflight failure FAILS CLOSED unless --skip-cutover-preflight is set.
nano_cutover_run_preflight_checks() {
    local mode="${1:-cutover}"
    local install_dir="${NANO_INSTALL_DIR:-$PWD}"
    local script="${NANO_CUTOVER_PREFLIGHT_SCRIPT:-${install_dir}/scripts/nano-cutover-preflight.py}"

    if ! command -v python3 >/dev/null 2>&1; then
        if [[ "$mode" == standalone ]]; then
            fail "--cutover-preflight requires python3. Nothing was changed."
        fi
        return 0
    fi
    if [[ ! -r "$script" ]]; then
        if [[ "$mode" == standalone ]]; then
            fail "Preflight script not found at $script; update this install's files first. Nothing was changed."
        fi
        return 0
    fi

    local -a base_args=(--install-dir "$install_dir")
    [[ -f "${install_dir}/.env" ]] && base_args+=(--env-file "${install_dir}/.env")
    [[ -n "${NANO_PREFLIGHT_TIMEOUT:-}" ]] && base_args+=(--timeout "$NANO_PREFLIGHT_TIMEOUT")

    # Disk-headroom target: prefer explicit NANO_PREFLIGHT_DATA_DIR, else DockerRootDir (where
    # the `nanostore_data` named volume lives) when present on this host.
    if [[ -n "${NANO_PREFLIGHT_DATA_DIR:-}" ]]; then
        base_args+=(--data-dir "$NANO_PREFLIGHT_DATA_DIR")
    elif command -v docker >/dev/null 2>&1; then
        local docker_root=""
        docker_root=$(docker info --format '{{.DockerRootDir}}' 2>/dev/null || true)
        [[ -n "$docker_root" && -d "$docker_root" ]] && base_args+=(--data-dir "$docker_root")
    fi

    # Connection discovery (credentials & URLs are NEVER placed on CLI argv; Python reads
    # NANO_PREFLIGHT_PG_URL, NANO_PREFLIGHT_CH_URL, DATABASE_URL, PGHOST, CLICKHOUSE_URL from env):
    local pg_cid="" ch_cid=""
    if [[ -z "${NANO_PREFLIGHT_PG_URL:-}" && -z "${DATABASE_URL:-}" && -z "${PGHOST:-}" ]] \
        && command -v docker >/dev/null 2>&1 && [[ -f "$NANO_CUTOVER_BASE_COMPOSE" ]]; then
        pg_cid=$(nano_cutover_dc clickhouse ps -q postgres 2>/dev/null | sed -n 1p)
        [[ -n "$pg_cid" ]] && base_args+=(--pg-container "$pg_cid")
    fi
    if [[ -z "${NANO_PREFLIGHT_CH_URL:-}" && -z "${CLICKHOUSE_URL:-}" ]] \
        && command -v docker >/dev/null 2>&1 && [[ -f "$NANO_CUTOVER_BASE_COMPOSE" ]]; then
        ch_cid=$(nano_cutover_dc clickhouse ps -q clickhouse 2>/dev/null | sed -n 1p)
        [[ -n "$ch_cid" ]] && base_args+=(--ch-container "$ch_cid")
    fi

    local -a args=("${base_args[@]}")
    [[ "${NANO_CUTOVER_PREFLIGHT_JSON:-0}" == "1" ]] && args+=(--json)

    if [[ "$mode" == standalone ]]; then
        if [[ "$(nano_cutover_env_value NANO_STORAGE_ENGINE)" == nanostore ]]; then
            if [[ "${NANO_CUTOVER_PREFLIGHT_JSON:-0}" == "1" ]]; then
                warn "This install already has NANO_STORAGE_ENGINE=nanostore in .env; ClickHouse may be stopped." >&2
            else
                warn "This install already has NANO_STORAGE_ENGINE=nanostore in .env; ClickHouse may be stopped."
            fi
        fi
        local rc=0
        python3 "$script" "${args[@]}" || rc=$?
        return "$rc"
    fi

    # Cutover mode: probe DB reachability first (without --json so errors always go to stderr).
    local probe_rc=0 probe_err=""
    probe_err=$(python3 "$script" --probe-connectivity "${base_args[@]}" 2>&1 >/dev/null) || probe_rc=$?
    if [[ "$probe_rc" -eq 3 ]]; then
        warn "Comprehensive cutover preflight skipped: ClickHouse/PostgreSQL are not reachable from this host (probe exit 3). Run ./install.sh --cutover-preflight with reachable DB endpoints to inspect checks 1-9."
        return 0
    elif [[ "$probe_rc" -ne 0 ]]; then
        fail "Cutover preflight connectivity/configuration check failed (exit $probe_rc${probe_err:+: $probe_err}). Fix the error (or pass --skip-cutover-preflight / --force-cutover to override). Nothing was changed."
    fi

    local rc=0
    python3 "$script" "${args[@]}" || rc=$?
    case "$rc" in
        0)
            ok "Comprehensive ClickHouse -> NanoStore preflight passed (checks 1-9)"
            return 0
            ;;
        2)
            fail "Cutover preflight found blocking failures (exit 2). Resolve the FAIL items above (or pass --skip-cutover-preflight / --force-cutover to override). Nothing was changed."
            ;;
        *)
            fail "Cutover preflight aborted with runtime error (exit $rc). Fix the error (or pass --skip-cutover-preflight / --force-cutover to override). Nothing was changed."
            ;;
    esac
}

# Standalone read-only cutover preflight (--cutover-preflight). Never acquires lock or writes state.
nano_storage_cutover_preflight() {
    local rc=0
    nano_cutover_run_preflight_checks standalone || rc=$?
    return "$rc"
}

# --- cutover ------------------------------------------------------------------------------
nano_cutover_preflight() {
    local pending_action step_idx
    [[ -f .env ]] || fail "--cutover-to-nanostore needs this install's .env in ${NANO_INSTALL_DIR:-$PWD}. Nothing was changed."
    [[ -f "$NANO_CUTOVER_BASE_COMPOSE" ]] \
        || fail "--cutover-to-nanostore switches a single-host install made from $NANO_CUTOVER_BASE_COMPOSE; it is not in ${NANO_INSTALL_DIR:-$PWD}. Nothing was changed."
    [[ -f "$NANO_CUTOVER_OVERLAY" ]] \
        || fail "$NANO_CUTOVER_OVERLAY is missing; update this install's files first. Nothing was changed."
    command -v docker >/dev/null 2>&1 || fail "--cutover-to-nanostore needs docker. Nothing was changed."
    pending_action=$(nano_cutover_pending_action)
    [[ "$pending_action" != rollback ]] \
        || fail "A rollback to ClickHouse is unfinished. Finish it first: ./install.sh --rollback-to-clickhouse"
    step_idx=$(nano_cutover_step_index "$(nano_cutover_journal_get step)")
    # Before the switch the app must be this project's ClickHouse app; after it, the overlay's.
    if (( step_idx < 3 )); then
        [[ -n "$(nano_cutover_dc clickhouse ps -q nano-api 2>/dev/null)" ]] \
            || fail "nano-api is not running in this install's compose project. Start the install as it is (./install.sh) and retry. Nothing was changed."
    fi
    # Read-only dry run. A ClickHouse install's .env usually has no nanostore tokens yet (they
    # are created at start_nanostore), and the overlay requires them, so placeholders stand in
    # for this check only, through the environment; .env is not touched.
    local ingest_tok ctrl_tok cfg_err
    ingest_tok=$(nano_cutover_env_value NANO_INGEST_TOKEN)
    ctrl_tok=$(nano_cutover_env_value NANO_INTERNAL_CONTROL_TOKEN)
    if ! cfg_err=$(NANO_INGEST_TOKEN="${ingest_tok:-preflight-placeholder}" \
        NANO_INTERNAL_CONTROL_TOKEN="${ctrl_tok:-preflight-placeholder}" \
        nano_cutover_dc nanostore config -q 2>&1); then
        fail "The nanostore overlay does not load with this install's .env ($NANO_CUTOVER_OVERLAY)${cfg_err:+: $cfg_err}. Nothing was changed."
    fi
    warn "While nanostore serves, only HTTP ingest (8080), Splunk HEC (8088) and OTLP/HTTP (4318, also through the nginx front door) are forwarded. NOT forwarded in in-place mode: Vector native (6000), OTLP/gRPC (4317) and the Vector enrichment lane (127.0.0.1:8090); senders on those must switch to HTTP, HEC or OTLP/HTTP first."
    # Run comprehensive Checks 1-9 ONLY before the `preflight` step has been journaled (step_idx < 1),
    # so a resumed run after `start_nanostore` does not re-check disk/tokens mid-cutover.
    if (( step_idx < 1 )); then
        if [[ "${NANO_SKIP_CUTOVER_PREFLIGHT:-0}" == "1" ]]; then
            warn "Skipping comprehensive ClickHouse -> NanoStore preflight checks 1-9 (--skip-cutover-preflight / --force-cutover)."
        else
            nano_cutover_run_preflight_checks cutover
        fi
    fi
}

# Probe ClickHouse for historical rows to backfill newest-first into nanostore.
# Prints "<table_name>\t<row_count>\t<min_ts_iso>\t<cutover_ts_iso>" and exits 0 when rows > 0.
# Prints nothing and exits 0 ONLY when ClickHouse answered cleanly with 0 rows.
# Exits 1 when ClickHouse could not be probed (auth/TLS/exec error) so the caller never
# mistakes a probe error for an empty database and silently stops ClickHouse.
nano_cutover_probe_clickhouse_history() {
    local db tbl out rc rows min_ts max_ts saw_zero=0
    db=$(nano_cutover_env_value CLICKHOUSE_DATABASE)
    db="${db:-nanosiem}"
    [[ "$db" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || db="nanosiem"
    for tbl in ocsf_logs logs; do
        rc=0
        out=$(nano_cutover_dc clickhouse exec -T clickhouse sh -c '
            db=$1; tbl=$2
            user="${CLICKHOUSE_USER:-nanosiem}"
            pass="${CLICKHOUSE_NANOSIEM_PASSWORD:-${CLICKHOUSE_PASSWORD:-}}"
            query="SELECT count(), formatDateTime(min(timestamp), '\''%Y-%m-%dT%H:%i:%SZ'\'', '\''UTC'\''), formatDateTime(addSeconds(max(timestamp), 1), '\''%Y-%m-%dT%H:%i:%SZ'\'', '\''UTC'\'') FROM ${db}.${tbl}"
            if [ -n "$pass" ]; then
                umask 077
                cfg=$(mktemp /tmp/nano-ch-probe.XXXXXX.xml) || exit 1
                trap '\''rm -f -- "$cfg"'\'' EXIT
                trap '\''exit 129'\'' HUP
                trap '\''exit 130'\'' INT
                trap '\''exit 143'\'' TERM
                esc=$(printf "%s" "$pass" | sed -e "s/&/\\&amp;/g" -e "s/</\\&lt;/g" -e "s/>/\\&gt;/g")
                printf "<clickhouse><password>%s</password></clickhouse>\n" "$esc" > "$cfg"
                chmod 600 "$cfg"
                clickhouse-client --config-file "$cfg" --user "$user" --format TSVRaw --query "$query"
            else
                clickhouse-client --user "$user" --format TSVRaw --query "$query"
            fi
        ' _ "$db" "$tbl" 2>/dev/null) || rc=$?
        out=${out%%$'\n'*}
        [[ $rc -eq 0 && -n "$out" ]] || continue
        IFS=$'\t' read -r rows min_ts max_ts <<<"$out"
        if [[ "$rows" =~ ^[1-9][0-9]*$ \
            && "$min_ts" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ \
            && "$max_ts" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]]; then
            printf '%s\t%s\t%s\t%s\n' "$tbl" "$rows" "$min_ts" "$max_ts"
            return 0
        fi
        if [[ "$rows" == "0" ]]; then
            saw_zero=1
        fi
    done
    (( saw_zero )) && return 0
    return 1
}

# Automatically start the built-in newest-first ClickHouse -> nanostore background drainer
# (POST /api/internal/storage-migration/start). Runs inside nano-api over loopback, reading
# NANO_INTERNAL_CONTROL_TOKEN from container env and piping it to curl via `-K -` stdin so
# the secret never appears on CLI argv. Verifies HTTP 2xx AND active drainer (or already
# completed) in the JSON response body so a failed drainer spawn is never reported as started.
nano_cutover_auto_start_backfill() {
    local tbl="$1" rows="$2" min_ts="$3" max_ts="$4" payload resp code body
    payload=$(printf '{"source_table":"%s","cutover_ts":"%s","retention_floor_ts":"%s","total_estimated_rows":%s}' \
        "$tbl" "$max_ts" "$min_ts" "$rows")
    resp=$(nano_cutover_dc nanostore exec -T nano-api sh -c '
        [ -n "${NANO_INTERNAL_CONTROL_TOKEN:-}" ] || exit 1
        tok=$(printf "%s" "$NANO_INTERNAL_CONTROL_TOKEN" | tr -d "\r\n" | sed -e "s/\\\\/\\\\\\\\/g" -e "s/\"/\\\\\"/g")
        printf "header = \"X-Nano-Internal-Token: %s\"\n" "$tok" \
            | curl -sS --max-time 20 -w "\n%{http_code}" -X POST -K - \
                -H "Content-Type: application/json" --data "$1" \
                http://127.0.0.1:3000/api/internal/storage-migration/start
    ' _ "$payload" 2>/dev/null || true)
    code=$(printf '%s\n' "$resp" | tail -n 1)
    body=$(printf '%s\n' "$resp" | sed '$d' | tr -d ' \t\r\n')
    if [[ "$code" == 2[0-9][0-9] ]]; then
        if [[ "$body" == *'"status":"running"'* && "$body" == *'"drainer_running":true'* ]]; then
            printf 'running'
            return 0
        fi
        if [[ "$body" == *'"status":"completed"'* ]]; then
            printf 'completed'
            return 0
        fi
        printf 'HTTP %s (drainer_running=false)' "$code"
        return 1
    fi
    printf 'HTTP %s' "${code:-none}"
    return 1
}

# Pause any running ClickHouse -> nanostore backfill before rolling back to ClickHouse so
# the drainer stops cleanly and PostgreSQL does not keep a running job on a ClickHouse install.
nano_cutover_pause_backfill() {
    nano_cutover_dc nanostore exec -T nano-api sh -c '
        [ -n "${NANO_INTERNAL_CONTROL_TOKEN:-}" ] || exit 0
        tok=$(printf "%s" "$NANO_INTERNAL_CONTROL_TOKEN" | tr -d "\r\n" | sed -e "s/\\\\/\\\\\\\\/g" -e "s/\"/\\\\\"/g")
        printf "header = \"X-Nano-Internal-Token: %s\"\n" "$tok" \
            | curl -sS --max-time 15 -o /dev/null -X POST -K - \
                -H "Content-Type: application/json" --data "{}" \
                http://127.0.0.1:3000/api/internal/storage-migration/pause
    ' >/dev/null 2>&1 || true
}

# Ensure the nano-spool image required by the in-place overlay is present locally BEFORE
# starting the container (using the same license-API ephemeral registry login and lockfile
# digest verification as install.sh / scripts/lib/backup-image.sh). Runs in a subshell so
# temporary DOCKER_CONFIG credentials are always cleaned up on exit and never leak into the
# parent shell or touch the user's ~/.docker/config.json.
nano_cutover_ensure_spool_image() {
    local install_dir="${NANO_INSTALL_DIR:-$PWD}" pull_lib="" prefix version ref edition
    if [[ -r "${install_dir}/scripts/lib/image-pull.sh" ]]; then
        pull_lib="${install_dir}/scripts/lib/image-pull.sh"
    elif [[ -r "$(dirname "${BASH_SOURCE[0]}")/image-pull.sh" ]]; then
        pull_lib="$(dirname "${BASH_SOURCE[0]}")/image-pull.sh"
    else
        return 0
    fi
    prefix=$(nano_cutover_env_value NANO_IMAGE_PREFIX)
    prefix="${prefix:-ghcr.io/nano-rs/nano}"
    version=$(nano_cutover_env_value NANO_VERSION)
    [[ -n "$version" ]] || return 0
    ref="${prefix}-ocsf:${version}"
    edition=$(nano_cutover_env_value NANO_EDITION)

    (
        # shellcheck source=scripts/lib/image-pull.sh
        . "$pull_lib"
        trap 'nano_registry_cleanup' EXIT

        local pull_lock="${NANO_PULL_LOCK:-}" env_lock lock path release
        if [[ -z "$pull_lock" || ! -r "$pull_lock" ]]; then
            pull_lock=""
            env_lock="${NANO_IMAGES_LOCK:-$(nano_cutover_env_value NANO_IMAGES_LOCK)}"
            for lock in \
                ${env_lock:+"$env_lock"} \
                images.lock \
                images.enterprise.customer.lock \
                deploy/release/images.enterprise.lock \
                images.enterprise.lock; do
                if [[ "$lock" == /* ]]; then
                    path="$lock"
                else
                    path="${install_dir}/${lock}"
                fi
                [[ -f "$path" ]] || continue
                release=$(sed -n 's/^# Release: v\{0,1\}//p' "$path" | awk 'NR == 1 {print $1}')
                [[ "$release" == "${version#v}" ]] || continue
                if awk -v r="${prefix}-ocsf" '$1 == r { found = 1 } END { exit !found }' "$path"; then
                    pull_lock="$path"
                    break
                fi
            done
        fi
        export NANO_PULL_LOCK="$pull_lock"
        export NANO_PULL_TRUST_TAGS="${NANO_SKIP_IMAGE_VERIFY:-0}"

        if [[ -z "$(nano_missing_images "$ref")" ]]; then
            exit 0
        fi
        log "The nano-spool image is not on this host yet; pulling $ref"

        if [[ "$edition" == enterprise || -n "$(nano_private_images "$ref")" ]]; then
            local mode
            mode=$(nano_cutover_env_value NANO_LICENSE_MODE)
            if [[ "$mode" != offline && "$mode" != airgap ]]; then
                case "$(nano_cutover_env_value AIRGAP_MODE | tr '[:upper:]' '[:lower:]')" in
                    1|true|yes|on) mode=airgap ;;
                esac
            fi
            # Read by nano_registry_login_if_needed (scripts/lib/image-pull.sh); not exported.
            # shellcheck disable=SC2034
            NANO_REGISTRY_LICENSE_MODE="$mode"
            # shellcheck disable=SC2034
            NANO_REGISTRY_LICENSE_URL="$(nano_cutover_env_value LICENSE_URL)"
            # shellcheck disable=SC2034
            NANO_REGISTRY_LICENSE_TOKEN="$(nano_cutover_env_value LICENSE_TOKEN)"
            [[ -n "$NANO_REGISTRY_LICENSE_TOKEN" ]] || NANO_REGISTRY_LICENSE_TOKEN="$(nano_cutover_env_value DEPLOYMENT_TOKEN)"
            # shellcheck disable=SC2034
            NANO_REGISTRY_DEPLOYMENT_ID="$(nano_cutover_env_value NANO_DEPLOYMENT_ID)"
            # shellcheck disable=SC2034
            NANO_REGISTRY_PROXY="$(nano_cutover_env_value HTTPS_PROXY)"
            [[ -n "$NANO_REGISTRY_LICENSE_URL" || -z "$NANO_REGISTRY_LICENSE_TOKEN" ]] \
                || NANO_REGISTRY_LICENSE_URL="https://api.nano.rs/api/license/status"
            if ! nano_registry_login_if_needed "$ref"; then
                NANO_REGISTRY_LICENSE_TOKEN=""
                warn "Could not get a registry pull credential from the license API for $ref."
                exit 1
            fi
            NANO_REGISTRY_LICENSE_TOKEN=""
        fi

        nano_pull_images "$ref" || exit 1
    )
}

nano_storage_cutover() {
    local step idx canary pending ch_kept_for_backfill=0 backfill_summary=""
    nano_cutover_lock_acquire
    nano_cutover_journal_check
    step=$(nano_cutover_journal_get step)
    if [[ "$(nano_cutover_journal_get action)" == cutover && "$step" == committed \
        && "$(nano_cutover_env_value NANO_STORAGE_ENGINE)" == nanostore ]]; then
        # R3-a1-3: trust the live containers, not the journal. Another tool (an older
        # scripts/nano restart, a manual compose up) may have recreated the app from the base
        # file, putting it back on the stopped ClickHouse.
        if nano_cutover_app_on_nanostore; then
            nano_cutover_record_overlay \
                || fail "Could not record $NANO_CUTOVER_OVERLAY_NAME in NANO_COMPOSE_OVERLAYS. Retry: ./install.sh --cutover-to-nanostore"
            if [[ ! -x "${NANO_INSTALL_DIR:-$PWD}/.nano-generated/nanostore-backup-cron.sh" ]] \
                && declare -F configure_nanostore_backups >/dev/null 2>&1; then
                configure_nanostore_backups --runner-only \
                    || warn "Could not prepare .nano-generated/nanostore-backup-cron.sh; run scripts/nano-ocsf-backup.py manually."
            fi
            ok "This install already runs on nanostore (cutover committed, app verified)."
            nano_cutover_lock_release
            return 0
        fi
        warn "The cutover is committed but nano-api/nano-search/nano-jobs are not running the nanostore configuration; moving them back to nanostore."
        if declare -F ensure_nanostore_nofile_limit >/dev/null 2>&1; then
            ensure_nanostore_nofile_limit .env
        fi
        nano_cutover_dc nanostore up -d --no-deps nanostore-edge "${NANO_CUTOVER_APP_SERVICES[@]}" \
            || fail "Could not move the app back to nanostore. Retry: ./install.sh --cutover-to-nanostore"
        pending=$(nano_cutover_wait_services nanostore "${NANO_CUTOVER_APP_WAIT:-300}" nanostore-edge "${NANO_CUTOVER_APP_SERVICES[@]}") \
            || fail "The app did not become healthy on nanostore ($pending). Retry: ./install.sh --cutover-to-nanostore"
        nano_cutover_record_overlay \
            || fail "Could not record $NANO_CUTOVER_OVERLAY_NAME in NANO_COMPOSE_OVERLAYS. Retry: ./install.sh --cutover-to-nanostore"
        ok "The app runs on nanostore again (overlay recorded in NANO_COMPOSE_OVERLAYS)."
        nano_cutover_lock_release
        return 0
    fi
    [[ "$(nano_cutover_journal_get action)" == cutover && "$step" != aborted ]] || step=""
    idx=$(nano_cutover_step_index "$step")
    [[ -n "$step" ]] && log "Resuming the nanostore cutover after step '$step' (journal $(nano_cutover_state_file))"

    nano_cutover_preflight
    (( idx >= 1 )) || nano_cutover_journal_write cutover preflight
    log "Preflight passed: in-place switch of compose project with $NANO_CUTOVER_BASE_COMPOSE"

    if (( idx < 2 )); then
        nano_cutover_ensure_spool_image \
            || fail "Could not pull the nanostore image. ClickHouse still serves; nothing was changed. Retry: ./install.sh --cutover-to-nanostore"
        nano_cutover_ensure_tokens
        if declare -F ensure_nanostore_nofile_limit >/dev/null 2>&1; then
            ensure_nanostore_nofile_limit .env
        fi
        log "Starting the nanostore engine on volume nanostore_data (ClickHouse and Vector keep serving)"
        nano_cutover_dc nanostore up -d --no-deps nano-spool \
            || fail "Could not start nanostore. ClickHouse still serves; nothing else was changed. Retry: ./install.sh --cutover-to-nanostore"
        nano_cutover_nanostore_ready "${NANO_CUTOVER_READYZ_WAIT:-180}" \
            || fail "nanostore did not report /readyz healthy. ClickHouse still serves; nothing was switched. See: docker compose logs nano-spool. Retry: ./install.sh --cutover-to-nanostore (or undo: ./install.sh --rollback-to-clickhouse)"
        nano_cutover_journal_write cutover start_nanostore
        ok "nanostore is healthy (/readyz)"
    fi

    if (( idx < 3 )); then
        log "Closing ingest, letting Vector deliver what it accepted, then moving ingest and the app to nanostore"
        # NAN-5566 (R3-a1-4): close ingest at nginx and Vector's published ports, wait until Vector
        # has handed every event it accepted to ClickHouse, then stop it. A stop before that
        # would strand acked events in its disk buffer: they would never reach nanostore.
        if nano_cutover_load_vq && nano_vq_running vector; then
            nano_vq_close
            nano_vq_drain "${NANO_VECTOR_DRAIN_SECS:-120}"
            if ! nano_vq_require_drained; then
                nano_cutover_reopen_ingest
                fail "Vector did not confirm it delivered everything it accepted, so it was not stopped and nothing was switched (ingest is open again). Check ClickHouse, then retry: ./install.sh --cutover-to-nanostore"
            fi
        elif ! nano_cutover_load_vq; then
            warn "scripts/lib/vector-quiesce.sh is missing: Vector is stopped without the close-and-drain step (events in its disk buffer may not reach ClickHouse)."
        fi
        nano_cutover_dc clickhouse stop --timeout "${NANO_VQ_STOP_TIMEOUT:-120}" vector \
            || { nano_cutover_reopen_ingest; fail "Could not stop Vector. Nothing was switched (ingest is open again). Retry: ./install.sh --cutover-to-nanostore"; }
        nano_cutover_dc clickhouse stop vector-tap >/dev/null 2>&1 || true
        if ! nano_cutover_dc nanostore up -d --no-deps nanostore-edge "${NANO_CUTOVER_APP_SERVICES[@]}"; then
            nano_cutover_switch_back_or_fail "app switch failed"
            fail "Could not move the app to nanostore; switched back to ClickHouse and Vector. Retry: ./install.sh --cutover-to-nanostore"
        fi
        if ! pending=$(nano_cutover_wait_services nanostore "${NANO_CUTOVER_APP_WAIT:-300}" nanostore-edge "${NANO_CUTOVER_APP_SERVICES[@]}"); then
            nano_cutover_switch_back_or_fail "app not healthy on nanostore"
            fail "The app did not become healthy on nanostore ($pending); switched back to ClickHouse and Vector. Nothing in .env changed."
        fi
        log "Canary: sending one event through the ingest port and searching for it in nanostore"
        if ! canary=$(nano_cutover_canary); then
            nano_cutover_switch_back_or_fail "canary failed"
            fail "Canary ${canary} failed; switched back to ClickHouse and Vector. Nothing in .env changed. The nanostore engine and its volume are left for inspection (docker compose logs nano-spool)."
        fi
        # Recreate nginx under the nanostore overlay so NANO_OTLP_ACCEPT_JSON=1 is baked into the
        # container (surviving restarts/reboots) and `/run/nano-ingest/closed` is cleared atomically.
        nano_cutover_dc nanostore up -d --no-deps nginx >/dev/null 2>&1 || true
        # Also clear any residual ingest-closed marker when nginx was not recreated.
        nano_cutover_reopen_ingest
        ok "Canary ${canary} was ingested through the ingest port and verified"
        nano_cutover_dc clickhouse stop agentlane-gate >/dev/null 2>&1 || true
        if [[ "${NANO_CUTOVER_NO_BACKFILL:-0}" == "1" ]]; then
            nano_cutover_dc clickhouse stop clickhouse \
                || warn "Could not stop ClickHouse; it is no longer used. Stop it later: docker compose --env-file .env -f ${NANO_CUTOVER_BASE_COMPOSE} stop clickhouse clickhouse-netns"
        else
            local hist="" probe_rc=0 hist_tbl="" hist_rows="" hist_min="" hist_max="" bf_state=""
            hist=$(nano_cutover_probe_clickhouse_history) || probe_rc=$?
            if (( probe_rc != 0 )); then
                ch_kept_for_backfill=1
                warn "Could not probe ClickHouse for historical rows; keeping ClickHouse running read-only so you can check history and start backfill via POST /api/admin/storage-migration/start."
                backfill_summary="probe error (ClickHouse kept running read-only; start manually if historical rows exist)"
            else
                if [[ -n "$hist" ]]; then
                    IFS=$'\t' read -r hist_tbl hist_rows hist_min hist_max <<<"$hist"
                fi
                if [[ -n "$hist_rows" ]]; then
                    ch_kept_for_backfill=1
                    log "Detected ${hist_rows} historical row(s) in ClickHouse (${hist_tbl}, ${hist_min} -> ${hist_max}); starting newest-first background backfill"
                    if bf_state=$(nano_cutover_auto_start_backfill "$hist_tbl" "$hist_rows" "$hist_min" "$hist_max"); then
                        if [[ "$bf_state" == "completed" ]]; then
                            ok "Historical backfill for ${hist_tbl} is already completed and verified"
                            backfill_summary="already completed and verified (${hist_tbl})"
                        else
                            ok "Historical backfill started automatically (${hist_rows} rows from ${hist_tbl}, newest-first)"
                            backfill_summary="started (${hist_rows} rows from ${hist_tbl}, ${hist_min} -> ${hist_max})"
                        fi
                    else
                        warn "Could not auto-start historical backfill (${bf_state:-HTTP none}); ClickHouse was kept running read-only so you can start backfill via POST /api/admin/storage-migration/start."
                        backfill_summary="pending manual start (${hist_rows} rows from ${hist_tbl}; ClickHouse kept running)"
                    fi
                else
                    nano_cutover_dc clickhouse stop clickhouse \
                        || warn "Could not stop ClickHouse; it is no longer used. Stop it later: docker compose --env-file .env -f ${NANO_CUTOVER_BASE_COMPOSE} stop clickhouse clickhouse-netns"
                fi
            fi
        fi
        nano_cutover_journal_write cutover switch
    fi

    nano_cutover_env_set "NANO_OCSF_DATA_DIR=/var/lib/nanostore" "NANO_STORAGE_INPLACE=1" \
        || fail "The switch finished but .env could not be updated. Retry: ./install.sh --cutover-to-nanostore"
    nano_cutover_record_overlay \
        || fail "The switch finished but $NANO_CUTOVER_OVERLAY_NAME could not be recorded in NANO_COMPOSE_OVERLAYS. Retry: ./install.sh --cutover-to-nanostore"
    # Written LAST: until here a plain ./install.sh resumes the cutover from the journal.
    nano_cutover_env_set "NANO_STORAGE_ENGINE=nanostore" \
        || fail "The switch finished but .env could not record NANO_STORAGE_ENGINE=nanostore. Retry: ./install.sh --cutover-to-nanostore"
    nano_cutover_journal_write cutover committed
    nano_cutover_lock_release
    ok "Cutover to nanostore committed (NANO_STORAGE_ENGINE=nanostore in .env)"
    # Generate the Docker Compose nanostore backup wrapper without mutating .env or crontab.
    if declare -F configure_nanostore_backups >/dev/null 2>&1; then
        configure_nanostore_backups --runner-only \
            || warn "Could not prepare .nano-generated/nanostore-backup-cron.sh; run scripts/nano-ocsf-backup.py manually."
    fi
    # If resumed after `cutover switch`, inspect live ClickHouse container state so summary is accurate.
    if (( ! ch_kept_for_backfill )) && [[ -n "$(nano_cutover_dc clickhouse ps -q clickhouse 2>/dev/null)" ]]; then
        ch_kept_for_backfill=1
        backfill_summary="in progress (ClickHouse kept running read-only from prior switch step)"
    fi
    if (( ch_kept_for_backfill )); then
        printf '  Historical backfill: %s — watch live progress in the Search UI.\n' "$backfill_summary"
        printf '  ClickHouse stays running read-only while draining (Vector is stopped; zero new writes go to ClickHouse).\n'
        printf '  Once backfill reaches 100%% verified, stop ClickHouse to reclaim RAM: docker compose --env-file .env -f %s stop clickhouse clickhouse-netns\n' "$NANO_CUTOVER_BASE_COMPOSE"
        printf '  Or permanently remove ClickHouse containers & volume: cd %s && ./install.sh --decommission-clickhouse\n' "${NANO_INSTALL_DIR:-$PWD}"
    else
        printf '  ClickHouse data is kept in its volume (stopped). Events from now on go to nanostore only.\n'
        printf '  To reclaim ClickHouse disk space permanently once you no longer need rollback: cd %s && ./install.sh --decommission-clickhouse --force\n' "${NANO_INSTALL_DIR:-$PWD}"
    fi
    if [[ -x "${NANO_INSTALL_DIR:-$PWD}/.nano-generated/nanostore-backup-cron.sh" ]]; then
        printf '  Snapshot backup: cd %s && ./.nano-generated/nanostore-backup-cron.sh --include-events\n' "${NANO_INSTALL_DIR:-$PWD}"
    fi
    printf '  Roll back: cd %s && ./install.sh --rollback-to-clickhouse\n' "${NANO_INSTALL_DIR:-$PWD}"
}

# --- rollback -----------------------------------------------------------------------------
nano_storage_rollback() {
    local action step pending
    [[ -f .env ]] || fail "--rollback-to-clickhouse needs this install's .env in ${NANO_INSTALL_DIR:-$PWD}."
    [[ -f "$NANO_CUTOVER_BASE_COMPOSE" ]] \
        || fail "--rollback-to-clickhouse works on a single-host install made from $NANO_CUTOVER_BASE_COMPOSE; it is not in ${NANO_INSTALL_DIR:-$PWD}."
    command -v docker >/dev/null 2>&1 || fail "--rollback-to-clickhouse needs docker."
    nano_cutover_lock_acquire
    nano_cutover_journal_check
    if [[ "$(nano_cutover_env_value NANO_CLICKHOUSE_DECOMMISSIONED)" == "1" \
        || "$(nano_cutover_journal_get note)" == "clickhouse_decommissioned" ]]; then
        nano_cutover_lock_release
        fail "ClickHouse was permanently decommissioned on this install (its containers and data volume were removed); --rollback-to-clickhouse is no longer available."
    fi
    action=$(nano_cutover_journal_get action)
    step=$(nano_cutover_journal_get step)
    if [[ -z "$action" && "$(nano_cutover_env_value NANO_STORAGE_INPLACE)" != 1 ]]; then
        nano_cutover_lock_release
        fail "No in-place nanostore cutover is recorded for this install ($(nano_cutover_state_file) is missing and .env has no NANO_STORAGE_INPLACE=1); nothing to roll back."
    fi
    if [[ "$action:$step" == "rollback:done" ]]; then
        ok "This install already runs on ClickHouse (rollback finished)."
        nano_cutover_lock_release
        return 0
    fi
    [[ "$action" == rollback ]] || step=""
    [[ -n "$step" ]] && log "Resuming the rollback after step '$step'"

    local ridx
    case "$step" in
        start) ridx=1 ;; clickhouse_up) ridx=2 ;; switched_back) ridx=3 ;; "") ridx=0 ;;
        *) fail "Unknown rollback step '$step' in $(nano_cutover_state_file)." ;;
    esac
    (( ridx >= 1 )) || nano_cutover_journal_write rollback start
    if (( ridx < 3 )); then
        # Best-effort pause of any active ClickHouse -> nanostore backfill while nano-api still serves.
        nano_cutover_pause_backfill
    fi
    if (( ridx < 2 )); then
        log "Starting ClickHouse and waiting until it answers"
        # ClickHouse joins clickhouse-netns's network namespace (NAN-5880). Operators stop both
        # clickhouse and clickhouse-netns after backfill drains, so bring clickhouse-netns up first
        # whenever the compose stack defines it.
        if nano_cutover_has_service clickhouse clickhouse-netns; then
            nano_cutover_dc clickhouse up -d --no-deps clickhouse-netns \
                || fail "Could not start clickhouse-netns; nothing else was changed. Retry: ./install.sh --rollback-to-clickhouse"
            pending=$(nano_cutover_wait_services clickhouse "${NANO_CUTOVER_CH_WAIT:-300}" clickhouse-netns) \
                || fail "clickhouse-netns did not start ($pending). nanostore still serves. Retry: ./install.sh --rollback-to-clickhouse"
        fi
        nano_cutover_dc clickhouse up -d --no-deps clickhouse \
            || fail "Could not start ClickHouse; nothing else was changed. Retry: ./install.sh --rollback-to-clickhouse"
        pending=$(nano_cutover_wait_services clickhouse "${NANO_CUTOVER_CH_WAIT:-300}" clickhouse) \
            || fail "ClickHouse did not become healthy ($pending). nanostore still serves. Retry: ./install.sh --rollback-to-clickhouse"
        nano_cutover_journal_write rollback clickhouse_up
    fi
    if (( ridx < 3 )); then
        log "Moving ingest back to Vector and the app back to ClickHouse"
        # Recreate nginx under the ClickHouse compose stack BEFORE Vector starts taking traffic so
        # NANO_OTLP_ACCEPT_JSON is stripped from container env (surviving restarts/reboots) and the
        # strict protobuf-only OTLP/HTTP 415 guard is restored in front of Vector.
        nano_cutover_dc clickhouse up -d --no-deps nginx >/dev/null 2>&1 || true
        local err all_ch_overlays
        local -a wait_svcs=(clickhouse vector "${NANO_CUTOVER_APP_SERVICES[@]}")
        err=$(nano_cutover_back_to_clickhouse_containers) \
            || fail "Could not move ingest and the app back to ClickHouse: ${err}. The rollback is NOT finished. Retry: ./install.sh --rollback-to-clickhouse"
        all_ch_overlays=" $(nano_cutover_env_value NANO_CUTOVER_SAVED_CH_OVERLAYS) $(nano_cutover_env_value NANO_COMPOSE_OVERLAYS) "
        if [[ "$all_ch_overlays" == *" docker-compose.agentlane-gate.yml "* ]]; then
            nano_cutover_dc clickhouse up -d --no-deps agentlane-gate >/dev/null 2>&1 || true
        fi
        if [[ "$all_ch_overlays" == *" docker-compose.agentlane-imported-tls.yml "* ]]; then
            nano_cutover_dc clickhouse up -d --no-deps agentlane-gate-tls >/dev/null 2>&1 || true
        fi
        # Wait for vector-tap (no healthcheck; state=running) only when NANO_VECTOR_TAP_TOKEN is
        # configured, matching scripts/nano-upgrade.py (without the token it exits on-failure:3).
        if [[ -n "${NANO_VECTOR_TAP_TOKEN:-$(nano_cutover_env_value NANO_VECTOR_TAP_TOKEN)}" ]] \
            && nano_cutover_has_service clickhouse vector-tap; then
            wait_svcs+=(vector-tap)
        fi
        pending=$(nano_cutover_wait_services clickhouse "${NANO_CUTOVER_APP_WAIT:-300}" "${wait_svcs[@]}") \
            || fail "The app did not become healthy on ClickHouse ($pending). Retry: ./install.sh --rollback-to-clickhouse"
        nano_cutover_journal_write rollback switched_back
    fi
    nano_cutover_unrecord_overlay \
        || fail "The app runs on ClickHouse again but $NANO_CUTOVER_OVERLAY_NAME could not be removed from NANO_COMPOSE_OVERLAYS. Retry: ./install.sh --rollback-to-clickhouse"
    nano_cutover_env_set "NANO_STORAGE_ENGINE=clickhouse" "NANO_OCSF_DATA_DIR=" "NANO_STORAGE_INPLACE=" \
        || fail "The app runs on ClickHouse again but .env could not be restored. Retry: ./install.sh --rollback-to-clickhouse"
    # Stop (never remove) the engine: nanostore_data stays for a re-cutover or forensics.
    # Wave 6B (R3-a1-8): a failed stop fails the rollback; the journal is not marked done.
    nano_cutover_dc nanostore stop nano-spool >/dev/null 2>&1 \
        || fail "The app runs on ClickHouse again, but the nanostore engine (nano-spool) could not be stopped (check COMPOSE_PROFILES). The rollback is NOT finished. Retry: ./install.sh --rollback-to-clickhouse"
    nano_cutover_journal_write rollback "done"
    nano_cutover_lock_release
    ok "Rolled back to ClickHouse and Vector (NANO_STORAGE_ENGINE=clickhouse in .env)"
    printf '  The nanostore_data volume is kept. Events ingested while nanostore served stay there; they were not copied to ClickHouse.\n'
}

# --- decommission ClickHouse ---------------------------------------------------------------
# ClickHouse-era services stopped & removed by --decommission-clickhouse.
# vector-netns is intentionally EXCLUDED because nanostore-edge shares service:vector-netns.
NANO_DECOMMISSION_CH_SERVICES=(
    clickhouse
    clickhouse-netns
    clickhouse-preflight
    clickhouse-migrate
    vector
    vector-tap
    agentlane-gate
    agentlane-gate-tls
)

# Resolve this install's Compose project name (prefer live container label, else .env / dir).
nano_cutover_project_name() {
    local svc id proj=""
    for svc in nano-spool nano-api postgres; do
        id=$(nano_cutover_dc nanostore ps -q "$svc" 2>/dev/null | sed -n 1p)
        if [[ -n "$id" ]]; then
            proj=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$id" 2>/dev/null || true)
            [[ -n "$proj" ]] && break
        fi
    done
    if [[ -z "$proj" ]]; then
        proj="${COMPOSE_PROJECT_NAME:-$(nano_cutover_env_value COMPOSE_PROJECT_NAME)}"
    fi
    if [[ -z "$proj" ]]; then
        proj=$(basename "${NANO_INSTALL_DIR:-$PWD}")
    fi
    printf '%s' "$proj" | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9_-]//g; s/^[_-]*//'
}

# Strict allowlist + denylist guard: ONLY ClickHouse data/log volumes may ever be removed.
nano_cutover_is_safe_ch_volume() {
    local v="${1:-}"
    [[ -n "$v" ]] || return 1
    case "$v" in
        *postgres*|*dragonfly*|*redis*|*nanostore*|*witness*|*api-data*|*vector-dynamic*|*vector-validation*|*prometheus*|*grafana*)
            return 1 ;;
    esac
    [[ "$v" =~ (^|_)nano-clickhouse-(data|logs)$ ]]
}

# Discover ClickHouse volumes owned by this install's Compose project.
nano_cutover_discover_ch_volumes() {
    local proj ch_cid v seen=" "
    proj=$(nano_cutover_project_name)
    ch_cid=$(nano_cutover_dc clickhouse ps -aq clickhouse 2>/dev/null | sed -n 1p)
    if [[ -n "$ch_cid" ]]; then
        while IFS= read -r v; do
            v="${v//$'\r'/}"
            [[ -n "$v" ]] || continue
            nano_cutover_is_safe_ch_volume "$v" || continue
            [[ "$seen" == *" $v "* ]] && continue
            seen+="$v "
            printf '%s\n' "$v"
        done < <(docker inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}}{{println}}{{end}}{{end}}' "$ch_cid" 2>/dev/null || true)
    fi
    if [[ -n "$proj" ]]; then
        while IFS= read -r v; do
            v="${v//$'\r'/}"
            [[ -n "$v" ]] || continue
            nano_cutover_is_safe_ch_volume "$v" || continue
            [[ "$seen" == *" $v "* ]] && continue
            seen+="$v "
            printf '%s\n' "$v"
        done < <(docker volume ls --filter "label=com.docker.compose.project=${proj}" --format '{{.Name}}' 2>/dev/null || true)
        for v in "${proj}_nano-clickhouse-data" "${proj}_nano-clickhouse-logs"; do
            [[ "$seen" == *" $v "* ]] && continue
            if docker volume inspect "$v" >/dev/null 2>&1; then
                seen+="$v "
                printf '%s\n' "$v"
            fi
        done
    fi
}

# Query PostgreSQL storage_migration_jobs to verify historical backfill finished with
# decommission_verified = true. Prints human-readable status and exits 0 ONLY when verified.
nano_cutover_check_backfill_decommission_ready() {
    local pg_user pg_db sql out rc=0 status verified tbl rows est
    pg_user=$(nano_cutover_env_value POSTGRES_USER)
    pg_db=$(nano_cutover_env_value POSTGRES_DB)
    [[ "$pg_user" =~ ^[A-Za-z_][A-Za-z0-9_-]*$ ]] || pg_user="nanosiem"
    [[ "$pg_db" =~ ^[A-Za-z_][A-Za-z0-9_-]*$ ]] || pg_db="nanosiem"
    sql="SELECT CASE WHEN to_regclass('public.storage_migration_jobs') IS NULL THEN 'no_table' ELSE COALESCE((SELECT status || '|' || CASE WHEN decommission_verified THEN 'true' ELSE 'false' END || '|' || source_table || '|' || rows_migrated || '|' || total_estimated_rows FROM storage_migration_jobs ORDER BY updated_at DESC LIMIT 1), 'no_jobs') END;"
    out=$(nano_cutover_dc nanostore exec -T postgres \
        psql -X --set ON_ERROR_STOP=1 --username="$pg_user" --dbname="$pg_db" \
        --tuples-only --no-align -c "$sql" 2>/dev/null) || rc=$?
    out=$(printf '%s\n' "$out" | tr -d '\r' | sed -n '/[^[:space:]]/ { s/^[[:space:]]*//; s/[[:space:]]*$//; p; q; }')
    if (( rc != 0 )) || [[ -z "$out" ]]; then
        printf 'could not query PostgreSQL storage_migration_jobs (postgres container unreachable or query failed)'
        return 1
    fi
    case "$out" in
        no_table)
            printf 'storage_migration_jobs table is not present in PostgreSQL'
            return 1 ;;
        no_jobs)
            printf 'no completed verified backfill job recorded in storage_migration_jobs (e.g. cutover ran with --no-backfill or ClickHouse had no rows)'
            return 1 ;;
    esac
    IFS='|' read -r status verified tbl rows est <<<"$out"
    if [[ "$status" == "completed" && "$verified" == "true" ]]; then
        printf 'completed (%s: %s/%s rows migrated, decommission_verified=true)' "${tbl:-ocsf_logs}" "${rows:-0}" "${est:-0}"
        return 0
    fi
    printf 'backfill job for %s has status=%s, decommission_verified=%s (%s/%s rows migrated)' \
        "${tbl:-ocsf_logs}" "${status:-unknown}" "${verified:-false}" "${rows:-0}" "${est:-0}"
    return 1
}

# Fail-closed decommission of retired ClickHouse-era containers and (by default) ClickHouse
# data volume after a committed in-place ClickHouse -> nano/spool cutover.
nano_storage_decommission_clickhouse() {
    local eng inplace action step spool_state remove_volumes force_flag yes_flag
    local svc cid vol bf_msg="" bf_rc=0 reply=""
    local -a found_services=() found_volumes=()

    [[ -f .env ]] || fail "--decommission-clickhouse needs this install's .env in ${NANO_INSTALL_DIR:-$PWD}. Nothing was changed."
    [[ -f "$NANO_CUTOVER_BASE_COMPOSE" ]] \
        || fail "--decommission-clickhouse works on a single-host install made from $NANO_CUTOVER_BASE_COMPOSE; it is not in ${NANO_INSTALL_DIR:-$PWD}. Nothing was changed."
    command -v docker >/dev/null 2>&1 || fail "--decommission-clickhouse needs docker. Nothing was changed."

    remove_volumes="${NANO_DECOMMISSION_REMOVE_VOLUMES:-1}"
    force_flag="${NANO_DECOMMISSION_FORCE:-0}"
    yes_flag="${NANO_DECOMMISSION_YES:-0}"

    nano_cutover_lock_acquire
    nano_cutover_journal_check

    eng=$(nano_cutover_env_value NANO_STORAGE_ENGINE | tr '[:upper:]' '[:lower:]')
    inplace=$(nano_cutover_env_value NANO_STORAGE_INPLACE)
    action=$(nano_cutover_journal_get action)
    step=$(nano_cutover_journal_get step)

    if [[ "$eng" != "nanostore" && "$eng" != "spool" ]]; then
        nano_cutover_lock_release
        fail "Refusing to decommission ClickHouse: NANO_STORAGE_ENGINE is '${eng:-unset}', not nanostore/spool. Cut over first with ./install.sh --cutover-to-nanostore. Nothing was changed."
    fi
    if [[ "$inplace" != "1" ]]; then
        nano_cutover_lock_release
        fail "Refusing to decommission ClickHouse: NANO_STORAGE_INPLACE is '${inplace:-unset}', not 1 (this install is not a committed in-place ClickHouse -> nano/spool cutover). Nothing was changed."
    fi
    if [[ "$action:$step" != "cutover:committed" ]]; then
        nano_cutover_lock_release
        fail "Refusing to decommission ClickHouse: cutover journal is '${action:-none}:${step:-none}', not 'cutover:committed'. Complete the cutover first (./install.sh --cutover-to-nanostore). Nothing was changed."
    fi

    spool_state=$(nano_cutover_service_state nanostore nano-spool)
    if [[ "$spool_state" != "healthy" && "$spool_state" != "running" ]]; then
        if [[ "$force_flag" == "1" ]]; then
            warn "nano-spool state is '${spool_state}' (bypassed with --force)."
        else
            nano_cutover_lock_release
            fail "Refusing to decommission ClickHouse while nano-spool is not running/healthy (state=${spool_state}). Ensure nano/spool is healthy first (or pass --force to override). Nothing was changed."
        fi
    fi

    for svc in "${NANO_DECOMMISSION_CH_SERVICES[@]}"; do
        cid=$(nano_cutover_dc clickhouse ps -aq "$svc" 2>/dev/null | sed -n 1p)
        [[ -n "$cid" ]] && found_services+=("$svc")
    done
    if [[ "$remove_volumes" == "1" ]]; then
        while IFS= read -r vol; do
            [[ -n "$vol" ]] && found_volumes+=("$vol")
        done < <(nano_cutover_discover_ch_volumes)
    fi

    if [[ "$(nano_cutover_env_value NANO_CLICKHOUSE_DECOMMISSIONED)" == "1" \
        && ${#found_services[@]} -eq 0 && ${#found_volumes[@]} -eq 0 ]]; then
        ok "ClickHouse is already decommissioned on this install (no ClickHouse-era containers or volumes remain)."
        nano_cutover_lock_release
        return 0
    fi

    bf_msg=$(nano_cutover_check_backfill_decommission_ready) || bf_rc=$?
    if (( bf_rc == 0 )); then
        ok "Historical backfill verified complete: ${bf_msg}"
    elif [[ "$force_flag" == "1" ]]; then
        warn "Bypassing historical backfill verification (--force): ${bf_msg}"
    else
        nano_cutover_lock_release
        fail "Refusing to decommission ClickHouse: ${bf_msg}. Wait until backfill completes (decommission_verified=true in GET /api/admin/storage-migration/status), or re-run with --force to override. Nothing was changed."
    fi

    warn "ClickHouse decommission targets:"
    if (( ${#found_services[@]} > 0 )); then
        printf '  Containers to stop and remove: %s\n' "${found_services[*]}" >&2
    else
        printf '  Containers to stop and remove: (none found)\n' >&2
    fi
    if [[ "$remove_volumes" == "1" ]]; then
        if (( ${#found_volumes[@]} > 0 )); then
            printf '  Volumes to DELETE permanently: %s\n' "${found_volumes[*]}" >&2
        else
            printf '  Volumes to DELETE permanently: (none found)\n' >&2
        fi
        warn "IRREVERSIBLE: removing ClickHouse containers and data volume(s) permanently deletes ClickHouse data and disables ./install.sh --rollback-to-clickhouse."
    else
        printf '  Volumes: KEPT (--keep-volumes requested; nano-clickhouse-data will not be deleted)\n' >&2
        warn "Stopping and removing ClickHouse-era containers (data volumes kept via --keep-volumes)."
    fi
    printf '  Untouched: PostgreSQL, Dragonfly, nanostore_data, vector-netns, and all active nano/spool services.\n' >&2

    if [[ "$yes_flag" == "1" ]]; then
        log "Confirmation accepted via --yes"
    elif [[ "${NANO_NONINTERACTIVE:-0}" == "1" ]] || [[ ! -t 0 ]]; then
        nano_cutover_lock_release
        fail "Refusing to decommission ClickHouse without confirmation. Pass --yes (or run interactively on a terminal) to confirm irreversible removal. Nothing was changed."
    else
        printf "Type 'decommission' (or 'yes') to proceed [N]: " >&2
        IFS= read -r reply || reply=""
        reply=$(printf '%s' "$reply" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')
        if [[ "$reply" != "decommission" && "$reply" != "yes" ]]; then
            nano_cutover_lock_release
            fail "ClickHouse decommission cancelled. Nothing was changed."
        fi
    fi

    if [[ "$force_flag" == "1" ]]; then
        nano_cutover_pause_backfill
    fi

    for svc in "${found_services[@]}"; do
        log "Stopping and removing retired service: ${svc}"
        nano_cutover_dc clickhouse stop "$svc" >/dev/null 2>&1 || true
        nano_cutover_dc clickhouse rm -f -s "$svc" >/dev/null 2>&1 \
            || fail "Could not remove container for retired service '${svc}'. Inspect with: docker ps -a"
    done

    if [[ "$remove_volumes" == "1" ]]; then
        for vol in "${found_volumes[@]}"; do
            nano_cutover_is_safe_ch_volume "$vol" \
                || fail "Refusing to remove volume '${vol}' (failed ClickHouse volume safety check)."
            log "Removing ClickHouse volume: ${vol}"
            docker volume rm "$vol" >/dev/null 2>&1 \
                || fail "Could not remove ClickHouse volume '${vol}' (verify no container is still mounting it)."
        done
        nano_cutover_env_set "NANO_CLICKHOUSE_DECOMMISSIONED=1" "NANO_CUTOVER_SAVED_CH_OVERLAYS=" \
            || fail "ClickHouse containers/volumes were removed, but .env could not record NANO_CLICKHOUSE_DECOMMISSIONED=1."
        nano_cutover_journal_write cutover committed clickhouse_decommissioned
    fi

    nano_cutover_lock_release
    ok "ClickHouse decommissioned cleanly."
    if [[ "$remove_volumes" == "1" ]]; then
        printf '  Removed containers: %s\n' "${found_services[*]:-none}"
        printf '  Removed volumes:    %s\n' "${found_volumes[*]:-none}"
        printf '  Rollback disabled:  ./install.sh --rollback-to-clickhouse is no longer available.\n'
    else
        printf '  Removed containers: %s\n' "${found_services[*]:-none}"
        printf '  Volumes kept:       nano-clickhouse-data preserved (--keep-volumes).\n'
    fi
    printf '  Upgrades safe:      scripts/nano upgrade and scripts/nano restart will never restart ClickHouse or Vector.\n'
}
