#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# NAN-6339: what will this upgrade change for this installation? (Docker Compose)
#
#   scripts/nano upgrade-check [--json] [--details] [--container NAME]
#
# Reads .env and the PostgreSQL database of the version that still runs, and
# prints a report. It changes nothing. scripts/nano upgrade and install.sh call
# it before an upgrade and print the report. They stop only when it starts with
# "DO NOT UPGRADE YET": the text of some events would be lost.
#
# On a deployment with several servers, "scripts/nano upgrade" on the coordinator
# sends this script and the SQL of the new package to the other servers over SSH
# (bash -s). It asks each server for its settings first (--settings, fixed words
# only), and then passes them to the PostgreSQL server (--use). Nothing of the
# new version has to be installed there.
#
# It stops itself after 90 seconds, also where there is no "timeout" command.
#
# Exit code: 0 the report was printed (also when it lists something),
#            3 the check could not run, 2 wrong arguments.
{ set +x; } 2>/dev/null
set -euo pipefail

FORMAT=text DETAILS=no CONTAINER="" MODE=report USE="" LIMIT=90
if [[ -n ${NANO_PRE_CHECK_SQL:-} ]]; then
    LIB_DIR="" INSTALL_DIR=""
else
    LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
    INSTALL_DIR="$(cd "$LIB_DIR/../.." && pwd -P)"
fi

usage() {
    cat <<'U'
Usage: scripts/nano upgrade-check [--json] [--details] [--container NAME] [--install-dir DIR]

Shows what the new version will change for this installation, before you upgrade.
It only reads. Run it on the server that runs nano's PostgreSQL.

  --json            print JSON
  --details         also list what cannot be checked here
  --container NAME  the PostgreSQL container, if nano does not find it
  --install-dir DIR where nano is installed (default: this directory)
U
}

while (($#)); do
    case "$1" in
        --json) FORMAT=json ;;
        --details) DETAILS=yes ;;
        --settings) MODE=settings ;;
        --container | --install-dir | --use | --limit)
            (($# >= 2)) || { echo "$1 needs a value" >&2; exit 2; }
            case "$1" in
                --container) CONTAINER=$2 ;;
                --install-dir) INSTALL_DIR=$2 ;;
                --use) USE="$USE $2" ;;
                --limit) [[ $2 =~ ^[1-9][0-9]?$ ]] || { echo "--limit needs 1 to 99" >&2; exit 2; }; LIMIT=$2 ;;
            esac
            shift ;;
        -h | --help) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

not_run() {
    echo "Pre-upgrade check: not run. $*"
    exit 3
}

check() {
INSTALL_DIR="$(cd "$INSTALL_DIR" 2>/dev/null && pwd -P)" || not_run "The install directory does not exist."
ENV_FILE="$INSTALL_DIR/.env"
SQL_FILE="$LIB_DIR/pre-upgrade-check.sql"
[[ -n ${NANO_PRE_CHECK_SQL:-} || -r $SQL_FILE ]] || not_run "$SQL_FILE is missing from this package."
command -v docker >/dev/null 2>&1 || not_run "Docker is not installed on this server."

# As Compose reads it: the last value wins, "export" is allowed, and a comment
# starts at " #" outside quotes.
env_value() {
    [[ -r $ENV_FILE ]] || return 0
    LC_ALL=C awk -v k="$1" -v sq="'" '
        NR == 1 { sub(/^\357\273\277/, "") }
        { sub(/\r$/, ""); sub(/^[ \t]*(export[ \t]+)?/, "") }
        index($0, k) == 1 && substr($0, length(k) + 1) ~ /^[ \t]*[=:]/ {
            v = substr($0, length(k) + 1); sub(/^[ \t]*[=:][ \t]*/, "", v)
            q = substr(v, 1, 1)
            if ((q == "\"" || q == sq) && (end = index(substr(v, 2), q))) v = substr(v, 2, end - 1)
            else { sub(/(^| +)#.*$/, "", v); sub(/[ \t]+$/, "", v) }
        }
        END { print v }' "$ENV_FILE"
}

# --- the containers of this installation --------------------------------------
# One "docker ps" for all of them: a server can run many containers.
running=$(docker ps --filter label=com.docker.compose.service --format \
    '{{.ID}}|{{.Label "com.docker.compose.service"}}|{{.Label "com.docker.compose.project"}}|{{.Label "com.docker.compose.project.working_dir"}}|{{.Label "com.docker.compose.project.config_files"}}' \
    </dev/null 2>/dev/null) || not_run "Docker did not answer, so nano's containers could not be found."
own_project=$(env_value COMPOSE_PROJECT_NAME)

# containers_of id|files SERVICE...: the running containers of these services, or
# the Compose files they were started with.
containers_of() {
    local what=$1 id service project dir files
    shift
    while IFS='|' read -r id service project dir files; do
        [[ -n $id && " $* " == *" $service "* ]] || continue
        # Another product on this server can also have a "postgres" service.
        if [[ -n $own_project && $project == "$own_project" ]] || [[ $dir == "$INSTALL_DIR" || $dir == "$INSTALL_DIR"/* ]]; then
            if [[ $what == id ]]; then echo "$id"; else echo "$files"; fi
        fi
    done <<<"$running"
}

if [[ $MODE == report && -z $CONTAINER ]]; then
    found=()
    while read -r id; do found+=("$id"); done < <(containers_of id postgres postgres-ha)
    case ${#found[@]} in
        1) CONTAINER=${found[0]} ;;
        0) not_run "nano's PostgreSQL does not run on this server. Run \"scripts/nano upgrade-check\" on the server where it runs, or name the container with --container." ;;
        *) not_run "More than one PostgreSQL container belongs to this installation. Name one with --container." ;;
    esac
fi

# --- settings. Only fixed words reach the database session, never a token. ---
settings() {
    local engine=unknown install_token=none install_shared=no allowlist_off=no log_filter_core=no
    local allowlist_leftover=no settings_incomplete=no
    local overlays files token list public kind value key filter id seen=no
    # "Could not look" is never reported as "no".
    [[ -r $ENV_FILE ]] || settings_incomplete=yes
    files=$(containers_of files postgres postgres-ha nano-api nanosiem-api nano-search nanosiem-search nano-spool)
    overlays=" $(env_value NANO_COMPOSE_OVERLAYS) $files "
    # The files of the running containers show the layout. Without them it stays
    # unknown, and then the checks of both layouts run.
    if [[ -n $files || -n $(containers_of id clickhouse vector) ]]; then engine=clickhouse; fi
    case "$(env_value NANO_STORAGE_ENGINE | tr '[:upper:]' '[:lower:]')" in
        nanostore | spool | nano/spool | nano-spool | ocsf | nano-ocsf) engine=nano ;;
        clickhouse) engine=clickhouse ;;
    esac
    if [[ $overlays == *nanostore* || $(env_value NANO_STORAGE_INPLACE) == 1 || -n $(env_value NANO_OCSF_DATA_DIR) ]]; then
        engine=nano
    fi

    # nano/spool accepts the install token only on a server that moved from Vector
    # in place (docker-compose.inplace-nanostore.yml passes it on).
    token=$(env_value VECTOR_AUTH_TOKEN)
    if [[ -n $token && ($overlays == *inplace-nanostore* || $(env_value NANO_STORAGE_INPLACE) == 1) ]]; then
        install_token=private
        # The list of the new package first: it can name more tokens.
        public=${NANO_PRE_CHECK_PUBLIC:-}
        for list in "${LIB_DIR%/scripts/lib}/config/known-public-secrets.txt" "$INSTALL_DIR/config/known-public-secrets.txt"; do
            if [[ -z $public && -r $list ]]; then public=$(<"$list"); fi
        done
        [[ -n $public ]] || settings_incomplete=yes
        while read -r kind value _; do
            if [[ $kind == vector_install_token && $value == "$token" ]]; then install_token=public; fi
        done <<<"$public"
        for key in NANO_PLATFORM_INGEST_TOKEN NANO_OCSF_INGEST_TOKEN NANO_INGEST_TOKEN; do
            if [[ $(env_value "$key") == "$token" ]]; then install_shared=yes; fi
        done
    fi

    # From the running containers, not from .env: v2.7.6 does not pass it on. The
    # allowlist counts as off only when every service that uses it has it off.
    for id in $(containers_of id nano-api nanosiem-api nano-search nanosiem-search nanosiem-agentlane); do
        value=$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$id" </dev/null 2>/dev/null \
            | awk 'index($0, "NANO_IP_ALLOWLIST_DISABLED=") == 1 { print tolower(substr($0, 28)) }') || { value=""; settings_incomplete=yes; }
        case "$value" in
            true | 1) if [[ $seen == no ]]; then allowlist_off=yes; fi ;;
            *) allowlist_off=no ;;
        esac
        seen=yes
    done

    # A line in .env that the running services do not have: v2.7.6 ignores it,
    # and the new version does not. The same reader as the warning of the upgrade.
    # Over SSH, the coordinator sends it in front of this script.
    if ! declare -F nano_ip_allowlist_off >/dev/null && [[ -r $LIB_DIR/allowlist-switch.sh ]]; then
        # shellcheck source=scripts/lib/allowlist-switch.sh
        . "$LIB_DIR/allowlist-switch.sh"
    fi
    value=0
    nano_ip_allowlist_off "$ENV_FILE" || value=$?
    case $value in
        0) if [[ $allowlist_off == no ]]; then allowlist_leftover=yes; fi ;;
        1) ;;
        *) settings_incomplete=yes ;;
    esac

    filter=$(env_value RUST_LOG)
    if [[ $filter == *nanosiem_core* && $filter != *nanosiem_rules* ]]; then log_filter_core=yes; fi
    # "uses_allowlist" only tells the coordinator whose answer counts.
    printf '%s\n' "engine=$engine" "install_token=$install_token" "install_shared=$install_shared" \
        "allowlist_off=$allowlist_off" "allowlist_leftover=$allowlist_leftover" "log_filter_core=$log_filter_core" \
        "settings_incomplete=$settings_incomplete" "uses_allowlist=$seen"
}

if [[ $MODE == settings ]]; then settings; return 0; fi
if [[ -z $USE ]]; then
    USE=$(settings)
    # One of several servers: the settings of the others are not known here.
    if [[ -f $INSTALL_DIR/.nano-role.env ]]; then USE="${USE/engine=clickhouse/engine=unknown} settings_incomplete=yes"; fi
fi
facts=""
for fact in $USE; do
    [[ $fact =~ ^(engine|install_token|install_shared|allowlist_off|allowlist_leftover|log_filter_core|settings_incomplete|uses_allowlist)=([a-z]+)$ ]] \
        || not_run "A setting is not valid."
    facts+="\\set ${BASH_REMATCH[1]} ${BASH_REMATCH[2]}"$'\n'
done

# --- run ---------------------------------------------------------------------
# The database gets the same limits when the connection opens (PGOPTIONS), so
# they hold even for the first statement.
# shellcheck disable=SC2016  # expanded by the shell in the container
psql_command='command -v psql >/dev/null || exit 127
export PGCONNECT_TIMEOUT=10 PGOPTIONS="-c default_transaction_read_only=on -c statement_timeout=5000 -c lock_timeout=1000"
limit=; ! command -v timeout >/dev/null || limit="timeout $NANO_LIMIT"
exec $limit psql -X -q -U "${POSTGRES_USER:-$NANO_PGUSER}" -d "${POSTGRES_DB:-$NANO_PGDB}"'
pguser=$(env_value POSTGRES_USER) pgdb=$(env_value POSTGRES_DB)

if ! report=$({
    printf '\\set %s %s\n' format "$FORMAT" details "$DETAILS" install compose
    printf '%s' "$facts"
    printf '%s\n' "\\set details_hint 'scripts/nano upgrade-check --details lists them'"
    if [[ -n ${NANO_PRE_CHECK_SQL:-} ]]; then printf '%s\n' "$NANO_PRE_CHECK_SQL"; else cat "$SQL_FILE"; fi
} | docker exec -i -e "NANO_PGUSER=${pguser:-nanosiem}" -e "NANO_PGDB=${pgdb:-nanosiem}" -e "NANO_LIMIT=$LIMIT" \
    "$CONTAINER" sh -c "$psql_command" 2>/dev/null) || [[ -z $report ]]; then
    not_run "The database did not answer, or it refused the read-only session, so nothing could be checked. See that nano's PostgreSQL is up, then run \"scripts/nano upgrade-check\" again."
fi
printf '%s\n' "$report"
}

# The check runs in its own process group, so that the time limit also ends a
# "docker" command that hangs. A background group that writes to a terminal can be
# stopped by it (stty tostop), so it writes to a pipe and this shell prints. It
# has one thing to say: the report, or with status 3 the reason there is none.
supervise() {
    local work watch status=0
    set -m
    { set -e; check; } </dev/null 2>/dev/null &
    work=$!
    # Also ends the check when this script itself was killed ($$).
    ( for ((s = 0; s < LIMIT; s++)); do kill -0 $$ || break; sleep 1; done
      kill -TERM -- "-$work"; sleep 2; kill -KILL -- "-$work" ) </dev/null >/dev/null 2>&1 &
    watch=$!
    set +m
    trap 'kill -KILL -- "-$work" "-$watch" 2>/dev/null || true; exit 130' INT TERM HUP
    wait "$work" || status=$?
    kill -KILL -- "-$watch" || true
    wait "$watch" || true
    return "$status"
}
# Not "|| status=$?": that would switch "set -e" off inside the check.
set +e
said=$(supervise 2>/dev/null)
status=$?
set -e
case $status in
    0) printf '%s\n' "$said" ;;
    3) printf '%s\n' "$said" >&2; exit 3 ;;
    130) exit 130 ;;
    137 | 143) not_run "It took longer than $LIMIT seconds." >&2 ;;
    *) not_run "It stopped with an error ($status)." >&2 ;;
esac
