#!/bin/sh
# NAN-5214: start one member of the Sentinel-managed shared Valkey.
#
# Persistence is off (the store holds caches, leases, search-job state and
# the JWT revocation denylist). A member must therefore never come back as a
# master: an empty master that its replicas resync from wipes the store.
# Before starting, ask the Sentinels who the master is, and trust only an
# answer a MAJORITY of them gives (NAN-5248): a Sentinel restarted with this
# host keeps a stale view (it still names this member) until its peers update
# it, and acting on that lone answer forced a rogue failover.
#   * a majority names someone else -> start as its replica;
#   * a majority names this member  -> it was the master and just restarted.
#                        Ask a Sentinel of that majority (never this host's
#                        own) to fail over to a replica, then join the new
#                        master. Only when no replica can take over (a fresh
#                        cluster) does it start as master;
#   * answers but no majority       -> wait and retry (exit; Compose restarts);
#   * no Sentinel answers           -> a fresh cluster: the bootstrap member
#                        (first postgres host) is master, the others replicate it.
set -eu

: "${NANO_VALKEY_HA_ANNOUNCE:?}" "${NANO_VALKEY_HA_BOOTSTRAP_MASTER:?}" "${NANO_VALKEY_SENTINELS:?}"
name=${NANO_VALKEY_MASTER_NAME:-nano}
tls="--tls --cacert /etc/nano/tls/ca.crt --cert /etc/nano/tls/server.crt --key /etc/nano/tls/server.key"
self_host=${NANO_VALKEY_HA_ANNOUNCE%:*}
retry_delay=${NANO_VALKEY_HA_RETRY_DELAY:-5}
# Every Sentinel (and member) is asked on each pass: a powered-off host must
# cost seconds, not the kernel's ~2 min TCP connect timeout.
connect_timeout=${NANO_VALKEY_HA_CONNECT_TIMEOUT:-2}

log() { echo "nano-valkey-ha: $*" >&2; }

sentinel() { # host port args...
    h=$1 p=$2; shift 2
    # shellcheck disable=SC2086
    valkey-cli $tls --insecure -t "$connect_timeout" -h "$h" -p "$p" --raw "$@" 2>/dev/null
}

# Sets: answered (Sentinels that named a master), majority_master (the master
# a majority names, or empty) and majority_sentinels (comma list of those
# Sentinels, host@port).
ask_sentinels() {
    answers="" total=0 answered=0
    old_ifs=$IFS; IFS=,
    for target in $NANO_VALKEY_SENTINELS; do
        IFS=$old_ifs
        total=$((total + 1))
        host=${target%@*} port=${target##*@}
        reply=$(sentinel "$host" "$port" SENTINEL get-master-addr-by-name "$name" || true)
        mhost=$(printf '%s\n' "$reply" | sed -n 1p)
        mport=$(printf '%s\n' "$reply" | sed -n 2p)
        if [ -n "$mhost" ] && [ -n "$mport" ]; then
            answered=$((answered + 1))
            answers="$answers$mhost:$mport $target
"
        fi
        IFS=,
    done
    IFS=$old_ifs
    need=$((total / 2 + 1))
    picked=$(printf '%s' "$answers" | awk -v need="$need" '
        NF == 2 { n[$1]++; s[$1] = s[$1] (s[$1] == "" ? "" : ",") $2 }
        END { for (m in n) if (n[m] >= need) { print m " " s[m]; exit } }')
    majority_master=${picked%% *}
    majority_sentinels=""
    [ -n "$picked" ] && majority_sentinels=${picked#* }
    return 0
}

# Ask one Sentinel of the majority, never this host's own (it may be the
# stale one), to fail over. Prints requested | none | unreachable.
request_failover() {
    old_ifs=$IFS; IFS=,
    for target in $majority_sentinels; do
        IFS=$old_ifs
        host=${target%@*} port=${target##*@}
        if [ "$host" = "$self_host" ]; then IFS=,; continue; fi
        reply=$(sentinel "$host" "$port" SENTINEL failover "$name" || true)
        case "$reply" in
            OK*) printf 'requested\n'; return 0 ;;
            *NOGOODSLAVE*|*NOGOODREPLICA*) printf 'none\n'; return 0 ;;
        esac
        IFS=,
    done
    IFS=$old_ifs
    printf 'unreachable\n'
}

ask_sentinels
master=$majority_master
if [ -z "$master" ] && [ "$answered" -gt 0 ]; then
    log "Sentinels disagree on the master (no majority among $answered answers); retrying in ${retry_delay}s"
    sleep "$retry_delay"
    exit 1
fi
if [ "$master" = "$NANO_VALKEY_HA_ANNOUNCE" ]; then
    log "a Sentinel majority still records this member as master; requesting a failover before rejoining"
    outcome=$(request_failover)
    case "$outcome" in
        requested)
            i=0
            while [ $i -lt 60 ]; do
                ask_sentinels
                master=$majority_master
                [ -n "$master" ] && [ "$master" != "$NANO_VALKEY_HA_ANNOUNCE" ] && break
                i=$((i + 1))
                log "waiting for the failover (pass $i/60): majority master ${master:-none}, $answered Sentinel(s) answered"
                sleep 1
            done
            if [ -z "$master" ] || [ "$master" = "$NANO_VALKEY_HA_ANNOUNCE" ]; then
                log "the failover did not complete; retrying in ${retry_delay}s"
                sleep "$retry_delay"
                exit 1
            fi ;;
        none) log "no replica can take over; starting as master" ;;
        *)
            log "no Sentinel of the majority accepted a failover request; retrying in ${retry_delay}s"
            sleep "$retry_delay"
            exit 1 ;;
    esac
fi
if [ -z "$master" ]; then
    # No Sentinel answered. Ask the other members directly before trusting the
    # bootstrap default: never come up as an empty master beside members that
    # already hold the store (they would resync from us and lose it).
    saw_replica=0
    old_ifs=$IFS; IFS=,
    for target in ${NANO_VALKEY_TARGETS:-}; do
        IFS=$old_ifs
        host=${target%@*} port=${target##*@}
        [ "$host:$port" = "$NANO_VALKEY_HA_ANNOUNCE" ] && { IFS=,; continue; }
        info=$(sentinel "$host" "$port" info replication || true)
        case "$info" in
            *role:master*) master="$host:$port"; break ;;
            *role:slave*)
                # Only a replica that holds keys proves an existing store; a
                # fresh member waiting for its first sync does not.
                case "$(sentinel "$host" "$port" info keyspace || true)" in
                    *keys=*) saw_replica=1 ;;
                esac ;;
        esac
        IFS=,
    done
    IFS=$old_ifs
    if [ -z "$master" ] && [ "$saw_replica" = 1 ]; then
        log "no Sentinel answered and other members hold data as replicas: refusing to self-promote an empty master; retrying"
        sleep 5
        exit 1
    fi
fi
if [ -z "$master" ]; then
    master=$NANO_VALKEY_HA_BOOTSTRAP_MASTER
    log "no Sentinel or member answered; fresh cluster, bootstrap master is $master"
fi

set -- valkey-server /etc/nano/valkey/valkey.conf \
    --maxmemory "${VALKEY_MAXMEMORY:-512mb}" \
    --io-threads "${VALKEY_IO_THREADS:-2}"
if [ "$master" != "$NANO_VALKEY_HA_ANNOUNCE" ]; then
    log "joining master $master as a replica"
    set -- "$@" --replicaof "${master%:*}" "${master##*:}"
else
    log "starting as master"
fi
exec "$@"
