"""Stateful-tier failover for the role-split Compose install (NAN-5214).

Loaded by render-inventory.py. Nothing here runs unless the inventory has more
than one `postgres` host, so single-node and single-postgres installs render
exactly as before.

Shape
-----
* PostgreSQL: one Patroni member (`postgres-ha` service, nano-built image
  FROM the same postgres:17 digest as the standalone service) on every
  postgres host. Streaming replication, automatic leader election.
* DCS: a three-member etcd v3 cluster. With three postgres hosts it runs on
  them, unless the inventory opts in with `cluster.postgres_ha.dcs_hosts:
  keeper` (NAN-5241, new installs only: three Keeper hosts that are not all
  postgres hosts carry it, so a postgres host loss never also costs an etcd
  member). With two postgres hosts it runs on the three Keeper hosts as
  witnesses. ClickHouse Keeper itself is never used as Patroni's DCS.
* Valkey (only when NAN-5213's shared Valkey exists, i.e. two or more app
  hosts): one member on every postgres host, three Sentinels on the DCS hosts.
* Routing: every app host runs host-local HAProxy routers. `postgres-router`
  answers to the network alias `postgres` and forwards to the member whose
  Patroni REST API says `/primary`; `valkey-router` answers to `dragonfly`
  and forwards to the member a Sentinel majority names as master and that
  itself reports `role:master` (NAN-5243: never to an isolated old master
  that still claims the role). The Rust services
  keep `postgres:5432` and `dragonfly:6379` and never learn the topology.

Everything between hosts is TLS with the cluster CA: PostgreSQL client and
replication (verify-ca) and client traffic (verify-full), Patroni REST, etcd client and peer, Valkey
replication and Sentinel. etcd and Patroni verify host names, so the cluster
certificate must be valid for every postgres (and witness) host address, the
same rule the docs already state for ClickHouse and Keeper hosts.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

# Ports owned by the HA services. Defaults only; every key may be overridden
# per host in `ports:`.
HA_PORT_DEFAULTS = {
    "patroni_api": 8008,
    "etcd_client": 2379,
    "etcd_peer": 2380,
    "valkey": 6379,
    "sentinel": 26379,
}
SYNC_MODES = {"on", "off", "strict"}
DEFAULT_SYNC_MODE = "on"
REPLICATION_USER = "nano_replicator"
PATRONI_API_USER = "nano_patroni"
VALKEY_MASTER_NAME = "nano"
# Failover timing defaults (seconds). A hard-killed leader's key expires
# after `ttl`; the next replica loop (`loop_wait`) takes it and promotes, and
# the routers see /primary within ~2 s, so writes resume in roughly
# ttl + loop_wait + 2 = 20-25 s. Patroni raises any ttl below 20 s to 20 s
# (patroni/config.py, "ttl: 20 seconds" minimum), so 20 is the real floor
# (NAN-5263: the earlier default of 10 was silently ignored). A planned
# switchover is not bound by ttl and takes about a second. Override per cluster in the inventory
# (cluster.postgres_ha.ttl / loop_wait / retry_timeout) on a slow or lossy
# private network: a shorter ttl means a brief etcd or network stall can
# trigger an unneeded failover. Patroni requires
# ttl >= loop_wait + 2 * retry_timeout.
PATRONI_TTL = 20
PATRONI_LOOP_WAIT = 2
PATRONI_RETRY_TIMEOUT = 4
# etcd's own leader election (defaults written explicitly): an etcd leader on
# the killed host is replaced in about a second, well inside the Patroni TTL.
ETCD_HEARTBEAT_MS = 100
ETCD_ELECTION_TIMEOUT_MS = 1000
# Inside every container that needs TLS material.
TLS_DIR = "/etc/nano/tls"


class HaPlan:
    """The validated stateful-tier topology. Computed once per render."""

    def __init__(
        self,
        postgres_hosts: list[dict[str, Any]],
        dcs_hosts: list[dict[str, Any]],
        valkey_ha: bool,
        sync_mode: str,
        scope: str,
        timing: dict[str, int] | None = None,
    ) -> None:
        self.postgres_hosts = postgres_hosts
        self.dcs_hosts = dcs_hosts
        self.valkey_ha = valkey_ha
        self.sync_mode = sync_mode
        self.scope = scope
        self.timing = timing or {
            "ttl": PATRONI_TTL, "loop_wait": PATRONI_LOOP_WAIT, "retry_timeout": PATRONI_RETRY_TIMEOUT,
        }

    @property
    def witness(self) -> bool:
        return len(self.postgres_hosts) == 2


def plan(
    by_role: dict[str, list[dict[str, Any]]],
    cluster: dict[str, Any],
    deployment_id: str,
    allow_plaintext: bool,
    host_port: Callable[[dict[str, Any], str, int], int],
    role_ports: dict[str, tuple[str, ...]],
    port_defaults: dict[str, int],
    error: type[Exception],
) -> HaPlan | None:
    """Validate the inventory's stateful tier. None means "no HA" (one host)."""
    raw = cluster.get("postgres_ha", {})
    if not isinstance(raw, dict):
        raise error("cluster.postgres_ha must be a mapping")
    unknown = set(raw) - {"synchronous_mode", "ttl", "loop_wait", "retry_timeout", "dcs_hosts"}
    if unknown:
        raise error(f"cluster.postgres_ha has unsupported key(s): {', '.join(sorted(unknown))}")
    dcs_choice = raw.get("dcs_hosts")
    if dcs_choice not in (None, "postgres", "keeper"):
        raise error("cluster.postgres_ha.dcs_hosts must be postgres or keeper")
    sync_mode = raw.get("synchronous_mode", DEFAULT_SYNC_MODE)
    # The YAML subset parses bare on/off as strings; accept booleans too.
    if sync_mode is True:
        sync_mode = "on"
    elif sync_mode is False:
        sync_mode = "off"
    if sync_mode not in SYNC_MODES:
        raise error("cluster.postgres_ha.synchronous_mode must be one of on, off, strict")
    timing = {"ttl": PATRONI_TTL, "loop_wait": PATRONI_LOOP_WAIT, "retry_timeout": PATRONI_RETRY_TIMEOUT}
    for key, (low, high) in (("ttl", (20, 300)), ("loop_wait", (1, 60)), ("retry_timeout", (2, 120))):
        if key in raw:
            value = raw[key]
            if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
                raise error(f"cluster.postgres_ha.{key} must be an integer from {low} to {high} seconds"
                            + (" (Patroni treats any ttl below 20 s as 20 s)" if key == "ttl" else ""))
            timing[key] = value
    if timing["ttl"] < timing["loop_wait"] + 2 * timing["retry_timeout"]:
        raise error(
            "cluster.postgres_ha: ttl must be at least loop_wait + 2 * retry_timeout "
            f"({timing['loop_wait']} + 2 * {timing['retry_timeout']})"
        )

    postgres_hosts = by_role["postgres"]
    if len(postgres_hosts) == 1:
        if raw:
            raise error("cluster.postgres_ha needs two or three postgres hosts")
        return None
    if len(postgres_hosts) not in (2, 3):
        raise error(
            "PostgreSQL HA supports two postgres hosts plus a witness (three Keeper hosts) or three postgres hosts"
        )
    if allow_plaintext:
        raise error(
            "more than one postgres host requires private TLS: replication, Patroni, etcd and Sentinel "
            "authenticate members by cluster certificate"
        )
    keepers = sorted(by_role["keeper"], key=lambda item: item["keeper"]["id"])
    postgres_names = {host["name"] for host in postgres_hosts}
    if len(postgres_hosts) == 3 and dcs_choice == "keeper":
        # NAN-5241, opt-in: the DCS (etcd, Sentinel) lives on three Keeper
        # hosts, so losing a postgres host never also takes an etcd member: no
        # etcd election re-extends the dead primary's lease (3-4 s saved).
        # Opt-in and part of the durable identity (render-inventory.py), so an
        # existing cluster never moves its etcd on an upgrade or rerun: the
        # new etcd would start empty.
        if len(keepers) != 3 or all(host["name"] in postgres_names for host in keepers):
            raise error(
                "cluster.postgres_ha.dcs_hosts: keeper needs three Keeper hosts that are not all postgres hosts"
            )
        dcs_hosts = keepers
    elif len(postgres_hosts) == 3:
        dcs_hosts = postgres_hosts
    else:
        if dcs_choice == "postgres":
            raise error("cluster.postgres_ha.dcs_hosts: postgres needs three postgres hosts")
        if len(keepers) != 3:
            raise error(
                "two postgres hosts need three Keeper hosts as the etcd/Sentinel witness quorum; "
                "add a third postgres host or run three Keeper hosts"
            )
        dcs_hosts = keepers

    valkey_ha = len(by_role["app"]) > 1
    # Port conflicts between the HA services and the host's own role ports.
    for host in {host["name"]: host for host in postgres_hosts + dcs_hosts}.values():
        keys: list[str] = []
        for role in sorted(host["_roles"]):
            keys.extend(role_ports[role])
        if host in postgres_hosts:
            keys.append("patroni_api")
            if valkey_ha:
                keys.append("valkey")
        if host in dcs_hosts:
            keys.extend(["etcd_client", "etcd_peer"])
            if valkey_ha:
                keys.append("sentinel")
        claimed: dict[int, str] = {}
        for key in keys:
            default = port_defaults.get(key, HA_PORT_DEFAULTS.get(key, 0))
            port = host_port(host, key, default)
            if port in claimed and claimed[port] != key:
                raise error(
                    f"host {host['name']} uses port {port} for both {claimed[port]} and {key}; override one in ports"
                )
            claimed[port] = key
    return HaPlan(postgres_hosts, dcs_hosts, valkey_ha, sync_mode, f"nano-{deployment_id}", timing)


def _port(host: dict[str, Any], key: str, host_port: Callable[..., int]) -> int:
    default = {"postgres": 5432}.get(key, HA_PORT_DEFAULTS.get(key))
    return host_port(host, key, default)


def _write(path: Path, text: str, ensure_public_dir: Callable[[Path], None]) -> None:
    ensure_public_dir(path.parent)
    path.write_text(text, encoding="utf-8")
    path.chmod(0o644)


def _etcd_endpoints(
    ha: HaPlan, host_port: Callable[..., int], current: dict[str, Any] | None = None,
) -> list[str]:
    """etcd client endpoints, ordered for `current` (NAN-5241).

    Patroni's etcd3 client sends every request, and its watch, to the first
    endpoint that answers. A shared order made every surviving member start
    with the same dead endpoint after a host loss. A member on a DCS host now
    starts with its own (local) etcd; any other member starts at a position
    rotated by its index, so one dead endpoint is first for at most one member.
    """
    endpoints = [f"{host['address']}:{_port(host, 'etcd_client', host_port)}" for host in ha.dcs_hosts]
    if current is None:
        return endpoints
    names = [host["name"] for host in ha.dcs_hosts]
    if current["name"] in names:
        start = names.index(current["name"])
    else:
        members = [host["name"] for host in ha.postgres_hosts]
        start = members.index(current["name"]) % len(endpoints) if current["name"] in members else 0
    return endpoints[start:] + endpoints[:start]


def _sentinel_targets(ha: HaPlan, host_port: Callable[..., int]) -> str:
    return ",".join(f"{host['address']}@{_port(host, 'sentinel', host_port)}" for host in ha.dcs_hosts)


def _render_patroni(ha: HaPlan, current: dict[str, Any], output: Path, host_port, ensure_public_dir) -> None:
    """Patroni member configuration (non-secret; passwords come from env).

    `@@VAR@@` placeholders are filled by the container entrypoint from the
    sizing environment so the operator's POSTGRES_* overrides keep applying.
    """
    synchronous = ha.sync_mode in {"on", "strict"}
    etcd_hosts = _etcd_endpoints(ha, host_port, current)
    member = current["id"]
    pg_port = _port(current, "postgres", host_port)
    api_port = _port(current, "patroni_api", host_port)
    dcs = {
        # Failover timing. A hard-killed leader's key expires after `ttl`;
        # the next replica loop (`loop_wait`) then takes it, so a lost
        # primary is replaced in roughly 15-20 s. Patroni requires
        # loop_wait + 2 * retry_timeout <= ttl. failsafe_mode below keeps an
        # etcd blip from demoting a healthy primary at this tighter TTL.
        "ttl": ha.timing["ttl"],
        "loop_wait": ha.timing["loop_wait"],
        "retry_timeout": ha.timing["retry_timeout"],
        # Async mode only: never promote a replica more than 1 MiB behind.
        "maximum_lag_on_failover": 1048576,
        "synchronous_mode": synchronous,
        "synchronous_mode_strict": ha.sync_mode == "strict",
        "synchronous_node_count": 1,
        # Keep a healthy primary writable through a total etcd outage while
        # it can still reach every other member over the REST API.
        "failsafe_mode": True,
        "postgresql": {
            "use_pg_rewind": True,
            "use_slots": True,
            "parameters": {
                "max_connections": "@@POSTGRES_MAX_CONNECTIONS@@",
                "wal_level": "replica",
                "hot_standby": "on",
                "wal_log_hints": "on",
                "max_wal_senders": 10,
                "max_replication_slots": 10,
                "wal_keep_size": "1GB",
                "synchronous_commit": "on",
            },
        },
    }
    tls = {
        "certfile": "/run/nano-tls/server.crt",
        "keyfile": "/run/nano-tls/server.key",
        "cafile": "/run/nano-tls/ca.crt",
    }
    ssl_client = {"sslmode": "verify-ca", "sslrootcert": "/run/nano-tls/ca.crt"}
    config = {
        "scope": ha.scope,
        "namespace": "/nano/",
        "name": member,
        "log": {"level": "INFO"},
        "restapi": {
            "listen": "0.0.0.0:8008",
            "connect_address": f"{current['address']}:{api_port}",
            **tls,
            # Read-only status endpoints are open to the private network (the
            # routers' health checks); every mutating endpoint needs the
            # REST credential (PATRONI_RESTAPI_USERNAME/PASSWORD in env).
            "verify_client": "none",
        },
        "ctl": {
            "certfile": tls["certfile"],
            "keyfile": tls["keyfile"],
            "cacert": tls["cafile"],
            # Chain-verified, host name not asserted: members address each
            # other by inventory address.
            "insecure": True,
        },
        "etcd3": {
            "hosts": etcd_hosts,
            "protocol": "https",
            "cacert": tls["cafile"],
            "cert": tls["certfile"],
            "key": tls["keyfile"],
        },
        "bootstrap": {
            "dcs": dcs,
            "initdb": [{"encoding": "UTF8"}, {"locale": "en_US.utf8"}, "data-checksums"],
            "post_bootstrap": "/usr/local/bin/nano-patroni-post-bootstrap",
        },
        "postgresql": {
            "listen": "0.0.0.0:5432",
            "connect_address": f"{current['address']}:{pg_port}",
            # Same path as the standalone service, on the same named volume,
            # so an existing single-postgres install converts in place.
            "data_dir": "/var/lib/postgresql/data",
            "bin_dir": "/usr/lib/postgresql/17/bin",
            "pgpass": "/run/patroni/pgpass",
            # A cloning member must not wait for a spread checkpoint (up to
            # checkpoint_timeout * completion_target) on the leader.
            "basebackup": [{"checkpoint": "fast"}, {"max-rate": "512M"}],
            "authentication": {
                "superuser": dict(ssl_client),
                "replication": {"username": REPLICATION_USER, **ssl_client},
                "rewind": dict(ssl_client),
            },
            "parameters": {
                "shared_buffers": "@@POSTGRES_SHARED_BUFFERS@@",
                "effective_cache_size": "@@POSTGRES_EFFECTIVE_CACHE_SIZE@@",
                "work_mem": "@@POSTGRES_WORK_MEM@@",
                "tcp_keepalives_idle": 15,
                "tcp_keepalives_interval": 5,
                "tcp_keepalives_count": 3,
                "ssl": "on",
                "ssl_cert_file": tls["certfile"],
                "ssl_key_file": tls["keyfile"],
                "unix_socket_directories": "/var/run/postgresql",
            },
            # Local socket and loopback keep the standalone image's trust (the
            # backup/restore tooling execs psql inside the leader container).
            # Every network client, including replication, must use TLS.
            "pg_hba": [
                "local all all trust",
                "host all all 127.0.0.1/32 trust",
                "host all all ::1/128 trust",
                f"hostssl replication {REPLICATION_USER} all scram-sha-256",
                "hostssl all all all scram-sha-256",
            ],
            "callbacks": {
                "on_start": "/usr/local/bin/nano-patroni-callback",
                "on_role_change": "/usr/local/bin/nano-patroni-callback",
            },
        },
        "tags": {"nofailover": False, "noloadbalance": False, "clonefrom": False, "nosync": False},
        "watchdog": {"mode": "off"},
    }
    # JSON is valid YAML; Patroni reads it unchanged.
    _write(output / "ha" / "patroni.yml", json.dumps(config, indent=2) + "\n", ensure_public_dir)


def _render_etcd(ha: HaPlan, current: dict[str, Any], output: Path, host_port, ensure_public_dir) -> None:
    member = current["id"]
    initial = ",".join(
        f"{host['id']}=https://{host['address']}:{_port(host, 'etcd_peer', host_port)}" for host in ha.dcs_hosts
    )
    config = {
        "name": member,
        "data-dir": "/var/lib/etcd",
        "listen-client-urls": "https://0.0.0.0:2379",
        "advertise-client-urls": f"https://{current['address']}:{_port(current, 'etcd_client', host_port)}",
        "listen-peer-urls": "https://0.0.0.0:2380",
        "initial-advertise-peer-urls": f"https://{current['address']}:{_port(current, 'etcd_peer', host_port)}",
        "initial-cluster": initial,
        "initial-cluster-token": ha.scope,
        "initial-cluster-state": "new",
        "client-transport-security": {
            "cert-file": f"{TLS_DIR}/server.crt",
            "key-file": f"{TLS_DIR}/server.key",
            "trusted-ca-file": f"{TLS_DIR}/ca.crt",
            "client-cert-auth": True,
        },
        "peer-transport-security": {
            "cert-file": f"{TLS_DIR}/server.crt",
            "key-file": f"{TLS_DIR}/server.key",
            "trusted-ca-file": f"{TLS_DIR}/ca.crt",
            "client-cert-auth": True,
        },
        # A DCS for a handful of keys: keep the store small and compacted.
        "heartbeat-interval": ETCD_HEARTBEAT_MS,
        "election-timeout": ETCD_ELECTION_TIMEOUT_MS,
        "auto-compaction-mode": "periodic",
        "auto-compaction-retention": "1h",
        "quota-backend-bytes": 536870912,
        "log-level": "warn",
    }
    _write(output / "ha" / "etcd.yml", json.dumps(config, indent=2) + "\n", ensure_public_dir)


def _render_valkey_member(ha: HaPlan, current: dict[str, Any], output: Path, host_port, ensure_public_dir) -> None:
    # Two data members: losing the only replica must not stop writes.
    min_replicas = 1 if len(ha.postgres_hosts) >= 3 else 0
    text = f"""# NAN-5214: Valkey member of the shared, Sentinel-managed store.
port 0
tls-port 6379
tls-cert-file {TLS_DIR}/server.crt
tls-key-file {TLS_DIR}/server.key
tls-ca-cert-file {TLS_DIR}/ca.crt
tls-auth-clients yes
tls-replication yes
replica-announce-ip {current['address']}
replica-announce-port {_port(current, 'valkey', host_port)}
replica-read-only yes
replica-serve-stale-data yes
# Cache / coordination store: nothing persists (as the standalone service).
save ""
appendonly no
maxmemory-policy noeviction
# An isolated old master stops accepting writes instead of diverging.
# NAN-5243: replicas ACK every second; a 5 s lag bound (Sentinel's down-after)
# makes a master its replicas cannot reach refuse writes by the time Sentinel
# starts promoting another member.
min-replicas-to-write {min_replicas}
min-replicas-max-lag 5
"""
    _write(output / "ha" / "valkey.conf", text, ensure_public_dir)


def _render_sentinel(ha: HaPlan, current: dict[str, Any], output: Path, host_port, ensure_public_dir) -> None:
    first = ha.postgres_hosts[0]
    quorum = 2
    text = f"""# NAN-5214: seed configuration. Sentinel rewrites its own copy on the
# data volume; this file is only copied there on the first start.
port 0
tls-port 26379
tls-cert-file {TLS_DIR}/server.crt
tls-key-file {TLS_DIR}/server.key
tls-ca-cert-file {TLS_DIR}/ca.crt
tls-auth-clients yes
tls-replication yes
dir /data
sentinel resolve-hostnames yes
sentinel announce-hostnames yes
sentinel announce-ip {current['address']}
sentinel announce-port {_port(current, 'sentinel', host_port)}
sentinel monitor {VALKEY_MASTER_NAME} {first['address']} {_port(first, 'valkey', host_port)} {quorum}
sentinel down-after-milliseconds {VALKEY_MASTER_NAME} 5000
sentinel failover-timeout {VALKEY_MASTER_NAME} 60000
sentinel parallel-syncs {VALKEY_MASTER_NAME} 1
"""
    _write(output / "ha" / "sentinel.conf", text, ensure_public_dir)


def _fallback_haproxy_preamble(*, timeout_server: str, maxconn: int) -> str:
    """Same global/defaults/resolvers as render-inventory's NAN-5215 helper.

    render-inventory passes its `_haproxy_preamble` in; this copy only keeps
    the module renderable on its own (unit tests).
    """
    return f"""global
    maxconn {maxconn}
    log stdout format raw local0 notice
    stats socket /tmp/haproxy.sock mode 600 level operator
    hard-stop-after 30s

defaults
    mode http
    log global
    timeout connect 2s
    timeout client {timeout_server}
    timeout server {timeout_server}
    timeout check 2s
    retries 3
    option redispatch 1
    default-server inter 1s fastinter 500ms downinter 2s fall 2 rise 2 resolvers nano_dns resolve-prefer ipv4 init-addr last,libc,none

resolvers nano_dns
    nameserver docker 127.0.0.11:53
    accepted_payload_size 8192
    resolve_retries 3
    timeout resolve 1s
    timeout retry 1s
"""


# TCP routers on top of the shared preamble. Connection retries/redispatch
# apply only to a failed connect (TCP mode never replays bytes). Long-lived
# pooled and LISTEN connections stay open for 24h with keepalives; a
# failover closes them explicitly (on-marked-down shutdown-sessions) so
# every client reconnects to the new leader at once.
TCP_ROUTER_STATS = """
listen stats
    bind 127.0.0.1:8404
    mode http
    stats enable
    stats uri /stats
    stats refresh 5s
"""


def _render_postgres_router(ha: HaPlan, output: Path, host_port, ensure_public_dir, preamble) -> None:
    servers = "\n".join(
        f"    server {host['id']} {host['address']}:{_port(host, 'postgres', host_port)} check port {_port(host, 'patroni_api', host_port)}"
        for host in ha.postgres_hosts
    )
    text = f"""# NAN-5214: host-local PostgreSQL router. Answers to `postgres:5432` on
# this host's Compose network and forwards to the current Patroni leader.
{preamble(timeout_server="24h", maxconn=4096)}{TCP_ROUTER_STATS}
frontend postgres
    mode tcp
    bind :5432
    option clitcpka
    timeout client 24h
    default_backend postgres_primary

backend postgres_primary
    mode tcp
    option srvtcpka
    timeout server 24h
    # Patroni answers 200 on /primary only while it holds the leader key. The
    # body must also report PostgreSQL running and out of recovery (Patroni
    # derives "role" from a live pg_is_in_recovery() query; a failed query
    # reports state "unknown"), so a member that holds the key but has not
    # finished promoting, or whose PostgreSQL does not answer, is never
    # marked up (NAN-5241). A former primary without the key answers 503.
    option httpchk
    http-check send meth GET uri /primary
    http-check expect status 200
    http-check expect rstring '^\\{{"state": "running",.*"role": "primary"'
    # Never split writes: if two members briefly claim leadership the first
    # one wins; Patroni demotes the other within one TTL. Servers start DOWN
    # (init-state) so a restarted router never routes before its first check.
    balance first
    # An UP member is checked every second and two failures mark it down. A
    # DOWN member is checked every 500 ms and one pass marks it up (NAN-5241:
    # the promoted standby takes writes ~0.75 s sooner on average). One pass
    # is enough: it needs the leader key AND a running, writable PostgreSQL
    # (both checks above), and `balance first` never splits writes.
    default-server inter 1s fastinter 500ms downinter 500ms fall 2 rise 1 init-state down on-marked-down shutdown-sessions check-ssl verify required ca-file {TLS_DIR}/ca.crt
{servers}
"""
    _write(output / "ha" / "postgres-router.cfg", text, ensure_public_dir)


def _regex_literal(value: str) -> str:
    """`value` as a PCRE literal (inventory names/IPs: letters, digits, `.-`)."""
    return "".join(ch if ch.isalnum() else f"[{ch}]" for ch in value)


def _valkey_sentinel_pairs(ha: HaPlan) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """Every majority (2 of the 3) of Sentinels."""
    sentinels = ha.dcs_hosts
    return [(a, b) for i, a in enumerate(sentinels) for b in sentinels[i + 1:]]


def _render_valkey_router(ha: HaPlan, output: Path, host_port, ensure_public_dir, preamble) -> None:
    """NAN-5243: route to the master a Sentinel majority names, not to any
    member that merely reports role:master.

    An isolated old master keeps reporting role:master until Sentinel can
    reach it again; a router that trusts it keeps writing there (and the
    writes are discarded when Sentinel resyncs it). One backend per
    (member, Sentinel majority): its health check needs the member to report
    role:master AND both Sentinels of that pair to name it. When the
    majority moves the master elsewhere, every backend of the old master
    goes down and on-marked-down shutdown-sessions closes its connections,
    so no client keeps writing to it.

    `tcp-check connect addr` is resolved when HAProxy loads the file:
    inventory DNS names must resolve on the app host at router start.
    """
    pairs = _valkey_sentinel_pairs(ha)
    backends: list[str] = []
    rules: list[str] = []
    for host in ha.postgres_hosts:
        port = _port(host, "valkey", host_port)
        expect = (
            f"'\\*2\\r\\n\\$\\d+\\r\\n{_regex_literal(host['address'])}"
            f"\\r\\n\\$\\d+\\r\\n{port}\\r\\n'"
        )
        for first, second in pairs:
            name = f"vk_{host['id']}_{first['id']}_{second['id']}"
            sentinel_checks = "".join(
                f"""    tcp-check connect addr {sentinel['address']} port {_port(sentinel, 'sentinel', host_port)} ssl
    tcp-check send SENTINEL\\ get-master-addr-by-name\\ {VALKEY_MASTER_NAME}\\r\\n
    tcp-check expect rstring {expect}
"""
                for sentinel in (first, second)
            )
            backends.append(
                f"""
backend {name}
    mode tcp
    option srvtcpka
    timeout server 24h
    option tcp-check
    tcp-check connect ssl
    tcp-check send PING\\r\\n
    tcp-check expect string +PONG
    tcp-check send info\\ replication\\r\\n
    tcp-check expect string role:master
    tcp-check send QUIT\\r\\n
    tcp-check expect string +OK
{sentinel_checks}    default-server inter 1s fastinter 500ms downinter 1s fall 2 rise 2 init-state down on-marked-down shutdown-sessions ssl verify required ca-file {TLS_DIR}/ca.crt crt {TLS_DIR}/client.pem
    server {host['id']} {host['address']}:{port} check
"""
            )
            rules.append(f"    use_backend {name} if {{ srv_is_up({name}/{host['id']}) }}")
    rules_text = "\n".join(rules)
    text = f"""# NAN-5214 / NAN-5243: host-local Valkey router. Answers to `dragonfly:6379`
# on this host's Compose network (the NAN-5213 contract) and forwards, with
# the cluster client certificate, to the member a Sentinel majority names as
# master and that itself reports role:master. No such member: the connection
# is refused (clients retry; revocation fails closed) rather than sent to a
# member that might be an isolated old master.
{preamble(timeout_server="24h", maxconn=4096)}{TCP_ROUTER_STATS}
frontend valkey
    mode tcp
    bind :6379
    option clitcpka
    timeout client 24h
{rules_text}
{"".join(backends)}"""
    _write(output / "ha" / "valkey-router.cfg", text, ensure_public_dir)


def render(
    ha: HaPlan,
    current: dict[str, Any],
    tls_name: str,
    output: Path,
    host_port: Callable[..., int],
    ensure_public_dir: Callable[[Path], None],
    haproxy_preamble: Callable[..., str] | None = None,
) -> tuple[list[str], dict[str, Any]]:
    """Render this host's HA files. Returns (extra compose profiles, env values)."""
    roles = current["_roles"]
    preamble = haproxy_preamble or _fallback_haproxy_preamble
    profiles: list[str] = []
    is_member = any(host["name"] == current["name"] for host in ha.postgres_hosts)
    is_dcs = any(host["name"] == current["name"] for host in ha.dcs_hosts)
    first = ha.postgres_hosts[0]
    values: dict[str, Any] = {
        "NANO_POSTGRES_HA": "true",
        # The standalone `postgres` service never runs beside Patroni; the
        # installer also removes its container before starting the member.
        "NANO_POSTGRES_STANDALONE_REPLICAS": "0",
        "NANO_POSTGRES_HA_SCOPE": ha.scope,
        "NANO_POSTGRES_HA_SYNC_MODE": ha.sync_mode,
        "NANO_PATRONI_TTL": ha.timing["ttl"],
        "NANO_PATRONI_LOOP_WAIT": ha.timing["loop_wait"],
        "NANO_PATRONI_RETRY_TIMEOUT": ha.timing["retry_timeout"],
        "NANO_POSTGRES_HA_MEMBERS": ",".join(
            f"{host['id']}={host['address']}@{_port(host, 'postgres', host_port)}@{_port(host, 'patroni_api', host_port)}"
            for host in ha.postgres_hosts
        ),
        "NANO_ETCD_ENDPOINTS": ",".join(_etcd_endpoints(ha, host_port, current)),
    }
    if "app" in roles:
        _render_postgres_router(ha, output, host_port, ensure_public_dir, preamble)
        profiles.append("postgres-router")
        values.update({
            # api, search, jobs, migrate and backup reach this host's router
            # by the cluster certificate's own name: the router answers to
            # both `postgres` and `server_name` on the host-local network, so
            # the TLS session to the leader (a TCP pass-through) verifies the
            # host name too (verify-full).
            "NANO_POSTGRES_ADDRESS": tls_name,
            "NANO_POSTGRES_PORT": 5432,
            "NANO_POSTGRES_URL_QUERY": f"?sslmode=verify-full&sslrootcert={TLS_DIR}/ca.crt",
            "NANO_POSTGRES_SSLMODE": "verify-full",
        })
    if is_member:
        _render_patroni(ha, current, output, host_port, ensure_public_dir)
        profiles.append("postgres-ha")
        values.update({
            "NANO_PATRONI_API_PUBLISH_PORT": _port(current, "patroni_api", host_port),
            # Only the first postgres host may initialise (or adopt the
            # existing single-postgres data directory). Every other member
            # waits for the cluster's initialize key and can only clone.
            "NANO_PATRONI_BOOTSTRAP": "true" if current["name"] == first["name"] else "false",
            # NAN-5241: a member that shares its host with an etcd member keeps
            # etcd leadership elsewhere while it is the primary, so losing the
            # host never also costs an etcd election (which re-extends every
            # lease and delays the failover by 3-4 s).
            "NANO_ETCD_LOCAL_ENDPOINT": (
                f"{current['address']}:{_port(current, 'etcd_client', host_port)}" if is_dcs else ""
            ),
        })
    if is_dcs:
        _render_etcd(ha, current, output, host_port, ensure_public_dir)
        profiles.append("pg-dcs")
        values.update({
            "NANO_ETCD_CLIENT_PUBLISH_PORT": _port(current, "etcd_client", host_port),
            "NANO_ETCD_PEER_PUBLISH_PORT": _port(current, "etcd_peer", host_port),
        })
    if ha.valkey_ha:
        values["NANO_VALKEY_SENTINELS"] = _sentinel_targets(ha, host_port)
        values["NANO_VALKEY_MASTER_NAME"] = VALKEY_MASTER_NAME
        values["NANO_VALKEY_WAIT_REPLICAS"] = 1
        # A revocation that cannot be read is refused (503) only here, with
        # replicated Valkey; single-Valkey installs keep warn-and-allow.
        values["NANO_AUTH_REVOCATION_FAIL_CLOSED"] = "true"
        if "app" in roles:
            _render_valkey_router(ha, output, host_port, ensure_public_dir, preamble)
            profiles.append("valkey-router")
        if is_member:
            _render_valkey_member(ha, current, output, host_port, ensure_public_dir)
            profiles.append("valkey-ha")
            values.update({
                "NANO_VALKEY_HA_ANNOUNCE": f"{current['address']}:{_port(current, 'valkey', host_port)}",
                "NANO_VALKEY_HA_BOOTSTRAP_MASTER": f"{first['address']}:{_port(first, 'valkey', host_port)}",
                "NANO_VALKEY_PUBLISH_PORT": _port(current, "valkey", host_port),
            })
        if is_dcs:
            _render_sentinel(ha, current, output, host_port, ensure_public_dir)
            profiles.append("valkey-sentinel")
            values["NANO_SENTINEL_PUBLISH_PORT"] = _port(current, "sentinel", host_port)
    return profiles, values
