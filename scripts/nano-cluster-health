#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read-only cluster health for NanoSIEM hosts (ClickHouse role-split AND nano/spool).

Run it ON any ClickHouse role-split host or nano/spool host (standard library only):

  ssh USER@HOST 'python3 -I - --install-dir ~/nano' < cluster-health.py

On ClickHouse role-split hosts it reads the host's rendered .nano-role.env (addresses,
ports, TLS paths) and the ClickHouse admin password from .env, verifies the private CA,
and never prints a secret. It runs read-only SELECT statements only.

On nano/spool hosts (auto-detected from NANO_STORAGE_ENGINE=nanostore|spool,
NANO_OCSF_DATA_DIR, running nano-ingest containers, or --engine nanostore|spool) it
checks Postgres, Valkey/Redis, nano-ingest (:18080/health & /readyz), nanosiem-search
(:3002/health & /ready), nanosiem-api (:3000/health), nanosiem-jobs (:3001/health),
and optional nano-compactor / nanosiem-agentlane without requiring ClickHouse, Keeper,
or Vector.

Checks (ClickHouse role-split):
  keeper   ruok == imok and mntr state (leader/follower), synced followers on the leader
  ch       system.clusters for cluster 'default' (every replica listed, no errors),
           system.replicas (no read-only tables, no expired sessions, absolute_delay <= 30 s,
           the predicate the upgrade preflight uses), Keeper reachable from ClickHouse,
           and the distributed DDL queue.
  proxy    every HAProxy gateway running on this host (clickhouse-proxy, app-api-proxy,
           ingest-proxy, postgres-router, valkey-router), read from its runtime socket
           with `docker exec ... socat` ("show stat"). clickhouse-proxy, app-api-proxy and
           ingest-proxy need every backend server UP, and THIS host's own ClickHouse
           replica is reported first: when it is DOWN while the others are UP, the host's
           containers cannot reach the host's own address (typically a host firewall that
           blocks Docker bridges; see the Host firewall guide). The PostgreSQL and Valkey
           routers need exactly one member UP (the leader / master). System tables can
           look healthy while a gateway has silently lost a replica; this catches it.
  edge     on app hosts: /livez through app-internal-edge (the private API port the
           ingest hosts' app-api-proxy checks), compared with nano-api's own /livez.
           When nano-api answers but the edge does not, the edge holds a stale
           container address (an edge rendered before v2.0.13 resolves nano-api
           once at start): FAIL with the restart command. Otherwise the ingest
           hosts silently route OTLP auth and ingest admission to other app hosts.
  pg-ha    on postgres hosts with failover: Patroni has one Leader and, in synchronous
           mode, a Sync Standby, every member running/streaming with lag under 16 MiB;
           etcd endpoint health across the cluster; Sentinel quorum for the Valkey master.
  docker   the Docker engine answers. Every nano service on a role-split host runs in
           Docker, so an engine that is stopped (for example held back by
           RequiresMountsFor= because the data disk did not mount) is a FAIL.
  disk     the data disk that holds Docker's data (an /etc/fstab mount at or above
           DockerRootDir) is mounted, and docker.service requires it
           (RequiresMountsFor=). A disk that failed to mount at boot leaves Docker
           running empty on the root disk while systemd reports it "active". With
           Docker stopped, the configured data-root (/etc/docker/daemon.json, default
           /var/lib/docker) is checked instead, so an unmounted disk is still a FAIL.

Checks (nano/spool engine):
  postgres       Patroni/etcd/Sentinel (HA), pg_isready (Compose), or TCP probe (--no-docker)
  valkey         valkey-cli / redis-cli ping (Compose), or TCP probe (--no-docker)
  nano-ingest    :18080/health and /readyz on ingest node(s) (ready, no emergency pause/WAL cap)
  nanosiem-search :3002/health and /ready (segment/row count & disk pressure)
  nanosiem-api   :3000/health
  nanosiem-jobs  :3001/health
  nano-compactor optional dedicated compactor :8080/health (18081 in Helm; embedded in single-vm)
  agentlane      optional dedicated nanosiem-agentlane :3003/health & /ready

Exit 0 = healthy, 1 = a check failed, 3 = inconclusive (re-run), 2 = not a role-split host / usage error.
"""
from __future__ import annotations

import argparse
import base64
import csv
import inspect
import io
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

FAILS: list[str] = []
INCONCLUSIVE: list[str] = []
FSTAB_PATH = "/etc/fstab"
DAEMON_JSON = "/etc/docker/daemon.json"
DEFAULT_DOCKER_ROOT = "/var/lib/docker"


def row(check: str, ok: bool | None, detail: str) -> None:
    status = "PASS" if ok else ("WARN" if ok is None else "FAIL")
    if ok is False:
        FAILS.append(check)
    print(f"{status:<4} {check:<14} {detail}", flush=True)


def read_env(path: str) -> dict:
    out: dict = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                v = v.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                    v = v[1:-1]
                out[k.strip()] = v
    return out


def keeper(role: dict, tls: bool) -> None:
    address = role.get("NANO_HOST_ADDRESS", "127.0.0.1")
    port = int(role.get("NANO_KEEPER_CLIENT_PORT", "9181"))

    def four(cmd: bytes) -> str:
        raw = socket.create_connection((address, port), timeout=5)
        try:
            conn = raw
            if tls:
                ctx = ssl.create_default_context(cafile=role["NANO_TLS_CA"])
                ctx.load_cert_chain(certfile=role["NANO_TLS_CERT"], keyfile=role["NANO_TLS_KEY"])
                conn = ctx.wrap_socket(raw, server_hostname=role.get("NANO_TLS_SERVER_NAME") or address)
            conn.settimeout(5)
            conn.sendall(cmd)
            chunks = []
            while True:
                block = conn.recv(4096)
                if not block:
                    break
                chunks.append(block)
            return b"".join(chunks).decode("utf-8", "replace").strip()
        finally:
            raw.close()

    try:
        ok = four(b"ruok").lower() == "imok"
        metrics = dict(line.split(None, 1) for line in four(b"mntr").splitlines() if len(line.split(None, 1)) == 2)
    except (OSError, ssl.SSLError, KeyError) as err:
        row("keeper", False, f"{address}:{port} probe failed: {type(err).__name__}: {err}")
        return
    state = metrics.get("zk_server_state", "?")
    detail = f"{address}:{port} ruok={'imok' if ok else 'NO'} state={state}"
    healthy = ok and state in {"leader", "follower", "standalone"}
    if state == "leader":
        synced = metrics.get("zk_synced_followers", "?")
        detail += f" synced_followers={synced}"
        healthy = healthy and synced.isdigit() and int(synced) >= 1
    row("keeper", healthy, detail)


def clickhouse(role: dict, env: dict, tls: bool) -> None:
    address = role.get("NANO_HOST_ADDRESS", "127.0.0.1")
    port = role.get("NANO_CLICKHOUSE_PUBLISH_HTTP_PORT") or role.get("NANO_CLICKHOUSE_HTTP_PORT") or "8123"
    scheme = "https" if tls else "http"
    # Same credential and read-only SELECTs as the product's own upgrade preflight
    # (scripts/nano upgrade --dry-run): the runtime `nanosiem` user intentionally
    # cannot read system.clusters / system.replicas. The value is never printed.
    password = env.get("CLICKHOUSE_ADMIN_PASSWORD", "")
    auth = base64.b64encode(f"nanosiem_admin:{password}".encode()).decode()
    password = ""
    ctx = ssl.create_default_context(cafile=role.get("NANO_TLS_CA")) if tls else None

    def query(sql: str) -> list[dict]:
        url = f"{scheme}://{address}:{port}/?" + urllib.parse.urlencode({"default_format": "JSONEachRow"})
        req = urllib.request.Request(url, data=sql.encode(), method="POST", headers={"Authorization": "Basic " + auth})
        with urllib.request.urlopen(req, timeout=90, context=ctx) as resp:
            return [json.loads(x) for x in resp.read().decode().splitlines() if x.strip()]

    try:
        nodes = query("SELECT shard_num, replica_num, host_address, errors_count FROM system.clusters "
                      "WHERE cluster = 'default' ORDER BY shard_num, replica_num")
    except (urllib.error.URLError, OSError, ssl.SSLError) as err:
        body = ""
        if isinstance(err, urllib.error.HTTPError):
            body = err.read().decode("utf-8", "replace")[:160]
        row("ch-connect", False, f"{scheme}://{address}:{port} failed: {err} {body}")
        return
    errs = sum(int(n.get("errors_count", 0)) for n in nodes)
    row("ch-cluster", bool(nodes) and errs == 0,
        "cluster default: " + ", ".join(f"s{n['shard_num']}r{n['replica_num']}={n['host_address']}" for n in nodes)
        + f" errors={errs}")
    try:
        # Same lag predicate as the product's upgrade preflight. Avoid active_replicas /
        # total_replicas: they cost a Keeper round trip per table and time out on small hosts.
        rep = query("SELECT count() AS tables, countIf(is_readonly) AS readonly, countIf(is_session_expired) AS expired, "
                    "max(absolute_delay) AS max_delay, sum(queue_size) AS queue, "
                    "countIf(is_readonly OR is_session_expired OR absolute_delay > 30) AS bad FROM system.replicas")[0]
        ok = int(rep["tables"]) > 0 and int(rep["bad"]) == 0
        row("ch-replicas", ok, f"replicated tables={rep['tables']} readonly={rep['readonly']} expired={rep['expired']} "
            f"max_delay={rep['max_delay']}s queue={rep['queue']} unhealthy={rep['bad']}")
    except TimeoutError:
        INCONCLUSIVE.append("ch-replicas")
        row("ch-replicas", None, "system.replicas did not answer within 90 s: INCONCLUSIVE, not healthy. It can block "
            "behind table locks on a busy, small host; re-run in a few minutes, and check system.processes if it persists")
    except (urllib.error.URLError, OSError, ssl.SSLError) as err:
        row("ch-replicas", False, f"system.replicas query failed: {type(err).__name__}: {err}")
    try:
        zk = query("SELECT count() AS n FROM system.zookeeper WHERE path = '/clickhouse'")[0]
        row("ch-keeper", True, f"ClickHouse reads Keeper (/clickhouse children={zk['n']})")
    except (urllib.error.URLError, OSError, ssl.SSLError) as err:
        row("ch-keeper", False, f"system.zookeeper query failed: {err}")
    try:
        # Stale = older than an entry the same host already Finished (it runs its
        # queue in order, so it can't be blocked by it): harmless, not counted.
        ddl = query("SELECT countIf(f.last_finished = '' OR q.entry > f.last_finished) AS pending "
                    "FROM system.distributed_ddl_queue AS q LEFT JOIN "
                    "(SELECT host, port, max(entry) AS last_finished FROM system.distributed_ddl_queue "
                    "WHERE status = 'Finished' GROUP BY host, port) AS f ON q.host = f.host AND q.port = f.port "
                    "WHERE q.status NOT IN ('Finished','Removing')")[0]
        row("ch-ddl", int(ddl["pending"]) == 0 or None, f"distributed DDL not finished: {ddl['pending']}")
    except (urllib.error.URLError, OSError, ssl.SSLError) as err:
        row("ch-ddl", None, f"distributed_ddl_queue not readable: {err}")


# --- the host's own HAProxy gateways ------------------------------------------
# Services rendered as HAProxy with `stats socket /tmp/haproxy.sock` (render-inventory.py,
# render_ha.py). "all" = every backend server must be UP; "one" = exactly one member UP.
GATEWAYS = {"clickhouse-proxy": "all", "app-api-proxy": "all", "ingest-proxy": "all",
            "postgres-router": "one", "valkey-router": "one"}
SOCKET_CMD = 'echo "show stat" | socat stdio /tmp/haproxy.sock'
PG_LAG_LIMIT_BYTES = 16 * 1024 * 1024


def docker(args: list[str], timeout: float = 20) -> tuple[int, str]:
    """Run the docker CLI (the installer user is in the docker group). Never raises.

    On a non-zero exit the output is stdout followed by stderr: some tools
    (etcdctl endpoint health) print their full JSON report on stdout and still
    exit 1 when one member is unhealthy.
    """
    try:
        done = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
        if done.returncode == 0:
            return 0, done.stdout
        return done.returncode, "\n".join(part for part in (done.stdout, done.stderr) if part.strip())
    except (OSError, subprocess.TimeoutExpired) as err:
        return 127, f"{type(err).__name__}: {err}"


def service_container(service: str, run=docker, project: str = "") -> str | None:
    cmd = ["ps", "--filter", f"label=com.docker.compose.service={service}"]
    if project:
        cmd += ["--filter", f"label=com.docker.compose.project={project}"]
    cmd += ["--filter", "status=running", "--format", "{{.Names}}"]
    code, out = run(cmd)
    names = [n for n in out.split() if n] if code == 0 else []
    return names[0] if names else None


def parse_show_stat(text: str) -> dict[str, list[tuple[str, str]]]:
    """HAProxy `show stat` CSV -> {backend: [(server, status)]} for server rows only."""
    lines = text.splitlines()
    if not lines or not lines[0].startswith("# "):
        raise ValueError("not HAProxy show stat output")
    reader = csv.DictReader(io.StringIO("\n".join([lines[0][2:]] + lines[1:])))
    out: dict[str, list[tuple[str, str]]] = {}
    for rec in reader:
        if rec.get("type") == "2":               # 0 frontend, 1 backend, 2 server
            out.setdefault(rec["pxname"], []).append((rec["svname"], (rec.get("status") or "").strip()))
    return out


def is_up(status: str) -> bool:
    return status.startswith("UP") or status == "no check"


# render-inventory.py gives a single-server ClickHouse backend an
# unchecked `backup` twin of the same node (always "no check"); judging it
# would hide the real state, so only the checked server counts.
UNCHECKED_TWIN_SUFFIX = "-unchecked"


def judge_gateway(service: str, backends: dict[str, list[tuple[str, str]]], local_server: str | None) -> tuple[bool, str]:
    """(healthy, detail) for one gateway's backend table."""
    if GATEWAYS[service] == "one":
        # Exactly one distinct member may be UP, counted across ALL backends. postgres-router has one
        # backend listing every member; valkey-router has one backend per (member, Sentinel pair), each
        # with that member as its only server, so a replica's backends are 0/1 UP by design.
        total: dict[str, int] = {}
        up: dict[str, int] = {}
        for servers in backends.values():
            for name, st in servers:
                total[name] = total.get(name, 0) + 1
                if is_up(st):
                    up[name] = up.get(name, 0) + 1
        leaders = sorted(up)
        parts = [f"{n}={'UP' if n in up else 'DOWN'}"
                 + (f" ({up.get(n, 0)}/{total[n]} of its backends)" if total[n] > 1 else "")
                 for n in sorted(total, key=lambda n: (n not in up, n))]
        detail = ", ".join(parts) or "no backends"
        if not leaders:
            detail += " -> no member UP: writes through this router are refused"
        elif len(leaders) > 1:
            detail += f" -> {len(leaders)} members UP at once ({', '.join(leaders)}): split routing"
        return len(leaders) == 1, detail
    state: dict[str, str] = {}
    for servers in backends.values():          # a server appears in several backends; worst state wins
        for name, st in servers:
            if name.endswith(UNCHECKED_TWIN_SUFFIX):
                continue                       # the lone node's unchecked twin; its checked server reports
            if not is_up(st) or name not in state:
                state[name] = st
    down = sorted(n for n, st in state.items() if not is_up(st))
    order = sorted(state, key=lambda n: (n != local_server, n))
    detail = ", ".join(f"{n}{'(local)' if n == local_server else ''}={state[n]}" for n in order) or "no servers"
    if local_server and local_server in down and len(down) < len(state):
        detail += (" -> THIS HOST'S OWN replica is DOWN while others are UP: its containers cannot reach the "
                   "host's own address. Check the host firewall lets Docker bridges (docker0, br-*) reach this "
                   "host's private address (Host firewall guide); until then, losing the other replica stops writes")
    elif down:
        detail += f" -> DOWN: {', '.join(down)}"
    return not down and bool(state), detail


def gateways(role: dict, run=docker) -> None:
    shard, replica = role.get("NANO_CLICKHOUSE_SHARD"), role.get("NANO_CLICKHOUSE_REPLICA")
    local = f"ch-s{shard}-r{replica}" if shard and replica else None
    found = 0
    for service in GATEWAYS:
        name = service_container(service, run)
        if not name:
            continue
        found += 1
        code, out = run(["exec", name, "sh", "-c", SOCKET_CMD])
        try:
            if code != 0:
                raise ValueError(out.strip()[:160])
            backends = parse_show_stat(out)
        except ValueError as err:
            row(f"gw:{service}", False, f"cannot read {service}'s runtime socket: {err}")
            continue
        ok, detail = judge_gateway(service, backends, local if service == "clickhouse-proxy" else None)
        row(f"gw:{service}", ok, detail)
    if not found:
        code, out = run(["version", "--format", "{{.Server.Version}}"])
        if code != 0:
            row("gateways", None, f"docker not usable here ({out.strip()[:120]}); gateway backends NOT checked")


# --- the app host's private API edge ------------------------------------------
EDGE_PROBE_PATH = "/livez"
API_LIVEZ_CMD = ["wget", "-qO-", "http://127.0.0.1:3000/livez"]


def http_status(address: str, port: int, path: str, ctx: ssl.SSLContext | None, server_name: str | None,
                timeout: float = 5) -> tuple[int | None, str]:
    """(HTTP status, "") or (None, error) for one GET. Never raises.

    A raw request (as the Keeper probe) so TLS can verify the cluster TLS name
    while connecting to the private address, the way app-api-proxy does.
    """
    try:
        raw = socket.create_connection((address, port), timeout=timeout)
    except OSError as err:
        return None, f"{type(err).__name__}: {err}"
    conn = raw
    try:
        conn = ctx.wrap_socket(raw, server_hostname=server_name or address) if ctx else raw
        conn.settimeout(timeout)
        conn.sendall(f"GET {path} HTTP/1.1\r\nHost: {server_name or address}\r\nConnection: close\r\n\r\n".encode())
        head = b""
        while b"\r\n" not in head and len(head) < 4096:
            block = conn.recv(4096)
            if not block:
                break
            head += block
        parts = head.split(b"\r\n", 1)[0].split()
        if len(parts) >= 2 and parts[0].startswith(b"HTTP/") and parts[1].isdigit():
            return int(parts[1]), ""
        return None, f"no HTTP answer ({head[:40]!r})"
    except (OSError, ssl.SSLError) as err:
        return None, f"{type(err).__name__}: {err}"
    finally:
        conn.close()
        raw.close()


def judge_internal_edge(edge: str, target: str, edge_status: int | None, edge_error: str,
                        api: str | None, api_alive: bool, api_detail: str) -> tuple[bool, str]:
    """(healthy, detail) for app-internal-edge vs the nano-api container behind it."""
    seen = f"{target}{EDGE_PROBE_PATH} -> {edge_status if edge_status is not None else edge_error}"
    if edge_status == 200:
        return True, f"{seen}; nano-api reachable through {edge}"
    if api is None:
        return False, f"{seen}; no running nano-api container on this host: the ingest hosts' app-api-proxy marks it DOWN"
    if not api_alive:
        return False, (f"{seen}; nano-api ({api}) does not answer its own /livez either ({api_detail}): "
                       "fix nano-api first (docker logs " + api + ")")
    if edge_status is None:
        return False, (f"{seen}; nano-api ({api}) is alive but its private API port does not answer: the ingest hosts' "
                       f"app-api-proxy cannot reach this app host either. Check {edge} (docker logs {edge}) and that the "
                       "host firewall admits the private API port")
    return False, (f"{seen}; {edge} cannot reach nano-api ({edge_status}) while nano-api ({api}) is healthy: the edge "
                   "is holding a stale container address (it resolved nano-api before nano-api was recreated or the "
                   "host rebooted), so the ingest hosts' app-api-proxy marks this app host DOWN and OTLP auth and "
                   f"ingest admission run on the other app hosts only. Restart it: docker restart {edge} "
                   "(re-render with this release's installer so the edge re-resolves by itself)")


def internal_edge(role: dict, tls: bool, run=docker, fetch=http_status) -> None:
    edge = service_container("app-internal-edge", run)
    if not edge:
        return                                   # not an app host, or the edge is not running (compose ps shows it)
    address = role.get("NANO_HOST_ADDRESS", "127.0.0.1")
    port = int(role.get("NANO_API_INTERNAL_PORT") or "3000")
    target = f"{'https' if tls else 'http'}://{address}:{port}"
    ctx = None
    if tls:
        try:
            ctx = ssl.create_default_context(cafile=role.get("NANO_TLS_CA"))
        except (OSError, ssl.SSLError) as err:
            INCONCLUSIVE.append("edge:internal")
            row("edge:internal", None, f"cannot load the private CA {role.get('NANO_TLS_CA')}: {err}")
            return
    status, error = fetch(address, port, EDGE_PROBE_PATH, ctx, role.get("NANO_TLS_SERVER_NAME") if tls else None)
    api = service_container("nano-api", run)
    api_alive, api_detail = False, ""
    if api:
        code, out = run(["exec", api, *API_LIVEZ_CMD], timeout=10)
        api_alive = code == 0
        api_detail = " ".join(out.split())[:120] or f"exit {code}"
    ok, detail = judge_internal_edge(edge, target, status, error, api, api_alive, api_detail)
    row("edge:internal", ok, detail)


def judge_patroni(members: list[dict], sync_expected: bool) -> tuple[bool, str]:
    roles = [str(m.get("Role", "")).lower() for m in members]
    leaders = roles.count("leader")
    sync = sum(1 for r in roles if r.replace("_", " ") == "sync standby")
    bad = [m.get("Member") for m in members
           if str(m.get("State", "")).lower() not in ("running", "streaming")
           or (isinstance(m.get("Lag in MB"), (int, float)) and m["Lag in MB"] * 1024 * 1024 > PG_LAG_LIMIT_BYTES)]
    ok = leaders == 1 and not bad and (sync >= 1 or not sync_expected) and len(members) >= 2
    detail = " ".join(f"{m.get('Member')}={m.get('Role')}/{m.get('State')}/lag={m.get('Lag in MB', 0)}MB" for m in members)
    if leaders != 1:
        detail += f" -> {leaders} leaders"
    if sync_expected and not sync:
        detail += " -> no Sync Standby (synchronous_mode on)"
    if bad:
        detail += f" -> unhealthy: {', '.join(map(str, bad))}"
    return ok, detail


def patroni_synchronous(role: dict) -> bool:
    """Read synchronous_mode from the rendered patroni.yml (JSON). Default: on, as the inventory default."""
    path = os.path.join(role.get("NANO_GENERATED_DIR", ""), "ha", "patroni.yml")
    try:
        with open(path, encoding="utf-8") as fh:
            config = json.load(fh)
        dcs = config.get("bootstrap", {}).get("dcs", config)
        return bool(dcs.get("synchronous_mode", True))
    except (OSError, ValueError, AttributeError):
        return True


def parse_etcd_health(out: str) -> list[dict] | None:
    """The JSON array from `etcdctl endpoint health --cluster -w json`, wherever it
    sits in the output (etcdctl exits 1 and adds an error line when a member is down)."""
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("["):
            try:
                value = json.loads(line)
            except ValueError:
                continue
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
    return None


def judge_etcd(out: str) -> tuple[bool, str]:
    health = parse_etcd_health(out)
    if not health:
        first = next((line.strip() for line in out.splitlines() if line.strip()), "no output")
        return False, f"etcd endpoint health unreadable: {first[:160]}"
    healthy = [h for h in health if h.get("health")]
    down = [str(h.get("endpoint", "?")) for h in health if not h.get("health")]
    quorum = len(health) // 2 + 1
    detail = f"etcd members healthy {len(healthy)}/{len(health)}"
    if down:
        held = "quorum held" if len(healthy) >= quorum else "QUORUM LOST: Patroni cannot elect a leader"
        detail += f" -> {held} ({len(healthy)} of {quorum} needed); down: {', '.join(down)}"
    return not down, detail


def postgres_ha(role: dict, run=docker) -> None:
    pg = service_container("postgres-ha", run)
    if not pg:
        return                                   # one postgres host: no failover stack to check
    code, out = run(["exec", pg, "patronictl", "-c", "/run/patroni/patroni.yml", "list", "-f", "json"], timeout=30)
    try:
        members = json.loads(out) if code == 0 else None
    except ValueError:
        members = None
    if not isinstance(members, list):
        row("pg-patroni", False, f"patronictl list failed: {out.strip()[:160]}")
    else:
        sync_expected = patroni_synchronous(role)
        ok, detail = judge_patroni(members, sync_expected)
        row("pg-patroni", ok, detail)
    etcd = service_container("etcd", run)
    if etcd:
        code, out = run(["exec", etcd, "/usr/local/bin/etcdctl", "--endpoints=https://127.0.0.1:2379",
                         "--cacert=/etc/nano/tls/ca.crt", "--cert=/etc/nano/tls/server.crt",
                         "--key=/etc/nano/tls/server.key", "--insecure-skip-tls-verify",
                         "--command-timeout=5s", "endpoint", "health", "--cluster", "-w", "json"], timeout=30)
        ok, detail = judge_etcd(out)
        row("pg-etcd", ok, detail)
    sentinel = service_container("valkey-sentinel", run)
    if sentinel:
        code, out = run(["exec", sentinel, "valkey-cli", "--tls", "--insecure", "--cert", "/etc/nano/tls/server.crt",
                         "--key", "/etc/nano/tls/server.key", "-p", "26379", "sentinel", "ckquorum", "nano"])
        row("pg-sentinel", code == 0 and out.strip().startswith("OK"), f"sentinel ckquorum nano: {out.strip()[:120]}")


def fstab_mount_for(path: str, fstab_text: str) -> str:
    """The fstab mountpoint (longest, never "/") that holds ``path``."""
    return fstab_entry_for(path, fstab_text)[0]


def fstab_entry_for(path: str, fstab_text: str) -> tuple[str, str]:
    """(mountpoint, options) of the fstab entry that holds ``path``."""
    path = path.rstrip("/") or "/"
    best, options = "", ""
    for line in fstab_text.splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[0].startswith("#"):
            continue
        mount, fstype = fields[1].rstrip("/"), fields[2]
        if not mount.startswith("/") or fstype == "swap" or not mount:
            continue
        if (path == mount or path.startswith(mount + "/")) and len(mount) > len(best):
            best, options = mount, (fields[3] if len(fields) > 3 else "defaults")
    return best, options


def mountinfo_mounted(path: str, mountinfo: str = "/proc/self/mountinfo") -> bool:
    """True when ``path`` is a mount point, bind mounts included.

    os.path.ismount compares device numbers, so a bind mount from the same
    filesystem reads as "not mounted"; /proc/self/mountinfo lists every mount.
    """
    target = path.rstrip("/") or "/"
    try:
        with open(mountinfo, encoding="utf-8") as fh:
            for line in fh:
                fields = line.split()
                if len(fields) > 4:
                    point = fields[4].encode("utf-8").decode("unicode_escape").rstrip("/") or "/"
                    if point == target:
                        return True
    except OSError:
        return os.path.ismount(path)
    return False


def configured_docker_root(daemon_json: str | None = None) -> str:
    """Docker's data-root from daemon.json (Docker stopped), default /var/lib/docker."""
    try:
        with open(daemon_json or DAEMON_JSON, encoding="utf-8") as fh:
            config = json.load(fh)
        value = config.get("data-root") or config.get("graph")
    except (OSError, ValueError, AttributeError):
        value = None
    return value if isinstance(value, str) and value.startswith("/") else DEFAULT_DOCKER_ROOT


def docker_engine(run=None) -> bool:
    """FAIL when the Docker engine does not answer: every service on this host is down."""
    run = run or docker
    code, out = run(["version", "--format", "{{.Server.Version}}"])
    if code == 0 and out.strip():
        row("docker", True, f"Docker engine {out.strip()} is running")
        return True
    message = " ".join(out.split())[:160]
    if "permission denied" in message.lower():
        INCONCLUSIVE.append("docker")
        row("docker", None, f"cannot use the Docker socket as this user ({message}): INCONCLUSIVE, re-run as a "
            "member of the docker group")
        return False
    row("docker", False, f"the Docker engine is not running ({message}): every nano service on this host is down. "
        "If the disk row below says the data disk is not mounted, mount it first; then sudo systemctl start docker")
    return False


def data_disk(run=None, fstab_path: str | None = None, ismount=None, unit_mounts=None,
              daemon_json: str | None = None) -> None:
    run = run or docker
    ismount = ismount or mountinfo_mounted
    code, out = run(["info", "--format", "{{.DockerRootDir}}"])
    root = out.strip()
    note = ""
    if code != 0 or not root.startswith("/"):
        # Docker stopped (often BECAUSE the disk did not mount and
        # RequiresMountsFor= held it back). Check the configured data-root.
        root = configured_docker_root(daemon_json)
        note = f" (Docker not reachable; checked its configured data-root {root})"
    fstab_path = fstab_path or FSTAB_PATH
    try:
        with open(fstab_path, encoding="utf-8") as fh:
            mount, options = fstab_entry_for(root, fh.read())
    except OSError:
        mount, options = "", ""
    if not mount:
        row("disk", True, f"{root} is on the root disk (no separate data disk in {fstab_path}){note}")
        return
    if not ismount(mount):
        row("disk", False, f"data disk {mount} is NOT mounted{note}: Docker would run on the root disk without "
            f"this host's data. Recover: sudo udevadm settle; sudo mount {mount}; check {root} holds this host's "
            "data; sudo systemctl start docker (see the install guide's data-disk recovery)")
        return
    if not {"nofail", "noauto"} & set(options.split(",")):
        row("disk", True, f"data disk {mount} is mounted and required at boot (no nofail in {fstab_path}){note}")
        return
    if unit_mounts is None:
        try:
            done = subprocess.run(["systemctl", "show", "docker.service", "-p", "RequiresMountsFor", "--value"],
                                  capture_output=True, text=True, timeout=10)
            unit_mounts = done.stdout.split() if done.returncode == 0 else None
        except (OSError, subprocess.TimeoutExpired):
            unit_mounts = None
    if unit_mounts is None:
        row("disk", None, f"data disk {mount} is mounted; cannot read docker.service dependencies{note}")
    elif any(item.rstrip("/") == mount or item.startswith(mount + "/") for item in unit_mounts):
        row("disk", True, f"data disk {mount} is mounted and docker.service requires it{note}")
    else:
        row("disk", None, f"data disk {mount} is mounted, but docker.service does not require it: after a "
            f"reboot where it fails to mount, Docker starts empty. Add RequiresMountsFor={mount} "
            "(see the install guide's data-disk step)")


# --- the ingest host's edge ----------------------------------------------------
INGEST_CLOSED_MARKER = "/run/nano-ingest/closed"
INGEST_CLOSED_STALE_SECONDS = 15 * 60


def ingest_edge(run=docker) -> None:
    """`nano upgrade` closes the edge (503 to every ingest route) while
    Vector drains, for seconds to a few minutes. A marker left behind by an
    interrupted upgrade keeps refusing senders until removed or restarted."""
    name = service_container("ingest-edge", run)
    if not name:
        row("ingest-edge", False, "no running ingest-edge container: senders cannot reach this host")
        return
    code, out = run(["exec", name, "sh", "-c",
                     f'test -e {INGEST_CLOSED_MARKER} && echo $(( $(date +%s) - $(stat -c %Y {INGEST_CLOSED_MARKER}) ))'])
    if code != 0:
        row("ingest-edge", True, "open to new events")
        return
    try:
        age = int(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        age = -1
    reopen = f"docker exec {name} rm -f {INGEST_CLOSED_MARKER}"
    if 0 <= age < INGEST_CLOSED_STALE_SECONDS:
        row("ingest-edge", None, (
            f"closed to new events (503) for {age}s: nano upgrade is draining this host. If no "
            f"upgrade is running, reopen it: {reopen}"
        ))
    else:
        how_long = f"for {age // 60} min" if age >= 0 else "for an unknown time"
        row("ingest-edge", False, (
            f"!!! CLOSED to new events (503) {how_long}, longer than any upgrade window: an "
            f"interrupted upgrade left it closed and every sender is refused. Reopen it now: {reopen}"
        ))


# --- nano/spool (nanostore) engine health checks -------------------------------
NANOSTORE_INGEST_SERVICES = (
    "nano-spool",
    "nano-ocsf-poc",
    "nano-ocsf-ingest-1",
    "nano-ocsf-ingest-2",
    "nano-ocsf-ingest",
    "nano-ingest",
    "nanosiem-ingest",
    "nanostore-ingest",
)
NANOSTORE_COMPACTOR_SERVICES = (
    "nano-ocsf-compactor",
    "nano-compactor",
    "nanosiem-compactor",
    "nanostore-compactor",
)
NANOSTORE_SEARCH_SERVICES = ("nanosiem-search", "nano-search", "search")
NANOSTORE_API_SERVICES = ("nanosiem-api", "nano-api", "api")
NANOSTORE_JOBS_SERVICES = ("nanosiem-jobs", "nano-jobs", "jobs")
NANOSTORE_AGENTLANE_SERVICES = ("nanosiem-agentlane", "nano-agentlane", "agentlane")
POSTGRES_SERVICES = ("postgres-ha", "postgres", "nano-postgres", "nanosiem-postgres")
VALKEY_SERVICES = ("valkey-ha", "valkey", "redis", "dragonfly", "nano-valkey", "nano-redis")
CLICKHOUSE_SERVICES = ("clickhouse", "nano-clickhouse", "nanosiem-clickhouse")

NANOSTORE_PROBE_SH = (
    'p="$1"; u="$2"; tls="$3"; auth="${4:-0}"; '
    'scheme="http"; '
    'if [ "$tls" = "1" ] && [ "${NANO_INTERNAL_SCHEME:-}" = "https" ]; then scheme="https"; fi; '
    'tok=""; '
    'if [ "$auth" = "1" ]; then '
    '  tok=$(printf "%s" "${NANO_INTERNAL_CONTROL_TOKEN:-${NANO_HEALTH_PROBE_TOKEN:-}}" | tr -d "\\r\\n"); '
    '  case "$tok" in *[!A-Za-z0-9._~+/=-]*) '
    '    printf "invalid probe token characters\\n000"; exit 0 ;; '
    '  esac; '
    'fi; '
    'if command -v curl >/dev/null 2>&1; then '
    '  set -- -sS -k --max-time 10 -w "\\n%{http_code}"; '
    '  if [ "$scheme" = "https" ] && [ -n "${NANO_INTERNAL_TLS_CLIENT_CERT_FILE:-}" ] '
    '     && [ -n "${NANO_INTERNAL_TLS_CLIENT_KEY_FILE:-}" ]; then '
    '    set -- "$@" --cert "$NANO_INTERNAL_TLS_CLIENT_CERT_FILE" '
    '      --key "$NANO_INTERNAL_TLS_CLIENT_KEY_FILE"; '
    '  fi; '
    '  if [ -n "$tok" ]; then '
    '    printf \'header = "Authorization: Bearer %s"\\nheader = "X-Nano-Internal-Token: %s"\\n\' '
    '      "$tok" "$tok" | curl -K - "$@" "${scheme}://127.0.0.1:${p}${u}"; '
    '  else '
    '    curl "$@" "${scheme}://127.0.0.1:${p}${u}"; '
    '  fi; '
    'elif command -v wget >/dev/null 2>&1; then '
    '  if [ -n "$tok" ]; then '
    '    body=$(wget -qO- -T 10 --header="Authorization: Bearer ${tok}" '
    '      --header="X-Nano-Internal-Token: ${tok}" "${scheme}://127.0.0.1:${p}${u}" 2>&1) '
    '      && printf "%s\\n200" "$body" || printf "%s\\n000" "$body"; '
    '  else '
    '    body=$(wget -qO- -T 10 "${scheme}://127.0.0.1:${p}${u}" 2>&1) '
    '      && printf "%s\\n200" "$body" || printf "%s\\n000" "$body"; '
    '  fi; '
    'else '
    '  printf "neither curl nor wget available in container\\n000"; '
    'fi'
)

DEFAULT_COMPACTION_BACKLOG_WARN = 128
DISK_USAGE_WARN_PCT = 80.0
DISK_USAGE_FAIL_PCT = 92.0


def normalize_storage_engine(raw: str) -> str:
    val = (raw or "").strip().lower()
    if val in ("nanostore", "spool", "nano/spool", "nano-spool", "ocsf", "nano-ocsf"):
        return "nanostore"
    if val in ("clickhouse", "ch", "legacy"):
        return "clickhouse"
    return ""


def read_env_optional(path: str) -> dict:
    try:
        return read_env(path)
    except OSError:
        return {}


def list_running_services(run=docker, project: str = "") -> list[tuple[str, str]]:
    """Return [(container_name, compose_service)] for running Docker containers."""
    cmd = ["ps", "--filter", "status=running"]
    if project:
        cmd += ["--filter", f"label=com.docker.compose.project={project}"]
    cmd += ["--format", '{{.Names}}\t{{.Label "com.docker.compose.service"}}']
    code, out = run(cmd)
    if code != 0 or not out.strip():
        return []
    found: list[tuple[str, str]] = []
    for line in out.splitlines():
        if "\t" not in line:
            continue
        name, svc = line.split("\t", 1)
        name, svc = name.strip(), svc.strip()
        if name:
            found.append((name, svc))
    return found


def find_service_containers(candidates: tuple[str, ...], run=docker,
                            prefixes: tuple[str, ...] = (),
                            running: list[tuple[str, str]] | None = None,
                            project: str = "") -> list[tuple[str, str]]:
    """Return [(service_label, container_name)] matching candidates or prefixes."""
    hits: list[tuple[str, str]] = []
    seen_names: set[str] = set()
    rows = running if running is not None else list_running_services(run, project=project)
    for name, svc in rows:
        if svc in candidates or any(svc.startswith(p) for p in prefixes):
            if name not in seen_names:
                seen_names.add(name)
                hits.append((svc or name, name))
    if not hits:
        for svc in candidates:
            name = service_container(svc, run, project=project)
            if name and name not in seen_names:
                seen_names.add(name)
                hits.append((svc, name))
    return hits


def _compose_project(role: dict, env: dict) -> str:
    for src in (env, role, os.environ):
        val = (src.get("COMPOSE_PROJECT_NAME") or "").strip()
        if val:
            return val
    return ""


def _resolve_internal_control_token(role: dict, env: dict) -> str:
    for src in (env, role, os.environ):
        val = (src.get("NANO_INTERNAL_CONTROL_TOKEN") or "").replace("\r", "").replace("\n", "").strip()
        if val:
            return val
    return ""


def _is_inplace_nanostore(role: dict, env: dict) -> bool:
    for src in (env, role, os.environ):
        if (src.get("NANO_STORAGE_INPLACE") or "").strip() == "1":
            return True
        for key in ("NANO_COMPOSE_OVERLAYS", "COMPOSE_FILE"):
            if "docker-compose.inplace-nanostore.yml" in (src.get(key) or ""):
                return True
    return False


def _compaction_backlog_warn_cap(env: dict) -> int:
    raw = (env.get("NANO_HEADROOM_COMPACTION_BACKLOG_CAP")
           or os.environ.get("NANO_HEADROOM_COMPACTION_BACKLOG_CAP") or "").strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    return DEFAULT_COMPACTION_BACKLOG_WARN


def detect_storage_engine(requested: str, role: dict, env: dict, *,
                          url_mode: bool = False,
                          running: list[tuple[str, str]] | None = None,
                          run=docker,
                          project: str = "") -> str:
    """Resolve storage engine: 'nanostore' or 'clickhouse' (same precedence as nano-support-bundle)."""
    explicit = normalize_storage_engine(requested)
    if explicit:
        return explicit
    for src in (os.environ, role, env):
        eng = normalize_storage_engine(src.get("NANO_STORAGE_ENGINE", ""))
        if eng:
            return eng
    proj = project or _compose_project(role, env)
    rows = running if running is not None else list_running_services(run, project=proj)
    svcs = {svc for _, svc in rows if svc}
    names = {name.lower() for name, _ in rows if name}
    has_ns = any(s in NANOSTORE_INGEST_SERVICES or s in NANOSTORE_COMPACTOR_SERVICES
                 or s.startswith("nano-ocsf-") or s.startswith("nano-ingest") for s in svcs)
    has_ch = (
        any(s in CLICKHOUSE_SERVICES or s in ("vector", "keeper") for s in svcs)
        or any("clickhouse" in n or "vector" in n for n in names)
    )
    if has_ns and not has_ch:
        return "nanostore"
    if has_ch and not has_ns:
        return "clickhouse"
    if url_mode:
        return "nanostore"
    for src in (os.environ, role, env):
        if src.get("NANO_STORAGE_INPLACE") == "1" or (src.get("NANO_OCSF_DATA_DIR") or "").strip():
            return "nanostore"
    return "clickhouse"


def sanitize_url_display(url: str) -> str:
    """Strip any userinfo/query from a URL before printing it in diagnostics."""
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parsed.port}" if parsed.port else host
    scheme = parsed.scheme or "http"
    path = parsed.path or ""
    return f"{scheme}://{netloc}{path}"


def parse_host_port(spec: str, default_port: int) -> tuple[str, int] | None:
    """Extract (host, port) from a URL or host[:port] without leaking credentials."""
    raw = (spec or "").strip()
    if not raw:
        return None
    if "://" in raw:
        parsed = urllib.parse.urlsplit(raw)
        if not parsed.hostname:
            return None
        return parsed.hostname, parsed.port or default_port
    if raw.startswith("["):
        if "]:" in raw:
            h, p = raw[1:].rsplit("]:", 1)
            return (h, int(p)) if p.isdigit() else None
        return raw.strip("[]"), default_port
    if ":" in raw:
        h, p = raw.rsplit(":", 1)
        return (h, int(p)) if p.isdigit() else None
    return raw, default_port


def tcp_reachable(host: str, port: int, timeout: float = 5.0) -> tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, f"tcp://{host}:{port} reachable"
    except OSError as err:
        return False, f"tcp://{host}:{port} unreachable ({type(err).__name__}: {err})"


def _scrub_url_secrets(text: str, raw_url: str = "") -> str:
    out = re.sub(r"(?i)([a-z][a-z0-9+.-]*://)[^@/\s\"']+@", r"\1[REDACTED]@", text)
    if raw_url:
        parsed = urllib.parse.urlsplit(raw_url)
        if parsed.password:
            out = out.replace(parsed.password, "[REDACTED]")
            quoted = urllib.parse.quote(parsed.password, safe="")
            if quoted:
                out = out.replace(quoted, "[REDACTED]")
        if parsed.query:
            out = out.replace(f"?{parsed.query}", "")
    return out


def url_http_get(base_url: str, path: str, timeout: float = 10.0,
                 headers: dict[str, str] | None = None) -> tuple[int | None, str]:
    """HTTP GET against base_url + path. Returns (status_code, body) or (None, error)."""
    parsed = urllib.parse.urlsplit(base_url or "")
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return None, f"unsupported URL scheme or host: {sanitize_url_display(base_url)}"
    url = base_url.rstrip("/") + path
    req_headers = {"Accept": "application/json, text/plain"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, method="GET", headers=req_headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(65536).decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        body = ""
        try:
            body = err.read(4096).decode("utf-8", "replace")
        except OSError:
            pass
        finally:
            try:
                err.close()
            except Exception:
                pass
        return err.code, body
    except (urllib.error.URLError, OSError, ssl.SSLError, ValueError) as err:
        msg = _scrub_url_secrets(f"{type(err).__name__}: {err}", base_url)
        if headers:
            for hv in headers.values():
                if hv and len(hv) >= 6:
                    msg = msg.replace(hv, "[REDACTED]")
        return None, msg


def _http_get_maybe_auth(http_get, base_url: str, path: str, auth_token: str = "") -> tuple[int | None, str]:
    """Call http_get with Bearer + X-Nano-Internal-Token when auth_token is set and supported."""
    if auth_token:
        hdrs = {
            "Authorization": f"Bearer {auth_token}",
            "X-Nano-Internal-Token": auth_token,
        }
        try:
            params = inspect.signature(http_get).parameters
            accepts_headers = (
                "headers" in params
                or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
            )
        except (TypeError, ValueError):
            accepts_headers = False
        if accepts_headers:
            return http_get(base_url, path, headers=hdrs)
    return http_get(base_url, path)


def _docker_with_probe_token(args: list[str], token: str, timeout: float = 15) -> tuple[int, str]:
    """Run docker with NANO_HEALTH_PROBE_TOKEN passed only via environment (never in argv)."""
    env = os.environ.copy()
    env["NANO_HEALTH_PROBE_TOKEN"] = token
    try:
        done = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout, env=env)
        if done.returncode == 0:
            return 0, done.stdout
        return done.returncode, "\n".join(part for part in (done.stdout, done.stderr) if part.strip())
    except (OSError, subprocess.TimeoutExpired) as err:
        return 127, f"{type(err).__name__}: {err}"


def container_http_get(container: str, port: int, path: str, *, use_internal_tls: bool = False,
                       use_internal_auth: bool = False, auth_token: str = "",
                       run=docker) -> tuple[int | None, str]:
    """Probe an HTTP endpoint inside a running container via docker exec."""
    cmd = ["exec"]
    forward_token = bool(use_internal_auth and auth_token and run is docker)
    if forward_token:
        cmd += ["-e", "NANO_HEALTH_PROBE_TOKEN"]
    cmd += [container, "sh", "-c", NANOSTORE_PROBE_SH, "_", str(port), path, "1" if use_internal_tls else "0"]
    if use_internal_auth:
        cmd.append("1")
    if forward_token:
        code, out = _docker_with_probe_token(cmd, auth_token, timeout=15)
    else:
        code, out = run(cmd, timeout=15)
    lines = out.rstrip("\r\n").splitlines()
    if lines and lines[-1].strip().isdigit():
        status = int(lines[-1].strip())
        body = "\n".join(lines[:-1])
        if status == 0:
            return None, " ".join(body.split())[:180] or f"exec exit {code}"
        return status, body
    if code == 0 and out.strip():
        return 200, out.strip()
    return None, " ".join(out.split())[:180] or f"exec exit {code}"


def _parse_json_dict(text: str) -> dict | None:
    try:
        val = json.loads(text)
    except ValueError:
        return None
    return val if isinstance(val, dict) else None


def _extract_spool_disk_pct(doc: dict) -> float | None:
    frac = doc.get("data_dir_disk_usage_fraction")
    if isinstance(frac, (int, float)) and not isinstance(frac, bool):
        return float(frac) * 100.0
    used = doc.get("data_dir_used_bytes")
    total = doc.get("data_dir_total_bytes")
    if (isinstance(used, int) and not isinstance(used, bool)
            and isinstance(total, int) and not isinstance(total, bool) and total > 0):
        return (used / total) * 100.0
    return None


def _format_spool_telemetry(h: dict) -> tuple[list[str], float | None, int | None]:
    """Return (formatted_tokens, disk_pct, compaction_pending) from authenticated nano-spool /health."""
    parts: list[str] = []
    disk_pct = _extract_spool_disk_pct(h)
    if disk_pct is not None:
        parts.append(f"disk={disk_pct:.1f}%")
    seg_total = h.get("active_segments_total")
    l0 = h.get("l0_segments")
    l1 = h.get("l1_segments")
    l2 = h.get("l2_segments")
    if isinstance(seg_total, int) and not isinstance(seg_total, bool):
        if all(isinstance(x, int) and not isinstance(x, bool) for x in (l0, l1, l2)):
            parts.append(f"segments={seg_total}(L0={l0},L1={l1},L2={l2})")
        else:
            parts.append(f"segments={seg_total}")
    elif any(isinstance(x, int) and not isinstance(x, bool) for x in (l0, l1, l2)):
        seg_bits = [f"{k}={v}" for k, v in (("L0", l0), ("L1", l1), ("L2", l2))
                    if isinstance(v, int) and not isinstance(v, bool)]
        parts.append("segments(" + ",".join(seg_bits) + ")")
    comp_pending = h.get("compaction_pending_segments")
    if isinstance(comp_pending, int) and not isinstance(comp_pending, bool):
        parts.append(f"compaction_pending={comp_pending}")
    else:
        comp_pending = None
    return parts, disk_pct, comp_pending


def judge_nanostore_ingest(label: str, health_status: int | None, health_body: str,
                           ready_status: int | None, ready_body: str,
                           compaction_warn_cap: int = DEFAULT_COMPACTION_BACKLOG_WARN) -> tuple[bool | None, str]:
    """Judge nano-ingest :18080/health + /readyz (with authenticated headroom/segment telemetry)."""
    h = _parse_json_dict(health_body) or {}
    r = _parse_json_dict(ready_body) or {}
    telem_parts, disk_pct, comp_pending = _format_spool_telemetry(h)
    if health_status != 200:
        err = " ".join(health_body.split())[:160]
        extra = (" " + " ".join(telem_parts)) if telem_parts else ""
        return False, f"{label} /health -> {health_status if health_status is not None else err}{extra}"
    if ready_status != 200:
        err = " ".join(ready_body.split())[:160]
        extra = (" " + " ".join(telem_parts)) if telem_parts else ""
        return False, f"{label} /health=200 but /readyz -> {ready_status if ready_status is not None else err}{extra}"
    status = str(h.get("status") or r.get("status") or "ok").lower()
    ready = r.get("ready", h.get("ready", True))
    emergency = bool(h.get("disk_emergency_paused") or r.get("disk_emergency_paused"))
    wal_cap = bool(h.get("wal_cap_exceeded") or r.get("wal_cap_exceeded"))
    backpressure = bool(h.get("disk_backpressured") or r.get("disk_backpressured"))
    paused = bool(h.get("ingestion_paused") or r.get("ingestion_paused"))
    parts = [f"{label} status={status}", f"ready={str(bool(ready)).lower()}"]
    if isinstance(h.get("parsers_loaded"), int) and not isinstance(h.get("parsers_loaded"), bool):
        parts.append(f"parsers={h['parsers_loaded']}")
    parts.extend(telem_parts)
    parts.append(f"backpressure={str(backpressure).lower()}")
    parts.append(f"emergency={str(emergency).lower()}")
    if wal_cap:
        parts.append("wal_cap_exceeded=true")
    if paused:
        parts.append("ingestion_paused=true")
    disk_crit = disk_pct is not None and disk_pct >= DISK_USAGE_FAIL_PCT
    disk_warn = disk_pct is not None and disk_pct >= DISK_USAGE_WARN_PCT
    comp_warn = comp_pending is not None and comp_pending >= compaction_warn_cap
    if status in ("error", "unhealthy", "degraded", "fail") or ready is False or emergency or wal_cap or disk_crit:
        return False, " ".join(parts)
    if backpressure or paused:
        return None, " ".join(parts) + " -> ingest pressure/paused"
    if disk_warn or comp_warn:
        reasons = []
        if disk_warn:
            reasons.append(f"disk>={DISK_USAGE_WARN_PCT:.0f}%")
        if comp_warn:
            reasons.append(f"compaction_pending>={compaction_warn_cap}")
        return None, " ".join(parts) + " -> " + ", ".join(reasons)
    return True, " ".join(parts)


def resolve_jobs_ports(service: str, container: str, env: dict, run=docker) -> list[int]:
    """Determine candidate JOBS_PORT values from container env, host .env, and service defaults."""
    ports: list[int] = []

    def add(raw: str | int | None) -> None:
        if isinstance(raw, int):
            p = raw
        elif isinstance(raw, str) and raw.strip().isdigit():
            p = int(raw.strip())
        else:
            return
        if 1 <= p <= 65535 and p not in ports:
            ports.append(p)

    code, out = run(["inspect", "--format", "{{range .Config.Env}}{{println .}}{{end}}", container], timeout=10)
    if code == 0 and out:
        for line in out.splitlines():
            if line.startswith("JOBS_PORT="):
                add(line.split("=", 1)[1])
                break
    add(env.get("JOBS_PORT"))
    add(os.environ.get("JOBS_PORT"))
    if service == "nano-jobs":
        add(3003)
        add(3001)
    else:
        add(3001)
        add(3003)
    return ports


def judge_nanostore_search(label: str, health_status: int | None, health_body: str,
                           ready_status: int | None, ready_body: str) -> tuple[bool | None, str]:
    """Judge nanosiem-search / nanosiem-agentlane /health + /ready."""
    if health_status != 200:
        err = " ".join(health_body.split())[:160]
        return False, f"{label} /health -> {health_status if health_status is not None else err}"
    if ready_status != 200:
        err = " ".join(ready_body.split())[:160]
        return False, f"{label} /health=200 but /ready -> {ready_status if ready_status is not None else err}"
    h = _parse_json_dict(health_body) or {}
    r = _parse_json_dict(ready_body) or {}
    status = str(h.get("status") or "ok").lower()
    ready = r.get("ready", True)
    ocsf = h.get("nano_ocsf") if isinstance(h.get("nano_ocsf"), dict) else (
        r.get("nano_ocsf") if isinstance(r.get("nano_ocsf"), dict) else {}
    )
    parts = [f"{label} status={status}", f"ready={str(bool(ready)).lower()}"]
    pressure = ""
    if ocsf:
        if isinstance(ocsf.get("segments"), int):
            parts.append(f"segments={ocsf['segments']}")
        if isinstance(ocsf.get("total_rows"), int):
            parts.append(f"rows={ocsf['total_rows']}")
        if ocsf.get("pressure"):
            pressure = str(ocsf["pressure"]).lower()
            parts.append(f"pressure={pressure}")
    if status in ("error", "unhealthy", "fail") or ready is False or pressure in ("emergency", "critical"):
        return False, " ".join(parts)
    if pressure in ("high", "backpressure", "warning"):
        return None, " ".join(parts)
    return True, " ".join(parts)


def judge_simple_http_health(label: str, status: int | None, body: str) -> tuple[bool, str]:
    """Judge simple /health endpoints (nanosiem-api, nanosiem-jobs)."""
    if status != 200:
        err = " ".join(body.split())[:160]
        return False, f"{label} /health -> {status if status is not None else err}"
    doc = _parse_json_dict(body)
    if doc is not None:
        st = str(doc.get("status") or "ok").lower()
        ok = st not in ("error", "unhealthy", "fail", "down")
        return ok, f"{label} /health -> 200 status={st}"
    text = " ".join(body.split())[:60] or "ok"
    return True, f"{label} /health -> 200 ({text})"


def judge_nanostore_compactor(label: str, status: int | None, body: str) -> tuple[bool, str]:
    """Judge nano-compactor /health (serves /health and /metrics only; no /readyz)."""
    if status != 200:
        err = " ".join(body.split())[:160]
        return False, f"{label} /health -> {status if status is not None else err}"
    doc = _parse_json_dict(body)
    if doc is not None:
        st = str(doc.get("status") or "ok").lower()
        ok = st not in ("error", "unhealthy", "degraded", "fail", "down")
        parts = [f"{label} /health -> 200 status={st}"]
        if isinstance(doc.get("is_leader"), bool):
            parts.append(f"leader={str(doc['is_leader']).lower()}")
        if isinstance(doc.get("fencing_epoch"), int):
            parts.append(f"epoch={doc['fencing_epoch']}")
        return ok, " ".join(parts)
    return judge_simple_http_health(label, status, body)


def check_nanostore_postgres(role: dict, env: dict, *, no_docker: bool,
                             postgres_addr: str | None, running: list[tuple[str, str]],
                             run=docker, tcp_probe=tcp_reachable, project: str = "") -> None:
    if not no_docker:
        pg_ha = find_service_containers(("postgres-ha",), run=run, running=running, project=project)
        if pg_ha:
            postgres_ha(role, run)
            return
        pgs = find_service_containers(POSTGRES_SERVICES, run=run, running=running, project=project)
        if pgs:
            _, name = pgs[0]
            code, out = run(["exec", name, "sh", "-c",
                             'pg_isready -q -U "${POSTGRES_USER:-nanosiem}" -d "${POSTGRES_DB:-nanosiem}" || pg_isready -q'],
                            timeout=10)
            row("postgres", code == 0,
                f"{name} pg_isready ok" if code == 0 else f"{name} pg_isready failed: {' '.join(out.split())[:140]}")
            return
    explicit = postgres_addr or os.environ.get("DATABASE_URL") or env.get("DATABASE_URL")
    if not explicit and (os.environ.get("POSTGRES_HOST") or env.get("POSTGRES_HOST")):
        h = os.environ.get("POSTGRES_HOST") or env.get("POSTGRES_HOST") or "127.0.0.1"
        p = os.environ.get("POSTGRES_PORT") or env.get("POSTGRES_PORT") or "5432"
        explicit = f"{h}:{p}"
    target = parse_host_port(explicit or "127.0.0.1:5432", 5432)
    if not target:
        row("postgres", False, "invalid postgres address configuration")
        return
    ok, detail = tcp_probe(target[0], target[1])
    if ok:
        row("postgres", True, detail)
    elif no_docker and not explicit:
        row("postgres", None, f"{detail} (pass --postgres-addr or set DATABASE_URL if running on a custom port)")
    else:
        row("postgres", False, f"no running postgres container and {detail}" if not no_docker else detail)


def check_nanostore_valkey(env: dict, *, no_docker: bool,
                           redis_addr: str | None, running: list[tuple[str, str]],
                           run=docker, tcp_probe=tcp_reachable, project: str = "") -> None:
    if not no_docker:
        vks = find_service_containers(VALKEY_SERVICES, run=run, running=running, project=project)
        if vks:
            svc, name = vks[0]
            if svc == "valkey-ha":
                cmd = ["exec", name, "valkey-cli", "--tls", "--insecure",
                       "--cert", "/etc/nano/tls/server.crt", "--key", "/etc/nano/tls/server.key",
                       "-p", "6379", "ping"]
            else:
                cmd = ["exec", name, "sh", "-c",
                       'export REDISCLI_AUTH="${REDIS_PASSWORD:-${VALKEY_PASSWORD:-}}"; '
                       'if command -v valkey-cli >/dev/null 2>&1; then valkey-cli ping 2>&1; '
                       'elif command -v redis-cli >/dev/null 2>&1; then redis-cli ping 2>&1; '
                       'else echo "neither valkey-cli nor redis-cli available"; exit 127; fi']
            code, out = run(cmd, timeout=10)
            reply = " ".join(out.split())
            alive = "PONG" in reply or "NOAUTH" in reply
            row("valkey", alive,
                f"{name} ({svc}) -> PONG" if "PONG" in reply else (
                    f"{name} ({svc}) responding (auth required)" if "NOAUTH" in reply
                    else f"{name} ({svc}) ping failed (exit {code}): {reply[:140]}"))
            return
    explicit = (redis_addr or os.environ.get("REDIS_URL") or env.get("REDIS_URL")
                or os.environ.get("VALKEY_URL") or env.get("VALKEY_URL"))
    if not explicit and (os.environ.get("REDIS_HOST") or env.get("REDIS_HOST")):
        h = os.environ.get("REDIS_HOST") or env.get("REDIS_HOST") or "127.0.0.1"
        p = os.environ.get("REDIS_PORT") or env.get("REDIS_PORT") or "6379"
        explicit = f"{h}:{p}"
    target = parse_host_port(explicit or "127.0.0.1:6379", 6379)
    if not target:
        row("valkey", False, "invalid valkey/redis address configuration")
        return
    ok, detail = tcp_probe(target[0], target[1])
    if ok:
        row("valkey", True, detail)
    elif no_docker and not explicit:
        row("valkey", None, f"{detail} (pass --redis-addr or set REDIS_URL if running on a custom port)")
    else:
        row("valkey", False, f"no running valkey/redis container and {detail}" if not no_docker else detail)


def check_nanostore(role: dict, env: dict, roles: set[str], *,
                    no_docker: bool = False,
                    endpoints: dict | None = None,
                    postgres_addr: str | None = None,
                    redis_addr: str | None = None,
                    run=docker,
                    http_get=url_http_get,
                    tcp_probe=tcp_reachable) -> None:
    """Run all nano/spool (nanostore) health checks without requiring ClickHouse/Keeper/Vector."""
    eps = endpoints or {}
    role_split = bool(roles)
    project = _compose_project(role, env)
    internal_token = _resolve_internal_control_token(role, env)
    compaction_warn_cap = _compaction_backlog_warn_cap(env)
    inplace = _is_inplace_nanostore(role, env)
    running: list[tuple[str, str]] = []
    engine_up = False
    if not no_docker:
        engine_up = docker_engine(run)
        data_disk(run)
        if engine_up:
            running = list_running_services(run, project=project)
            # Only check HAProxy gateways that actually exist on this host (never requires clickhouse-proxy).
            gw_running = [svc for svc in GATEWAYS if find_service_containers((svc,), run=run, running=running, project=project)]
            if gw_running:
                gateways(role, run)
            if find_service_containers(("app-internal-edge",), run=run, running=running, project=project):
                internal_edge(role, role.get("NANO_PRIVATE_TLS") == "true", run)
            # On in-place nanostore hosts, nanostore-edge forwards 8080/8088/4318 in vector-netns.
            edges = find_service_containers(("nanostore-edge",), run=run, running=running, project=project)
            if edges:
                _, edge_name = edges[0]
                code, out = run(
                    ["inspect", "--format",
                     "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
                     edge_name],
                    timeout=10,
                )
                if code == 0 and out.strip():
                    st_parts = out.strip().split()
                    st_state = st_parts[0].lower()
                    st_health = st_parts[1].lower() if len(st_parts) > 1 else "none"
                    if st_state != "running" or st_health == "unhealthy":
                        row("nanostore-edge", False, f"{edge_name} state={st_state} health={st_health}")
                    elif st_health == "starting":
                        row("nanostore-edge", None, f"{edge_name} state={st_state} health=starting")
                    else:
                        suffix = f" health={st_health}" if st_health not in ("none", "") else ""
                        row("nanostore-edge", True, f"{edge_name} state={st_state}{suffix}")
                else:
                    row("nanostore-edge", True, f"{edge_name} running")
            elif inplace:
                row("nanostore-edge", False,
                    "in-place nanostore host but no running nanostore-edge container "
                    "(ingest ports 8080/8088/4318 unavailable)")

    def want(role_names: tuple[str, ...], explicit_key: str = "") -> bool:
        if explicit_key and eps.get(explicit_key):
            return True
        if not role_split:
            return True
        return bool(roles.intersection(role_names))

    # 1. Postgres & Valkey/Redis
    if want(("postgres",)):
        check_nanostore_postgres(role, env, no_docker=no_docker or not engine_up,
                                 postgres_addr=postgres_addr, running=running, run=run,
                                 tcp_probe=tcp_probe, project=project)
    if want(("postgres", "valkey", "redis")):
        check_nanostore_valkey(env, no_docker=no_docker or not engine_up,
                               redis_addr=redis_addr, running=running, run=run,
                               tcp_probe=tcp_probe, project=project)

    # 2. nano-ingest (:18080/health & /readyz)
    ingest_health_docs: list[dict] = []
    if want(("ingest", "nanostore"), "ingest_url"):
        ingest_url = eps.get("ingest_url") or (
            os.environ.get("NANO_OCSF_INGEST_URL") or env.get("NANO_OCSF_INGEST_URL") if no_docker else ""
        )
        if eps.get("ingest_url"):
            urls = [u.strip() for u in eps["ingest_url"].split(",") if u.strip()]
            for idx, url in enumerate(urls, 1):
                h_st, h_body = _http_get_maybe_auth(http_get, url, "/health", internal_token)
                r_st, r_body = http_get(url, "/readyz")
                parsed_h = _parse_json_dict(h_body)
                if parsed_h is not None:
                    ingest_health_docs.append(parsed_h)
                ok, detail = judge_nanostore_ingest(
                    sanitize_url_display(url), h_st, h_body, r_st, r_body,
                    compaction_warn_cap=compaction_warn_cap,
                )
                check_name = "nano-ingest" if len(urls) == 1 else f"ingest:{idx}"
                row(check_name, ok, detail)
        elif not no_docker and engine_up:
            ingests = find_service_containers(
                NANOSTORE_INGEST_SERVICES, run=run,
                prefixes=("nano-ocsf-ingest", "nano-ingest", "nanosiem-ingest"),
                running=running, project=project,
            )
            if not ingests:
                row("nano-ingest", False, "no running nano-ingest container found")
            else:
                for svc, name in ingests:
                    h_st, h_body = container_http_get(
                        name, 18080, "/health", use_internal_tls=True,
                        use_internal_auth=True, auth_token=internal_token, run=run,
                    )
                    r_st, r_body = container_http_get(name, 18080, "/readyz", use_internal_tls=True, run=run)
                    parsed_h = _parse_json_dict(h_body)
                    if parsed_h is not None:
                        ingest_health_docs.append(parsed_h)
                    ok, detail = judge_nanostore_ingest(
                        name, h_st, h_body, r_st, r_body,
                        compaction_warn_cap=compaction_warn_cap,
                    )
                    check_name = "nano-ingest" if len(ingests) == 1 else f"ingest:{svc}"[:14]
                    row(check_name, ok, detail)
        else:
            target_url = ingest_url or "http://127.0.0.1:18080"
            h_st, h_body = _http_get_maybe_auth(http_get, target_url, "/health", internal_token)
            r_st, r_body = http_get(target_url, "/readyz")
            parsed_h = _parse_json_dict(h_body)
            if parsed_h is not None:
                ingest_health_docs.append(parsed_h)
            ok, detail = judge_nanostore_ingest(
                sanitize_url_display(target_url), h_st, h_body, r_st, r_body,
                compaction_warn_cap=compaction_warn_cap,
            )
            row("nano-ingest", ok, detail)

    # 3. nanosiem-search (:3002/health & /ready)
    if want(("app", "search"), "search_url"):
        if eps.get("search_url"):
            h_st, h_body = http_get(eps["search_url"], "/health")
            r_st, r_body = http_get(eps["search_url"], "/ready")
            ok, detail = judge_nanostore_search(sanitize_url_display(eps["search_url"]), h_st, h_body, r_st, r_body)
            row("nanosiem-search", ok, detail)
        elif not no_docker and engine_up:
            searches = find_service_containers(NANOSTORE_SEARCH_SERVICES, run=run, running=running, project=project)
            if not searches:
                row("nanosiem-search", False, "no running nanosiem-search container found")
            else:
                _, name = searches[0]
                h_st, h_body = container_http_get(name, 3002, "/health", run=run)
                r_st, r_body = container_http_get(name, 3002, "/ready", run=run)
                ok, detail = judge_nanostore_search(name, h_st, h_body, r_st, r_body)
                row("nanosiem-search", ok, detail)
        else:
            target_url = "http://127.0.0.1:3002"
            h_st, h_body = http_get(target_url, "/health")
            r_st, r_body = http_get(target_url, "/ready")
            ok, detail = judge_nanostore_search(sanitize_url_display(target_url), h_st, h_body, r_st, r_body)
            row("nanosiem-search", ok, detail)

    # 4. nanosiem-api (:3000/health)
    if want(("app",), "api_url"):
        if eps.get("api_url"):
            st, body = http_get(eps["api_url"], "/health")
            ok, detail = judge_simple_http_health(sanitize_url_display(eps["api_url"]), st, body)
            row("nanosiem-api", ok, detail)
        elif not no_docker and engine_up:
            apis = find_service_containers(NANOSTORE_API_SERVICES, run=run, running=running, project=project)
            if not apis:
                row("nanosiem-api", False, "no running nanosiem-api container found")
            else:
                _, name = apis[0]
                st, body = container_http_get(name, 3000, "/health", run=run)
                ok, detail = judge_simple_http_health(name, st, body)
                row("nanosiem-api", ok, detail)
        else:
            target_url = "http://127.0.0.1:3000"
            st, body = http_get(target_url, "/health")
            ok, detail = judge_simple_http_health(sanitize_url_display(target_url), st, body)
            row("nanosiem-api", ok, detail)

    # 5. nanosiem-jobs (JOBS_PORT: 3003 on in-place nano-jobs, 3001 on greenfield nanosiem-jobs)
    if want(("app",), "jobs_url"):
        if eps.get("jobs_url"):
            st, body = http_get(eps["jobs_url"], "/health")
            ok, detail = judge_simple_http_health(sanitize_url_display(eps["jobs_url"]), st, body)
            row("nanosiem-jobs", ok, detail)
        elif not no_docker and engine_up:
            jobs = find_service_containers(NANOSTORE_JOBS_SERVICES, run=run, running=running, project=project)
            if not jobs:
                row("nanosiem-jobs", False, "no running nanosiem-jobs container found")
            else:
                svc, name = jobs[0]
                st, body = None, ""
                for jobs_port in resolve_jobs_ports(svc, name, env, run=run):
                    st, body = container_http_get(name, jobs_port, "/health", run=run)
                    if st is not None:
                        break
                ok, detail = judge_simple_http_health(name, st, body)
                row("nanosiem-jobs", ok, detail)
        else:
            raw_port = (env.get("JOBS_PORT") or os.environ.get("JOBS_PORT") or "").strip()
            candidate_ports: list[int] = []
            if raw_port.isdigit() and 1 <= int(raw_port) <= 65535:
                candidate_ports.append(int(raw_port))
            for fallback_p in ((3003, 3001) if inplace else (3001, 3003)):
                if fallback_p not in candidate_ports:
                    candidate_ports.append(fallback_p)
            st, body = None, ""
            chosen_url = f"http://127.0.0.1:{candidate_ports[0]}"
            for jobs_port in candidate_ports:
                chosen_url = f"http://127.0.0.1:{jobs_port}"
                st, body = http_get(chosen_url, "/health")
                if st is not None:
                    break
            ok, detail = judge_simple_http_health(sanitize_url_display(chosen_url), st, body)
            row("nanosiem-jobs", ok, detail)

    # 6. Optional nano-compactor (/health only; port 8080 in Compose, fallback 8081/18081/18080; embedded in single-VM)
    compactors = find_service_containers(NANOSTORE_COMPACTOR_SERVICES, run=run, running=running, project=project) if (not no_docker and engine_up) else []
    if eps.get("compactor_url"):
        h_st, h_body = http_get(eps["compactor_url"], "/health")
        ok, detail = judge_nanostore_compactor(sanitize_url_display(eps["compactor_url"]), h_st, h_body)
        row("nano-compactor", ok, detail)
    elif compactors:
        _, name = compactors[0]
        h_st, h_body = None, ""
        for comp_port in (8080, 8081, 18081, 18080):
            h_st, h_body = container_http_get(name, comp_port, "/health", use_internal_tls=True, run=run)
            if h_st is not None:
                break
        ok, detail = judge_nanostore_compactor(name, h_st, h_body)
        row("nano-compactor", ok, detail)
    elif "compactor" in roles:
        row("nano-compactor", False, "compactor role configured but no running nano-compactor container found")
    elif not role_split:
        telem_docs = [
            d for d in ingest_health_docs
            if any(isinstance(d.get(k), int) and not isinstance(d.get(k), bool)
                   for k in ("compaction_pending_segments", "active_segments_total", "l0_segments", "l1_segments", "l2_segments"))
        ]
        if telem_docs:
            def _pending_key(doc: dict) -> int:
                val = doc.get("compaction_pending_segments")
                return val if isinstance(val, int) and not isinstance(val, bool) else -1

            worst_doc = max(telem_docs, key=_pending_key)
            max_pending_val = _pending_key(worst_doc)
            max_pending = max_pending_val if max_pending_val >= 0 else None
            telem_bits, _, _ = _format_spool_telemetry(worst_doc)
            comp_bits = [b for b in telem_bits if not b.startswith("disk=")]
            summary = ", ".join(comp_bits) if comp_bits else "telemetry reported"
            if max_pending is not None and max_pending >= compaction_warn_cap:
                row("nano-compactor", None,
                    f"embedded in single-vm ingest ({summary}) -> compaction backlog >= {compaction_warn_cap}")
            else:
                row("nano-compactor", True, f"embedded in single-vm ingest ({summary})")
        else:
            row("nano-compactor", True, "embedded in single-vm ingest (dedicated compactor not configured)")

    # 7. Optional nanosiem-agentlane (:3003/health & /ready)
    agentlanes = find_service_containers(NANOSTORE_AGENTLANE_SERVICES, run=run, running=running, project=project) if (not no_docker and engine_up) else []
    if eps.get("agentlane_url"):
        h_st, h_body = http_get(eps["agentlane_url"], "/health")
        r_st, r_body = http_get(eps["agentlane_url"], "/ready")
        ok, detail = judge_nanostore_search(sanitize_url_display(eps["agentlane_url"]), h_st, h_body, r_st, r_body)
        row("agentlane", ok, detail)
    elif agentlanes:
        _, name = agentlanes[0]
        h_st, h_body = container_http_get(name, 3003, "/health", run=run)
        r_st, r_body = container_http_get(name, 3003, "/ready", run=run)
        ok, detail = judge_nanostore_search(name, h_st, h_body, r_st, r_body)
        row("agentlane", ok, detail)
    elif "agentlane" in roles:
        row("agentlane", False, "agentlane role configured but no running nanosiem-agentlane container found")


def main(argv: list[str] | None = None, run=None, http_get=url_http_get, tcp_probe=tcp_reachable) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--install-dir", default="~/nano")
    ap.add_argument("--engine", default="auto", choices=["auto", "clickhouse", "nanostore", "spool"],
                    help="Storage engine (default: auto-detect from .env / containers / URL flags)")
    ap.add_argument("--no-docker", action="store_true",
                    help="Probe nano/spool HTTP/TCP endpoints directly without requiring Docker")
    ap.add_argument("--ingest-url", help="Override nano-ingest HTTP base URL (e.g. http://127.0.0.1:18080)")
    ap.add_argument("--search-url", help="Override nanosiem-search HTTP base URL (e.g. http://127.0.0.1:3002)")
    ap.add_argument("--api-url", help="Override nanosiem-api HTTP base URL (e.g. http://127.0.0.1:3000)")
    ap.add_argument("--jobs-url", help="Override nanosiem-jobs HTTP base URL (e.g. http://127.0.0.1:3001)")
    ap.add_argument("--compactor-url", help="Override dedicated nano-compactor HTTP base URL")
    ap.add_argument("--agentlane-url", help="Override dedicated nanosiem-agentlane HTTP base URL")
    ap.add_argument("--postgres-addr", help="Override Postgres host:port or URL for --no-docker TCP check")
    ap.add_argument("--redis-addr", help="Override Valkey/Redis host:port or URL for --no-docker TCP check")
    a = ap.parse_args(argv)
    run = run or docker
    d = os.path.expanduser(a.install_dir)
    role_path = os.path.join(d, ".nano-role.env")
    role = read_env_optional(role_path)
    env = read_env_optional(os.path.join(d, ".env"))
    endpoints = {
        "ingest_url": a.ingest_url,
        "search_url": a.search_url,
        "api_url": a.api_url,
        "jobs_url": a.jobs_url,
        "compactor_url": a.compactor_url,
        "agentlane_url": a.agentlane_url,
    }
    url_mode = a.no_docker or any(endpoints.values())
    engine = detect_storage_engine(a.engine, role, env, url_mode=url_mode,
                                   running=[] if a.no_docker else None, run=run)

    if engine == "nanostore":
        roles = {r.strip() for r in role.get("NANO_ROLE_PROFILES", "").split(",") if r.strip()}
        host_label = role.get("NANO_HOST_NAME") or socket.gethostname()
        mode = "local" if a.no_docker else ("role-split" if roles else "compose")
        print(f"HOST {host_label} engine=nanostore mode={mode} roles={','.join(sorted(roles)) or 'all'}")
        check_nanostore(role, env, roles, no_docker=a.no_docker, endpoints=endpoints,
                        postgres_addr=a.postgres_addr, redis_addr=a.redis_addr,
                        run=run, http_get=http_get, tcp_probe=tcp_probe)
        verdict = "FAIL" if FAILS else ("INCONCLUSIVE" if INCONCLUSIVE else "PASS")
        print(f"CLUSTER-HEALTH {verdict} failed={len(FAILS)} inconclusive={len(INCONCLUSIVE)}")
        return 1 if FAILS else (3 if INCONCLUSIVE else 0)

    if not os.path.isfile(role_path):
        print(f"{role_path} not found: not a role-split host (single node: use smoke-test.py)", file=sys.stderr)
        return 2
    roles = set(role.get("NANO_ROLE_PROFILES", "").split(","))
    tls = role.get("NANO_PRIVATE_TLS") == "true"
    print(f"HOST {role.get('NANO_HOST_NAME')} roles={','.join(sorted(roles))} private_tls={tls}")
    engine_up = docker_engine(run)
    data_disk(run)
    if "keeper" in roles:
        keeper(role, tls)
    if "clickhouse" in roles:
        clickhouse(role, env, tls)
    if engine_up:
        gateways(role, run)
        if "app" in roles:
            internal_edge(role, tls, run)
        if "ingest" in roles:
            ingest_edge(run)
        if "postgres" in roles:
            postgres_ha(role, run)
    verdict = "FAIL" if FAILS else ("INCONCLUSIVE" if INCONCLUSIVE else "PASS")
    print(f"CLUSTER-HEALTH {verdict} failed={len(FAILS)} inconclusive={len(INCONCLUSIVE)}")
    return 1 if FAILS else (3 if INCONCLUSIVE else 0)


if __name__ == "__main__":
    sys.exit(main())
