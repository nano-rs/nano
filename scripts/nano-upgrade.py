#!/usr/bin/env python3
"""Safe, journaled compose upgrade orchestration for nano (NAN-5000)."""

from __future__ import annotations

import argparse
import atexit
import concurrent.futures
import contextlib
import dataclasses
import datetime as dt
import decimal
import errno
import fcntl
import fnmatch
import hashlib
import importlib.util
import io
import ipaddress
import json
import os
import pathlib
import platform
import re
try:
    import resource
except ImportError:  # pragma: no cover - non-POSIX fallback
    resource = None  # type: ignore[assignment]
import secrets
import selectors
import shlex
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from typing import Any, Callable, Iterable, Sequence


SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
DEFAULT_INSTALL_DIR = SCRIPT_DIR.parent
SEMVER_RE = re.compile(r"^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-rc\.([1-9][0-9]*))?$")
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")
COMPOSE_PROJECT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,199}$")
SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
ROLES = {"keeper", "clickhouse", "postgres", "ingest", "app", "monitoring"}
# NAN-5250: RAM the optional monitoring role (Prometheus, Grafana, exporters)
# needs when a release manifest predates it. Matches the Compose limits and
# resource-sizing.sh's NANO_MONITORING_RESERVE_MIB default.
MONITORING_ROLE_MIN_BYTES = 1024 * 1024 * 1024

_LEGACY_SPEC = importlib.util.spec_from_file_location(
    "nano_legacy_layout", SCRIPT_DIR / "lib/nano_legacy_layout.py"
)
if _LEGACY_SPEC is None or _LEGACY_SPEC.loader is None:
    raise RuntimeError("cannot load the legacy layout resolver")
nano_legacy_layout = importlib.util.module_from_spec(_LEGACY_SPEC)
sys.modules[_LEGACY_SPEC.name] = nano_legacy_layout
_LEGACY_SPEC.loader.exec_module(nano_legacy_layout)
_LEGACY_BRIDGE_SPEC = importlib.util.spec_from_file_location(
    "nano_legacy_bridge", SCRIPT_DIR / "lib/nano_legacy_bridge.py"
)
if _LEGACY_BRIDGE_SPEC is None or _LEGACY_BRIDGE_SPEC.loader is None:
    raise RuntimeError("cannot load the legacy bridge policy")
nano_legacy_bridge = importlib.util.module_from_spec(_LEGACY_BRIDGE_SPEC)
sys.modules[_LEGACY_BRIDGE_SPEC.name] = nano_legacy_bridge
_LEGACY_BRIDGE_SPEC.loader.exec_module(nano_legacy_bridge)
_STALE_MOUNTS_SPEC = importlib.util.spec_from_file_location(
    "compose_stale_mounts", SCRIPT_DIR / "lib/compose_stale_mounts.py"
)
if _STALE_MOUNTS_SPEC is None or _STALE_MOUNTS_SPEC.loader is None:
    raise RuntimeError("cannot load the stale bind-mount check")
compose_stale_mounts = importlib.util.module_from_spec(_STALE_MOUNTS_SPEC)
sys.modules[_STALE_MOUNTS_SPEC.name] = compose_stale_mounts
_STALE_MOUNTS_SPEC.loader.exec_module(compose_stale_mounts)
ROLE_DEPENDENCIES: dict[str, tuple[str, ...]] = {
    "keeper": (),
    "clickhouse": ("keeper",),
    "postgres": (),
    "migration": ("clickhouse", "postgres"),
    "app": ("migration",),
    "ingest": ("app",),
    # NAN-5250: metrics only; rolled last so it watches the upgrade.
    "monitoring": ("ingest",),
}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Report a redirect instead of following it (a POST must not be replayed)."""

    def redirect_request(self, *args, **kwargs):  # noqa: ANN002, ANN003
        return None


def _embedded_lab_key_ids() -> tuple[str, ...]:
    """Read the build-embedded TEST roots; runtime flags cannot create one."""
    path = SCRIPT_DIR / "lib/nano_bundle.py"
    spec = importlib.util.spec_from_file_location("_nano_upgrade_bundle", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load release verifier: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return tuple(root.key_id for root in module.EMBEDDED_LAB_ROOTS)


EMBEDDED_LAB_KEY_IDS = _embedded_lab_key_ids()


def dependency_order(dependencies: dict[str, tuple[str, ...]]) -> tuple[str, ...]:
    unknown = {
        dependency
        for required in dependencies.values()
        for dependency in required
        if dependency not in dependencies
    }
    if unknown:
        raise RuntimeError(f"role dependency graph names unknown roles: {sorted(unknown)}")
    pending = dict(dependencies)
    ordered: list[str] = []
    while pending:
        ready = next((
            role for role, required in pending.items()
            if all(dependency in ordered for dependency in required)
        ), None)
        if ready is None:
            raise RuntimeError("role dependency graph contains a cycle")
        ordered.append(ready)
        del pending[ready]
    return tuple(ordered)


ROLE_ORDER = dependency_order(ROLE_DEPENDENCIES)
APP_SERVICES = (
    # NAN-5213: valkey-proxy replaces the local dragonfly on a host of a
    # multi-app-host cluster (the shared Valkey is on the PostgreSQL host).
    "dragonfly", "redis", "valkey-proxy",
    # NAN-5214: host-local HAProxy routers to the Patroni leader (`postgres`)
    # and the Sentinel-elected Valkey master (`dragonfly`).
    "postgres-router", "valkey-router",
    # NAN-5215: the app host's HAProxy to the ingest hosts. NAN-5282: without
    # it here the app rollout never selected it, so a re-rendered
    # haproxy/ingest-proxy.cfg (NAN-5279 F1) never reached the running proxy.
    "ingest-proxy",
    "clickhouse-proxy", "nano-spool", "nano-ocsf-poc",
    "nano-api", "nanosiem-api",
    "nano-jobs", "nanosiem-jobs",
    "connector-runner",
    "nano-search", "nanosiem-search",
    "nano-web", "nanosiem-web",
    "nginx", "lb", "app-internal-edge",
    # NAN-5204: the opt-in automatic-backup service runs the api image; a
    # rollout recreates it only when it is running.
    "nano-backup",
)
INGEST_SERVICES = (
    "app-api-proxy", "vector", "vector-config-consumer", "vector-tap", "ingest-edge", "clickhouse-proxy",
)
APP_EDGE_SERVICES = ("nginx", "lb", "app-internal-edge")
# NAN-6292: first-party app containers recreated on the target release during
# rollout. A healthy newly upgraded app container starts with RestartCount == 0
# and stays running without OOM kills or restarts through the post-verify
# settle window.
FIRST_PARTY_APP_SERVICES = frozenset({
    "nano-api", "nanosiem-api",
    "nano-jobs", "nanosiem-jobs",
    "nano-search", "nanosiem-search",
    "nano-web", "nanosiem-web",
    "connector-runner",
    "nano-spool", "nano-ocsf-poc",
    "nano-backup",
})
API_SERVICE_NAMES = frozenset({"nano-api", "nanosiem-api"})
# NAN-6292: post-verify stability settle window after services report healthy
# (nanosiem-api transiently spiked to ~566 MiB at t+5s in the v2.7.6 rehearsal,
# OOM-looping under a legacy 522M cgroup limit right after passing /health).
POST_VERIFY_SETTLE_SECONDS = 10
POST_VERIFY_POLL_SECONDS = 2
# NAN-5419: a (re)started Vector compiles its whole parser tree before its
# sources listen (about 44 s for five OCSF sources on a 6-vCPU host), so
# "container running" is not "accepting events". The wait for its API health
# is sized like the deploy path's reload-ack window (NAN-5298, #9490 in
# nanosiem-parsers/src/parsers/vector_config/deploy.rs): a 45 s base, stretched
# to the estimated compile cost of the loaded tree at 512 s per MiB, never
# above 180 s. That estimate bounds a Vector whose container is down; one that
# is running and still compiling may take the whole 180 s. Either way the wait
# ends as soon as Vector reports healthy.
VECTOR_READY_BASE_SECONDS = 45
VECTOR_READY_MAX_SECONDS = 180
VECTOR_COMPILE_SECONDS_PER_MIB = 512
# Every directory a Compose Vector is launched with (single host: /etc/vector
# plus the api-delivered dynamic dirs; role-split and dev: the static subdirs).
VECTOR_CONFIG_DIRS = (
    "/etc/vector",
    "/etc/vector/sources/parsers",
    "/etc/vector/sources/configs",
    "/etc/vector/sinks",
    "/etc/vector/dynamic/sources/parsers",
    "/etc/vector/dynamic/sources/configs",
)
# The same probe as the Vector Compose healthcheck (docker-compose.yml and
# deploy/compose/docker-compose.enterprise.yml): the Debian image has no
# curl/wget, so ask the loopback-only API over bash's /dev/tcp. Vector starts
# its API only after the topology (every source) is built.
# The Vector metrics fetch the drain gates share: curl, then wget, then a
# bash /dev/tcp request, whichever the Vector image has.
VECTOR_METRICS_FETCH = r"""
metrics=$(
  if command -v curl >/dev/null 2>&1; then
    curl -fsS http://127.0.0.1:9598/metrics
  elif command -v wget >/dev/null 2>&1; then
    wget -qO- http://127.0.0.1:9598/metrics
  elif command -v bash >/dev/null 2>&1; then
    bash -ec 'exec 3<>/dev/tcp/127.0.0.1/9598
printf "GET /metrics HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n" >&3
cat <&3'
  else
    echo "no HTTP client is available to inspect Vector buffers" >&2
    exit 127
  fi
)"""
# NAN-5488: while this file exists in the ingest-edge container, the edge
# answers new ingest with 503 + Retry-After (nginx.ingest.conf.template). It is
# on a tmpfs, so any restart of the edge container clears it.
INGEST_EDGE_CLOSED_MARKER = "/run/nano-ingest/closed"
# NAN-5488: the Vector source types a closed ingest edge stops (it is their
# only way in on a role-split ingest host), plus Vector's own internal sources.
# Any OTHER source with traffic (Kafka, aws_s3, gcp_pubsub, azure_event_hubs,
# syslog or socket listeners, ...) keeps receiving while the edge is closed,
# so the drain uses the drain-through gate for it.
VECTOR_EDGE_FED_SOURCE_TYPES = frozenset({
    "http_server", "http", "splunk_hec", "opentelemetry", "vector",
    "internal_metrics", "internal_logs", "host_metrics", "static_metrics",
})
INGEST_EDGE_CLOSURE_FILE = ".nano-ingest-edge-closure.json"
# NAN-5566: a single node's closure (nginx marker + Vector's ingest gate).
SINGLE_INGEST_CLOSURE_FILE = ".nano-single-ingest-closure.json"
# NAN-5566: Vector's docker stop timeout, longer than its own 60 s graceful limit.
VECTOR_STOP_TIMEOUT_SECONDS = 120
# NAN-6046: nano-jobs drains running detection rules for up to 30 s on
# SIGTERM, then releases their claims (the compose files' stop_grace_period).
# A Compose recreate stops the OLD container with the OLD definition's
# timeout (Docker's 10 s before 2.0.37; measured on Compose 2.24.4 and
# 2.29.7), which killed the drain and left each running rule claimed: the
# next start marked it "[crash?]". So every planned nano-jobs stop the
# upgrade makes uses at least this timeout.
JOBS_STOP_TIMEOUT_SECONDS = 45
# NAN-5566: what confirms that direct senders to an ungated Vector are paused.
SENDERS_PAUSED_CONFIRMATIONS = (
    "NANO_CONFIRM_SENDERS_PAUSED", "NANO_CONFIRM_UPGRADE", "NANO_CONFIRM_LEGACY_UPGRADE",
)
VECTOR_HEALTH_PROBE = (
    "exec 3<>/dev/tcp/127.0.0.1/8686 && printf 'GET /health HTTP/1.0\\r\\n\\r\\n' >&3 "
    "&& grep -q ' 200 ' <&3"
)
# A smoke failure that means "the route's upstream is not listening yet", not
# a rejected event: curl 7 (connect refused), 52 (empty reply), 56 (reset), or
# an edge 502/503/504 from any of the three HTTP clients in the smoke script.
SMOKE_RETRYABLE_RE = re.compile(
    r"\b(?:502|503|504)\b|connection refused|connection reset|empty reply", re.I,
)
SMOKE_RETRYABLE_CURL_EXITS = frozenset({7, 52, 56})
LEGACY_MANAGED_OTLP_CONFIG_SHA256 = (
    "1a14ffd1d41df60fa7e414593ae430c1bf6e0a3b0ecab0905e322b943b9521a7"
)
# Background app processes can create cross-store work while a recovery set is
# captured. Current API images reject/drain unsafe methods through the shared
# PostgreSQL mutation fence, so only the two background producers are stopped.
# An older API image has no capability marker and is conservatively included in
# this exact set, which also protects upgrades from the pre-fence release.
BACKUP_WRITER_SERVICES = ("nano-api", "nanosiem-api", "nano-jobs", "nanosiem-jobs", "connector-runner")
BACKUP_MUTATION_CAPABILITY = "/usr/local/share/nano/capabilities/backup-mutation-fence-v1"
ROLE_SERVICES: dict[str, tuple[str, ...]] = {
    # NAN-5214: with two postgres hosts the Keeper hosts are the etcd and
    # Sentinel witnesses.
    "keeper": ("keeper", "etcd", "valkey-sentinel"),
    "clickhouse": ("clickhouse",),
    # NAN-5214: the Patroni member, its etcd member and the Sentinel-managed
    # Valkey member/Sentinel replace postgres / valkey / valkey-edge.
    "postgres": (
        "postgres", "postgres-ha", "etcd", "valkey", "valkey-edge", "valkey-ha", "valkey-sentinel",
    ),
    "migration": ("clickhouse-proxy",),
    "ingest": (*INGEST_SERVICES, "nanostore-edge"),
    "app": APP_SERVICES,
    "monitoring": ("prometheus", "alertmanager", "grafana", "redis-exporter"),
}


INGEST_USER_NAME = "nanosiem_ingest"


def allow_list_networks(networks_xml: pathlib.Path) -> dict[str, list[Any]]:
    """Per-user IP networks of a rendered ClickHouse allow-list (NAN-5435)."""
    root = ET.parse(networks_xml).getroot()
    users = root.find("users")
    allowed: dict[str, list[Any]] = {}
    for user in users if users is not None else []:
        networks = user.find("networks")
        entries = []
        for item in networks.findall("ip") if networks is not None else []:
            try:
                entries.append(ipaddress.ip_network((item.text or "").strip(), strict=False))
            except ValueError:
                continue
        allowed[user.tag] = entries
    return allowed


def refused_clients(
    rows: str,
    allowed: dict[str, list[Any]],
    current: dict[str, list[Any]] | None = None,
) -> list[tuple[str, str, str, str]]:
    """`user, address, count, last_seen` TSV rows (system.query_log) of
    clients the upgraded allow-list `allowed` newly refuses (NAN-5435).

    Never flagged (NAN-5474):
      * loopback, and the unspecified address (0.0.0.0 / ::). No network peer
        can connect from the unspecified address: ClickHouse logs it for its
        own work (refreshable materialized views, server-side inserts).
      * addresses the allow-list ClickHouse enforces today (`current`, read
        from system.users) already refuses. Such a row predates that allow-list, typically nano's own
        containers on the Compose network it used before the network pin,
        and the upgrade changes nothing for it: the client is refused today.
        A user missing from `current` (or no `current` at all) counts as
        admitted today, so the check never under-reports.
    """
    refused = []
    for line in rows.splitlines():
        fields = line.split("\t")
        if len(fields) != 4 or fields[0] not in allowed:
            continue
        try:
            address = ipaddress.ip_address(fields[1].strip())
        except ValueError:
            continue
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        if address.is_loopback or address.is_unspecified or _admits(allowed[fields[0]], address):
            continue
        if current is not None and fields[0] in current and not _admits(current[fields[0]], address):
            continue
        refused.append((fields[0], str(address), fields[2], fields[3]))
    return refused


def _admits(networks: list[Any], address: Any) -> bool:
    forms = [address]
    if address.version == 4:
        forms.append(ipaddress.IPv6Address(f"::ffff:{address}"))
    return any(form.version == network.version and form in network
               for form in forms for network in networks)


def _seen_before(last_seen: str, when: dt.datetime | None) -> bool:
    """NAN-5494: a system.query_log max(event_time) ('YYYY-MM-DD HH:MM:SS',
    UTC on nano's ClickHouse) strictly before `when`. Unknown is False."""
    if when is None:
        return False
    try:
        seen = dt.datetime.strptime(last_seen.strip()[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return False
    return seen < when


def _canonical_networks(networks: Iterable[Any]) -> frozenset[Any]:
    """NAN-5494: the non-loopback networks in one form (IPv4 as IPv4-mapped
    IPv6), so a list read from system.users compares equal to the same list
    read from XML. Loopback is left out: system.users reports it as the
    `localhost` host name, not in host_ip, and every nano list carries it."""
    out = set()
    for network in networks:
        if network.version == 4:
            network = ipaddress.ip_network(
                f"::ffff:{network.network_address}/{96 + network.prefixlen}", strict=False,
            )
        if network.network_address.is_loopback or (
            network.network_address.ipv4_mapped is not None and network.network_address.ipv4_mapped.is_loopback
        ):
            continue
        out.add(network)
    return frozenset(out)


def enforced_allow_list(rows: str) -> dict[str, list[Any]]:
    """NAN-5474: `name, host_ip CSV, host_names CSV, pattern count` TSV rows
    of system.users: the per-user IP networks ClickHouse enforces now.

    A user ClickHouse admits by a host name other than localhost or by a
    regexp/LIKE pattern cannot be judged by address, so it is left out (and
    refused_clients then treats it as admitting everyone today)."""
    enforced: dict[str, list[Any]] = {}
    for line in rows.splitlines():
        fields = line.split("\t")
        if len(fields) != 4:
            continue
        name, host_ip, host_names, patterns = fields
        names = {item for item in host_names.split(",") if item}
        if patterns.strip() not in {"", "0"} or names - {"localhost"}:
            continue
        networks = []
        for item in (entry for entry in host_ip.split(",") if entry):
            try:
                networks.append(ipaddress.ip_network(item.strip(), strict=False))
            except ValueError:
                break
        else:
            enforced[name] = networks
    return enforced


def exact_role_services(
    role: str, services: Iterable[str], *, writers_only: bool = False,
) -> list[str]:
    if writers_only:
        if role == "app":
            allowed = BACKUP_WRITER_SERVICES
        elif role == "ingest":
            allowed = INGEST_SERVICES
        else:
            raise UpgradeError(f"cannot select writers for non-writer role {role}")
    else:
        try:
            allowed = ROLE_SERVICES[role]
        except KeyError as error:
            raise UpgradeError(f"unsupported rollout role: {role}") from error
    requested = list(services)
    if len(requested) != len(set(requested)):
        raise UpgradeError(f"duplicate service in exact {role} service set")
    unexpected = sorted(set(requested) - set(allowed))
    if unexpected:
        raise UpgradeError(
            f"invalid service in exact {role} service set: {', '.join(unexpected)}"
        )
    return [service for service in allowed if service in requested]
# Keep in lockstep with scripts/lib/nano_bundle.py: bundle loading and upgrade
# preflight must select the same per-role payloads. Unknown future components
# remain selected everywhere so an older preflight never underestimates space.
BUNDLE_IMAGE_ROLES: dict[str, frozenset[str]] = {
    "api": frozenset({"app", "ingest"}),
    "search": frozenset({"app"}),
    "jobs": frozenset({"app"}),
    "web": frozenset({"app"}),
    "connector-runner": frozenset({"app"}),
    "backup": frozenset({"app"}),
    "agent-worker": frozenset({"app"}),
    "postgres": frozenset({"postgres"}),
    # NAN-5214: PostgreSQL HA (Patroni member, etcd DCS, HAProxy routers).
    "postgres-ha": frozenset({"postgres"}),
    "etcd": frozenset({"postgres", "keeper"}),
    "haproxy": frozenset({"app", "ingest", "clickhouse", "postgres", "keeper"}),
    "clickhouse-server": frozenset({"clickhouse"}),
    "clickhouse-keeper": frozenset({"keeper"}),
    # The shared/HA Valkey and Sentinels live on postgres (and witness Keeper) hosts.
    "valkey": frozenset({"app", "postgres", "keeper"}),
    # Pre-NAN-5082 releases (legacy N-1 locks) still carry Dragonfly.
    "dragonfly": frozenset({"app"}),
    "vector": frozenset({"ingest"}),
    "ocsf": frozenset({"ingest"}),
    "curl": frozenset({"ingest"}),
    "nginx": frozenset({"app", "ingest", "clickhouse", "postgres"}),
    "tenzir": frozenset({"ingest"}),
    # NAN-5250: the optional monitoring role. node-exporter runs on every host
    # of a cluster that has a monitoring host; the rest only on that host.
    "node-exporter": frozenset({"app", "ingest", "clickhouse", "keeper", "postgres", "monitoring"}),
    "prometheus": frozenset({"monitoring"}),
    "grafana": frozenset({"monitoring"}),
    "redis_exporter": frozenset({"monitoring"}),
    "alertmanager": frozenset({"monitoring"}),
    # NAN-5935: Kubernetes-only images (the Helm chart's ClickHouse operator
    # and backup prune). They ride in the bundle for air-gapped registry
    # mirrors; no Compose role runs them, so a role-selected host skips them.
    "clickhouse-operator": frozenset(),
    "rclone": frozenset(),
    # Self-hosted MSSP images (enterprise-only): carried in customer GAR and
    # air-gapped registry mirrors; standard single/multi-node Compose roles skip them.
    "mssp-control-plane": frozenset(),
    "mssp-ingest-edge": frozenset(),
    "mssp-ui": frozenset(),
    "enclave-web": frozenset(),
}
INSTALL_OPERATION_RESERVE_BYTES = 256 * 1024**2
METRICS_EXPOSE_OVERLAY = "docker-compose.metrics-expose.yml"
# NAN-5511: the single-node TLS overlay; its nginx answers on :443 and only
# 301-redirects :80 to https.
TLS_OVERLAY = "docker-compose.tls.yml"
_METRICS_OCTET = r"(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])"
_METRICS_ADDRESS = re.compile(rf"{_METRICS_OCTET}\.{_METRICS_OCTET}\.{_METRICS_OCTET}\.{_METRICS_OCTET}")


def metrics_bind_error(address: str, allow_public: str = "") -> str | None:
    """NAN-5408: why NANO_METRICS_BIND_ADDRESS may not be published on, or None.

    The same rule as scripts/lib/metrics-bind.sh (install.sh, scripts/nano):
    plain dotted-quad IPv4 without leading zeros, never 0/8, and private
    (10/8, 172.16/12, 192.168/16, 100.64/10, 127/8) unless
    NANO_METRICS_ALLOW_PUBLIC is on.
    """
    match = _METRICS_ADDRESS.fullmatch(address)
    if match is None:
        return f"{address!r} is not a plain IPv4 address (four decimal numbers 0-255, no leading zeros)"
    a, b = int(match.group(1)), int(match.group(2))
    if a == 0:
        return f"{address!r} is not a host address (0.0.0.0 would publish on every interface)"
    if a in (10, 127) or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or (a == 100 and 64 <= b <= 127):
        return None
    if allow_public.strip().lower() in {"1", "true", "yes", "on"}:
        return None
    return (
        f"{address!r} is a public address; use the host's private address, or set "
        "NANO_METRICS_ALLOW_PUBLIC=1 if a network firewall already limits the metrics ports"
    )
DOCKER_OPERATION_RESERVE_BYTES = 1024**3
ENRICHMENT_CONTROL_TREE_GUIDE = "docs/administration/upgrade-v2.md"


def check_enrichment_control_tree(install_dir: pathlib.Path) -> str:
    """Refuse a binary-only upgrade that lacks the v2 enrichment endpoint."""
    listener = install_dir / "config/vector/04-enrichment-source.toml"
    routes = (
        install_dir / "config/nginx/nginx.opensource.conf",
        install_dir / "deploy/compose/config/nginx.ingest.conf.template",
    )
    try:
        listener_text = listener.read_text(encoding="utf-8")
    except OSError:
        listener_text = ""
    listener_ready = (
        "[sources.enrichment_ingest]" in listener_text
        and 'address = "0.0.0.0:8090"' in listener_text
    )
    route_ready = False
    for route in routes:
        try:
            text = route.read_text(encoding="utf-8")
        except OSError:
            continue
        if "location = /enrichment" in text and ":8090" in text:
            route_ready = True
            break
    if not listener_ready or not route_ready:
        missing = []
        if not listener_ready:
            missing.append("Vector :8090 enrichment listener")
        if not route_ready:
            missing.append("nginx /enrichment route")
        raise UpgradeError(
            "installed control tree is not enrichment-ready (missing "
            + " and ".join(missing)
            + "). Refusing a binary-only upgrade that would break identity sync. "
            "Overlay the full signed v2 control package first; see "
            + ENRICHMENT_CONTROL_TREE_GUIDE
        )
    return "installed control tree exposes Vector :8090 and nginx /enrichment"


def _ratio_bytes(value: int, raw: object, label: str) -> int:
    ratio = json_object(raw, label)
    numerator = ratio.get("numerator")
    denominator = ratio.get("denominator")
    if (
        not isinstance(numerator, int) or isinstance(numerator, bool) or numerator <= 0
        or not isinstance(denominator, int) or isinstance(denominator, bool) or denominator <= 0
    ):
        raise UpgradeError(f"{label} must contain positive integer numerator/denominator")
    return (value * numerator + denominator - 1) // denominator


def _positive_policy_bytes(value: object, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise UpgradeError(f"{label} must be a positive integer")
    return value


def _format_bytes(value: int) -> str:
    return f"{value / 1024**3:.2f} GiB ({value} bytes)"


@dataclasses.dataclass(frozen=True)
class BackupArchiveInput:
    """One item copied into the plaintext backup payload.

    ``ratio_field`` names the signed expansion ratio used to turn measured
    source bytes into a conservative archive size.  A value of ``None`` means
    the caller already measured the bytes that will be archived; this is the
    merge point for legacy physical bind-mount snapshots.
    """

    label: str
    source_bytes: int
    ratio_field: str | None = None
    native_destination: str | None = None


@dataclasses.dataclass(frozen=True)
class BackupArchiveEstimate:
    label: str
    archive_bytes: int
    native_destination: str | None


@dataclasses.dataclass(frozen=True)
class MigrationSource:
    label: str
    source_bytes: int


@dataclasses.dataclass(frozen=True)
class MigrationEstimate:
    label: str
    source_bytes: int
    headroom_bytes: int


@dataclasses.dataclass(frozen=True)
class FilesystemSpace:
    identity: str
    available_bytes: int


@dataclasses.dataclass(frozen=True)
class DatabaseStorage:
    role: str
    source_bytes: int
    data_filesystem: FilesystemSpace


@dataclasses.dataclass(frozen=True)
class DiskPlan:
    backup_archives: tuple[BackupArchiveEstimate, ...]
    backup_payload_bytes: int
    backup_tmp_peak_bytes: int
    backup_output_bytes: int
    bundle_working_bytes: int
    image_load_bytes: int
    migrations: tuple[MigrationEstimate, ...]
    safety_min_bytes: int
    safety_ratio_numerator: int
    safety_ratio_denominator: int

    @property
    def migration_headroom_bytes(self) -> int:
        return sum(item.headroom_bytes for item in self.migrations)

    def native_backup_bytes(self, destination: str) -> int:
        return sum(
            item.archive_bytes for item in self.backup_archives
            if item.native_destination == destination
        )

    def safety_margin(self, source_bytes: int) -> int:
        ratio_bytes = (
            source_bytes * self.safety_ratio_numerator
            + self.safety_ratio_denominator - 1
        ) // self.safety_ratio_denominator
        return max(self.safety_min_bytes, ratio_bytes)

    def as_dict(self) -> dict[str, Any]:
        return {
            "backup_archives": [dataclasses.asdict(item) for item in self.backup_archives],
            "backup_payload_bytes": self.backup_payload_bytes,
            "backup_tmp_peak_bytes": self.backup_tmp_peak_bytes,
            "backup_output_bytes": self.backup_output_bytes,
            "bundle_working_bytes": self.bundle_working_bytes,
            "image_load_bytes": self.image_load_bytes,
            "migration_headroom_bytes": self.migration_headroom_bytes,
            "migrations": [dataclasses.asdict(item) for item in self.migrations],
            "safety_min_bytes": self.safety_min_bytes,
            "safety_ratio_numerator": self.safety_ratio_numerator,
            "safety_ratio_denominator": self.safety_ratio_denominator,
        }

    def detail(self) -> str:
        archives = ",".join(
            f"{item.label}={item.archive_bytes}" for item in self.backup_archives
        ) or "none"
        migrations = ",".join(
            f"{item.label}={item.headroom_bytes}" for item in self.migrations
        ) or "none"
        return (
            f"backup-archives=[{archives}], backup-payload={self.backup_payload_bytes}, "
            f"backup-tmp-peak={self.backup_tmp_peak_bytes}, "
            f"backup-output={self.backup_output_bytes}, "
            f"bundle-working={self.bundle_working_bytes}, "
            f"image-load={self.image_load_bytes}, migration-headroom={self.migration_headroom_bytes}, "
            f"migrations=[{migrations}], safety-per-mutation-filesystem="
            f"max({self.safety_min_bytes},ceil(source-bytes*"
            f"{self.safety_ratio_numerator}/{self.safety_ratio_denominator})) bytes"
        )


def disk_plan(
    requires: dict[str, Any], *, bundle_bytes: int, image_sizes: Sequence[int],
    backup_archives: Sequence[BackupArchiveInput],
    migration_sources: Sequence[MigrationSource], prepared: bool,
) -> DiskPlan:
    raw = requires.get("disk")
    if raw is None:
        minimum = requires.get("min_disk_bytes", 0)
        if not isinstance(minimum, int) or isinstance(minimum, bool) or minimum < 0:
            raise UpgradeError("manifest requires.min_disk_bytes is invalid")
        selected = [] if prepared else list(image_sizes)
        return DiskPlan(
            backup_archives=(),
            backup_payload_bytes=0,
            backup_tmp_peak_bytes=0,
            backup_output_bytes=0,
            bundle_working_bytes=INSTALL_OPERATION_RESERVE_BYTES + max(selected, default=0),
            image_load_bytes=DOCKER_OPERATION_RESERVE_BYTES + sum(selected),
            migrations=(),
            safety_min_bytes=minimum,
            safety_ratio_numerator=1,
            safety_ratio_denominator=1 << 62,
        )

    policy = json_object(raw, "manifest.requires.disk")
    fixed_backup = _positive_policy_bytes(
        policy.get("backup_fixed_overhead_bytes"),
        "manifest.requires.disk.backup_fixed_overhead_bytes",
    )
    install_working = _positive_policy_bytes(
        policy.get("install_working_bytes"),
        "manifest.requires.disk.install_working_bytes",
    )
    image_overhead = _positive_policy_bytes(
        policy.get("image_load_overhead_bytes"),
        "manifest.requires.disk.image_load_overhead_bytes",
    )
    migration_minimum = _positive_policy_bytes(
        policy.get("migration_min_headroom_bytes"),
        "manifest.requires.disk.migration_min_headroom_bytes",
    )
    safety_minimum = _positive_policy_bytes(
        policy.get("safety_min_bytes"),
        "manifest.requires.disk.safety_min_bytes",
    )
    archive_estimates: list[BackupArchiveEstimate] = []
    archive_labels: set[str] = set()
    for item in backup_archives:
        if not item.label or item.label in archive_labels:
            raise UpgradeError("backup archive inputs must have unique non-empty labels")
        if item.source_bytes < 0:
            raise UpgradeError(f"backup archive input {item.label} has invalid bytes")
        archive_labels.add(item.label)
        archive_bytes = item.source_bytes
        if item.ratio_field is not None:
            if item.ratio_field not in {
                "backup_postgres_ratio", "backup_clickhouse_ratio",
            }:
                raise UpgradeError(
                    f"backup archive input {item.label} has an unsupported signed ratio"
                )
            archive_bytes = _ratio_bytes(
                item.source_bytes, policy.get(item.ratio_field),
                f"manifest.requires.disk.{item.ratio_field}",
            )
        archive_estimates.append(BackupArchiveEstimate(
            item.label, archive_bytes, item.native_destination,
        ))
    payload_bytes = fixed_backup + sum(
        item.archive_bytes for item in archive_estimates
    ) if archive_estimates else 0

    migration_estimates: list[MigrationEstimate] = []
    migration_labels: set[str] = set()
    for source in migration_sources:
        if not source.label or source.label in migration_labels:
            raise UpgradeError("migration sources must have unique non-empty labels")
        if source.source_bytes < 0:
            raise UpgradeError(f"migration source {source.label} has invalid bytes")
        migration_labels.add(source.label)
        migration_estimates.append(MigrationEstimate(
            source.label,
            source.source_bytes,
            max(
                migration_minimum,
                _ratio_bytes(
                    source.source_bytes, policy.get("migration_data_ratio"),
                    "manifest.requires.disk.migration_data_ratio",
                ),
            ),
        ))
    safety_ratio = json_object(
        policy.get("safety_data_ratio"),
        "manifest.requires.disk.safety_data_ratio",
    )
    safety_numerator = safety_ratio.get("numerator")
    safety_denominator = safety_ratio.get("denominator")
    if (
        not isinstance(safety_numerator, int) or isinstance(safety_numerator, bool)
        or safety_numerator <= 0
        or not isinstance(safety_denominator, int) or isinstance(safety_denominator, bool)
        or safety_denominator <= 0
    ):
        raise UpgradeError(
            "manifest.requires.disk.safety_data_ratio must contain positive integer "
            "numerator/denominator"
        )
    selected = [] if prepared else list(image_sizes)
    return DiskPlan(
        backup_archives=tuple(archive_estimates),
        backup_payload_bytes=payload_bytes,
        # The payload files and the uncompressed payload.tar coexist until
        # OpenSSL finishes writing the final encrypted output.
        backup_tmp_peak_bytes=payload_bytes * 2,
        backup_output_bytes=payload_bytes,
        bundle_working_bytes=install_working + (0 if prepared else bundle_bytes),
        image_load_bytes=image_overhead + sum(selected),
        migrations=tuple(migration_estimates),
        safety_min_bytes=safety_minimum,
        safety_ratio_numerator=safety_numerator,
        safety_ratio_denominator=safety_denominator,
    )


def role_ram_requirement(requires: dict[str, Any], roles: Iterable[str]) -> tuple[int, str]:
    raw = requires.get("ram")
    if raw is None:
        required = requires.get("min_ram_bytes", 0)
        if not isinstance(required, int) or isinstance(required, bool) or required < 0:
            raise UpgradeError("manifest requires.min_ram_bytes is invalid")
        return required, "legacy signed minimum"
    policy = json_object(raw, "manifest.requires.ram")
    absolute = _positive_policy_bytes(
        policy.get("absolute_min_bytes"), "manifest.requires.ram.absolute_min_bytes"
    )
    reserve = _positive_policy_bytes(
        policy.get("os_reserve_bytes"), "manifest.requires.ram.os_reserve_bytes"
    )
    role_minimums = json_object(
        policy.get("role_min_bytes"), "manifest.requires.ram.role_min_bytes"
    )
    selected: list[str] = []
    role_total = 0
    for role in sorted(set(roles)):
        raw_minimum = role_minimums.get(role)
        if raw_minimum is None and role == "monitoring":
            # A manifest signed before NAN-5250 has no monitoring entry.
            raw_minimum = MONITORING_ROLE_MIN_BYTES
        minimum = _positive_policy_bytes(
            raw_minimum, f"manifest.requires.ram.role_min_bytes.{role}"
        )
        selected.append(f"{role}={minimum}")
        role_total += minimum
    required = max(absolute, reserve + role_total)
    return required, (
        f"max(absolute={absolute}, os-reserve={reserve} + roles[{', '.join(selected)}]={role_total})"
    )


def _mountinfo_value(value: str) -> str:
    return re.sub(
        r"\\(040|011|012|134)",
        lambda match: {"040": " ", "011": "\t", "012": "\n", "134": "\\"}[
            match.group(1)
        ],
        value,
    )


def cgroup_memory_limits(
    cgroup_text: str,
    mountinfo_text: str,
    read_text: Callable[[pathlib.Path], str],
) -> list[tuple[int, str]]:
    """Return bounded memory limits from the process cgroup and all ancestors."""
    memberships: list[tuple[str, pathlib.PurePosixPath]] = []
    for line in cgroup_text.splitlines():
        fields = line.split(":", 2)
        if len(fields) != 3:
            continue
        hierarchy, controllers, raw_path = fields
        if hierarchy == "0" and not controllers:
            version = "cgroup2"
        elif "memory" in controllers.split(","):
            version = "cgroup"
        else:
            continue
        path = pathlib.PurePosixPath(raw_path)
        if not path.is_absolute() or ".." in path.parts:
            continue
        memberships.append((version, path))

    mounts: list[tuple[str, pathlib.PurePosixPath, pathlib.Path]] = []
    for line in mountinfo_text.splitlines():
        try:
            left, right = line.split(" - ", 1)
        except ValueError:
            continue
        left_fields = left.split()
        right_fields = right.split()
        if len(left_fields) < 5 or len(right_fields) < 3:
            continue
        version = right_fields[0]
        if version not in {"cgroup", "cgroup2"}:
            continue
        if version == "cgroup":
            options = set(right_fields[2].split(","))
            options.update(left_fields[5:])
            if "memory" not in options and "memory" not in left_fields[4].split("/"):
                continue
        root = pathlib.PurePosixPath(_mountinfo_value(left_fields[3]))
        mount = pathlib.Path(_mountinfo_value(left_fields[4]))
        if root.is_absolute() and mount.is_absolute():
            mounts.append((version, root, mount))

    limits: list[tuple[int, str]] = []
    visited: set[pathlib.Path] = set()
    for version, membership in memberships:
        candidates: list[tuple[int, pathlib.PurePosixPath, pathlib.Path]] = []
        for mount_version, root, mount in mounts:
            if mount_version != version:
                continue
            try:
                membership.relative_to(root)
            except ValueError:
                continue
            candidates.append((len(root.parts), root, mount))
        if not candidates:
            continue
        _, root, mount = max(candidates, key=lambda item: item[0])
        relative = membership.relative_to(root)
        current = mount.joinpath(*relative.parts)
        filename = "memory.max" if version == "cgroup2" else "memory.limit_in_bytes"
        while current == mount or mount in current.parents:
            limit_path = current / filename
            if limit_path not in visited:
                visited.add(limit_path)
                try:
                    raw = read_text(limit_path).strip()
                except OSError:
                    raw = ""
                if raw != "max" and raw.isdigit():
                    limit = int(raw)
                    if 0 < limit < (1 << 60):
                        limits.append((limit, f"cgroup:{limit_path}"))
            if current == mount:
                break
            current = current.parent
    return limits


# Bundle manifest v1 has no profile-specific migration group. Bind the exact
# separately namespaced profile history to the active schema profile instead
# of to one target release number. A later signed target still carries the
# shared migration index, while these rows describe legitimate source state;
# every unknown namespace/version and every checksum drift remains rejected.
#
# NAN-5269: the list is derived from the target control tree's
# per-profile migrations directory (shipped in the signed package, the same
# files the target images apply), never hand-maintained. A hand-kept list
# that stopped at ocsf/190 refused every v2.0.10 OCSF cluster (193, 194).
# Versions and checksums follow the Rust migrator exactly: the filename
# prefix before the first `_`, namespaced `<profile>/`, and the SHA-256 of
# the file bytes.
PROFILE_MIGRATION_DIRS: dict[str, str] = {"ocsf": "clickhouse/ocsf/migrations"}
_PROFILE_MIGRATION_FILENAME = re.compile(r"^([0-9]+[a-z]*)_.+\.sql$")


def profile_ledger_allowlist(root: pathlib.Path, profile: str) -> dict[str, str]:
    """The exact `<profile>/<version>` -> sha256 rows the target can hold."""
    relative = PROFILE_MIGRATION_DIRS.get(profile)
    if relative is None:
        return {}
    directory = root / relative
    if not directory.is_dir():
        raise RuntimeError(f"{profile} ClickHouse migrations are missing from the control tree: {directory}")
    result: dict[str, str] = {}
    for path in sorted(directory.iterdir()):
        match = _PROFILE_MIGRATION_FILENAME.fullmatch(path.name)
        if match is None or not path.is_file():
            continue
        version = f"{profile}/{match.group(1)}"
        if version in result:
            raise RuntimeError(f"{directory} repeats migration version {version}")
        result[version] = f"sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}"
    if not result:
        raise RuntimeError(f"{profile} ClickHouse migrations directory is empty: {directory}")
    return result


PROFILE_LEDGER_ALLOWLIST: dict[str, dict[str, str]] = {
    "ocsf": profile_ledger_allowlist(SCRIPT_DIR.parent, "ocsf"),
    "udm": {},
}
def _clickhouse_baseline_allowlist() -> dict[str, str]:
    """Load the exact fresh-install seed contract shared with the Rust migrator."""
    path = SCRIPT_DIR.parent / "clickhouse/baseline_migrations.json"
    try:
        value = json.loads(path.read_bytes())
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RuntimeError(f"cannot load ClickHouse baseline contract: {path}") from error
    if not isinstance(value, list) or not value:
        raise RuntimeError("ClickHouse baseline contract must be a non-empty array")
    result: dict[str, str] = {}
    for entry in value:
        if not isinstance(entry, dict) or set(entry) != {"version", "name"}:
            raise RuntimeError("ClickHouse baseline contract contains an invalid entry")
        version = entry["version"]
        name = entry["name"]
        if (
            not isinstance(version, str)
            or re.fullmatch(r"[0-9]+[a-z]*", version) is None
            or not isinstance(name, str)
            or re.fullmatch(r"[a-z0-9_]+", name) is None
            or version in result
        ):
            raise RuntimeError("ClickHouse baseline contract contains an invalid migration")
        result[version] = ""
    return result


# Fresh ClickHouse installs seed these exact versions into `_migrations` with
# empty checksums. The Rust migrator and this upgrade validator consume the same
# checked-in contract, so a later baseline addition cannot silently become an
# upgrade incompatibility. Rows remain optional for older upgraded tenants.
CLICKHOUSE_BASELINE_ALLOWLIST = _clickhouse_baseline_allowlist()


class UpgradeError(RuntimeError):
    """An operator-safe failure (never contains secret values)."""


# Values nano shipped as defaults or examples (config/known-public-secrets.txt,
# kinds vector_install_token and vector_config_delivery_token; a test keeps
# them in sync). nano-api refuses them for Vector config delivery (NAN-5148).
PUBLIC_VECTOR_INSTALL_TOKENS = frozenset({
    "CHANGE_ME", "CHANGE_ME_GENERATED", "CHANGE_ME_GENERATE_WITH_OPENSSL_RAND_HEX_32",
    "nanosiem-default-token", "your-secret-token",
})
PUBLIC_VECTOR_CONFIG_DELIVERY_TOKENS = frozenset({
    "CHANGE_ME", "CHANGE_ME_GENERATED", "CHANGE_ME_GENERATE_WITH_OPENSSL_RAND_HEX_32",
})


def check_vector_config_delivery_credential(env: dict[str, str]) -> str:
    """Refuse an upgrade after which this role-split host's Vector config
    delivery would be off (NAN-5148).

    nano-api checks NANO_VECTOR_CONFIG_DELIVERY_TOKEN and, before v2.1, falls
    back to the forwarder install token, but never to a publicly known one.
    The ingest host's consumer presents the delivery token, else the install
    token. `nano upgrade` does not change .env, so what is here now is what the
    upgraded services get. Values are compared, never reported.
    """
    dedicated = env.get("NANO_VECTOR_CONFIG_DELIVERY_TOKEN", "").strip()
    install = env.get("VECTOR_AUTH_TOKEN", "").strip()
    if dedicated and dedicated not in PUBLIC_VECTOR_CONFIG_DELIVERY_TOKENS:
        return "dedicated Vector config delivery token present"
    # NAN-5042: strict delivery is opt-in. nano-api (the app host) enforces
    # it, from the shared .env this host also carries a copy of; `prepare`
    # pins an upgraded role-split .env without the key to false, so only an
    # operator's explicit `true` makes the private fallback unusable.
    strict = env.get("NANO_VECTOR_CONFIG_DELIVERY_STRICT", "").strip().lower() == "true"
    if not dedicated and install and install not in PUBLIC_VECTOR_INSTALL_TOKENS and not strict:
        return (
            "Vector config delivery uses the install-token fallback (deprecated, "
            "refused from v2.1): add NANO_VECTOR_CONFIG_DELIVERY_TOKEN to the shared .env"
        )
    if dedicated:
        problem = "NANO_VECTOR_CONFIG_DELIVERY_TOKEN in .env is a placeholder"
    elif install and install not in PUBLIC_VECTOR_INSTALL_TOKENS:
        problem = (
            "this host's .env has no NANO_VECTOR_CONFIG_DELIVERY_TOKEN and sets "
            "NANO_VECTOR_CONFIG_DELIVERY_STRICT=true, so nano-api refuses its install token"
        )
    else:
        problem = (
            "this host's .env has no NANO_VECTOR_CONFIG_DELIVERY_TOKEN and its "
            "VECTOR_AUTH_TOKEN is publicly known, which nano-api refuses"
        )
    raise UpgradeError(
        f"Vector config delivery would stop after this upgrade: {problem}. "
        "Fix: on the app host run `NANO_PREPARE_ONLY=1 ./install.sh --inventory "
        "<inventory> --role <its roles>` (it generates the token into .env; or "
        "append NANO_VECTOR_CONFIG_DELIVERY_TOKEN=$(openssl rand -hex 32) to .env "
        "yourself), securely copy that .env to every inventory host, then re-run "
        "nano upgrade. See docs/getting-started/docker-deployment.md"
    )


AGENTLANE_GATE_TOKEN_KEY = "NANO_AGENTLANE_GATE_TOKEN"
AGENTLANE_GATE_TOKEN_MIN_BYTES = 32


def check_agentlane_gate_token(env: dict[str, str]) -> str:
    """Refuse a role-split enterprise upgrade after which the Agent Lane gate
    could never reach nano-api (NAN-5880 review P1-2).

    From v2.0.36 every ClickHouse host's Agent Lane gate gets everything it
    enforces from nano-api, and both present NANO_AGENTLANE_GATE_TOKEN from
    the shared .env (at least 32 bytes; nano-api answers 404 and the gate stays
    closed without it). A single host generates it during `prepare`; a
    role-split cluster must share ONE value, generated on the first app host
    and copied to every host, so a host whose .env lacks it is refused here,
    before anything changes.

    Checked whether or not Agent Lane is on: the on/off switch is in
    PostgreSQL (Settings > Agent Lane), which this host cannot read before the
    upgrade, and an old inventory `agentlane:` block is only imported once. A
    missing token on a cluster that uses Agent Lane would close it silently
    after a green upgrade; on one that does not, generating it costs nothing.
    Fail closed. Values are never reported.
    """
    token = env.get(AGENTLANE_GATE_TOKEN_KEY, "").strip()
    if len(token.encode("utf-8")) >= AGENTLANE_GATE_TOKEN_MIN_BYTES:
        return "present"
    problem = "has no NANO_AGENTLANE_GATE_TOKEN" if not token else (
        f"has a NANO_AGENTLANE_GATE_TOKEN shorter than {AGENTLANE_GATE_TOKEN_MIN_BYTES} bytes"
    )
    raise UpgradeError(
        f"Agent Lane would stop working after this upgrade: this host's .env {problem}. "
        "From v2.0.36 the Agent Lane gate on every ClickHouse host gets its settings from "
        "nano-api, and both use this shared key. Fix, on the first app host in the inventory: "
        "run the install.sh from the NEW release bundle as `NANO_PREPARE_ONLY=1 ./install.sh "
        "--inventory <inventory> --role <its roles>` (it generates the key into .env and "
        "starts nothing), securely copy that .env to every inventory host, then re-run "
        "nano upgrade. See docs/administration/upgrade-v2.md"
    )


def check_vector_install_token(env: dict[str, str], role_split: bool) -> str:
    """Refuse a role-split upgrade whose .env still holds a publicly known
    VECTOR_AUTH_TOKEN (NAN-5013).

    nano-api refuses a public install token on every ingest lane since v2.0.6.
    A single-node prepare replaces it with a generated value
    ([`rotate_public_install_token`]); a role-split cluster must share one
    value, so it is generated once on the app host and copied, never per host.
    Values are compared, never reported.
    """
    install = env.get("VECTOR_AUTH_TOKEN", "").strip()
    if not install or install not in PUBLIC_VECTOR_INSTALL_TOKENS:
        return "VECTOR_AUTH_TOKEN is not a known public value"
    if not role_split:
        return (
            "VECTOR_AUTH_TOKEN is publicly known; prepare replaces it with a generated "
            "value (senders still using the public token get HTTP 401)"
        )
    raise UpgradeError(
        "VECTOR_AUTH_TOKEN in this host's .env is publicly known, which nano refuses for "
        "ingest from v2.0.6. Fix, on the app host: replace the VECTOR_AUTH_TOKEN line in "
        ".env with a generated value (`openssl rand -hex 32`), or run the install.sh from "
        "the NEW release bundle (the installed one keeps the public token) as "
        "`NANO_PREPARE_ONLY=1 ./install.sh --inventory <inventory> --role <its roles>`; "
        "then securely copy that .env to every inventory host and re-run nano upgrade. "
        "Senders using named ingest tokens keep working; senders still sending the public "
        "token get HTTP 401"
    )


# NAN-5470 (v2.0.28): passwords of the ClickHouse workload identities
# (interactive search, dictionary sources). Every ClickHouse server defines
# those users from the shared .env, and its Compose service refuses to start
# without them.
# NAN-5472: the role-split cluster secret travels the same way.
WORKLOAD_IDENTITY_KEYS = (
    "CLICKHOUSE_SEARCH_PASSWORD", "CLICKHOUSE_DICT_PASSWORD", "NANO_CLICKHOUSE_CLUSTER_SECRET",
)
WORKLOAD_TEMPLATE = "clickhouse/workload-users/nanosiem-workload-users.xml"
# NAN-5470: the rendered users.d ClickHouse mounts (scripts/lib/
# clickhouse_networks.py --users-dir-output), never inside a package.
CLICKHOUSE_USERS_DIR = ".nano-generated/clickhouse/users.d"
# NAN-5494: and the rendered config.d. scripts/lib/clickhouse_config_dirs.py
# assembles both (shipped files + sizing, tiering and the network allow-list
# copied in); ClickHouse mounts the two directories and nothing inside them.
CLICKHOUSE_CONFIG_DIR = ".nano-generated/clickhouse/config.d"
CLICKHOUSE_CONFIG_DIRS_SCRIPT = "scripts/lib/clickhouse_config_dirs.py"
# NAN-5669: install.sh's single-node host sizing (scripts/lib/resource-sizing.sh)
# and the installer-managed block of .env it writes the defaults into.
RESOURCE_SIZING_SCRIPT = "scripts/lib/resource-sizing.sh"
SIZING_BLOCK_BEGIN = "# BEGIN NANO AUTO SIZING"
# NAN-5822: per-service PostgreSQL pools, sized from the PostgreSQL limit the
# install actually runs. An upgrade fills them from the installed
# POSTGRES_MEM_LIMIT (install.sh's second, override pass), never from a fresh
# host sizing whose PostgreSQL budget the install does not have.
PG_POOL_SIZING_KEYS = (
    "NANO_API_PG_MAX_CONNECTIONS",
    "NANO_JOBS_PG_MAX_CONNECTIONS",
    "NANO_SEARCH_PG_MAX_CONNECTIONS",
    "NANO_CONNECTOR_PG_MAX_CONNECTIONS",
)
SIZING_BLOCK_END = "# END NANO AUTO SIZING"
SIZING_DIR_DEFAULT = ".nano-generated/sizing"
# NAN-6292: fallback floor for NANO_API_MEM_LIMIT when resource-sizing.sh is
# absent or predates --api-mem-floor. Kept in step with OPEN_API_MIN_MIB and
# ENTERPRISE_API_REFUSE_MIB in scripts/lib/resource-sizing.sh.
API_MEM_FLOOR_MIB = 768


def format_memory_mib(mib: int) -> str:
    """Format MiB the way scripts/lib/resource-sizing.sh's memory_string does."""
    if mib % 1024 == 0:
        return f"{mib // 1024}G"
    return f"{mib}M"


def memory_limit_mib(value: str) -> int | None:
    """A Docker memory value (e.g. 512M, 0.5G, 1.5g, 1GiB, 1073741824) in MiB
    (floored), or None when it is not a positive memory value."""
    match = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)([KkMmGgTt]?)(i?[Bb]?)", value.strip())
    if not match:
        return None
    try:
        amount = decimal.Decimal(match.group(1))
    except decimal.InvalidOperation:
        return None
    if amount <= 0:
        return None
    unit = match.group(2).upper()
    if unit == "":
        return int(amount // decimal.Decimal(1048576))
    if unit == "K":
        return int(amount // decimal.Decimal(1024))
    if unit == "M":
        return int(amount)
    if unit == "G":
        return int(amount * decimal.Decimal(1024))
    return int(amount * decimal.Decimal(1048576))


def key_set_by_operator(lines: Sequence[str], key: str) -> bool:
    """Whether the operator sets `key` themselves: any assignment OUTSIDE the
    installer-managed sizing block. Such a line wins over the block (Compose
    reads the last assignment) and install.sh keeps it on every re-run, even
    though the block still carries its own sized value (NAN-5892 review)."""
    inside = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith(SIZING_BLOCK_BEGIN):
            inside = True
        elif stripped.startswith(SIZING_BLOCK_END):
            inside = False
        elif not inside:
            match = ENV_ASSIGNMENT.match(line)
            if match and match.group(1) == key:
                return True
    return False


def env_edit_command(sed_program: str) -> str:
    """NAN-6133: a copy-paste .env edit that works the same with GNU sed
    (Linux) and BSD sed (macOS): no `sed -i` (BSD takes -E as a backup
    suffix and leaves a copy of .env behind), the edited copy is written next
    to .env with mode 600 before it replaces it. Run it in the install folder."""
    return (
        f"(umask 077 && sed -E {shlex.quote(sed_program)} .env > .env.nano-edit "
        "&& chmod 600 .env.nano-edit && mv .env.nano-edit .env)"
    )


def postgres_limit_edit_command(floor_mib: int) -> str:
    """Set every POSTGRES_MEM_LIMIT line (indented or `export` too, as the
    .env readers accept them) to FLOOR_MIB M."""
    return env_edit_command(
        r"s/^[[:space:]]*(export[[:space:]]+)?POSTGRES_MEM_LIMIT=.*/POSTGRES_MEM_LIMIT="
        f"{int(floor_mib)}M/"
    )


def small_postgres_pool_warning(
    limit: str, floor_mib: int, pools: dict[str, str], operator_line: bool,
    install_dir: pathlib.Path | str | None = None, fresh_mib: int | None = None,
    has_sizing_block: bool = True, git_checkout: bool = False,
) -> str:
    """NAN-5892 / NAN-6133: the upgrade's warning for a PostgreSQL limit below
    the pool floor. Plain words and the exact command, so no doc is needed:
    the person reading it runs the install, not the code.

    ``fresh_mib``: the POSTGRES_MEM_LIMIT a fresh install.sh run gives this
    host (None when unknown). Below the floor, a re-run cannot fix it.
    ``git_checkout``: an Open git checkout re-runs with NANO_SKIP_GIT_UPDATE=1
    so it stays on the upgraded release (and works offline)."""
    sizes = ", ".join(
        f"{name} {pools[key]}" for name, key in (
            ("nano-jobs", "NANO_JOBS_PG_MAX_CONNECTIONS"),
            ("nano-api", "NANO_API_PG_MAX_CONNECTIONS"),
            ("nano-search", "NANO_SEARCH_PG_MAX_CONNECTIONS"),
        ) if pools.get(key)
    )
    directory = shlex.quote(str(install_dir)) if install_dir else "<your nano folder, for example ~/nano>"
    installer = "NANO_SKIP_GIT_UPDATE=1 ./install.sh" if git_checkout else "./install.sh"
    rerun = f"cd {directory} && {installer}"
    rerun_effect = (
        "  install.sh keeps your data and settings, sizes PostgreSQL and the pools together, and stops "
        "Vector safely first, so no events are lost."
    )
    if operator_line:
        where = f" (below the '{SIZING_BLOCK_END}' line)" if has_sizing_block else ""
        how = (
            f"  You set POSTGRES_MEM_LIMIT={limit} yourself in .env{where}, and install.sh always keeps "
            "your value. To fix it, after this upgrade finishes, run on this host:",
            f"    cd {directory} && {postgres_limit_edit_command(floor_mib)} && {installer}",
            f"  This sets POSTGRES_MEM_LIMIT={floor_mib}M (use a larger value if you prefer) and keeps "
            ".env private (mode 600).",
            rerun_effect,
        )
    elif fresh_mib is not None and fresh_mib < floor_mib:
        how = (
            f"  This server's memory is too small for more: a fresh install here also gives PostgreSQL "
            f"{fresh_mib}M. nano works as it is. To fix it, give the server more memory (16 GB is "
            "comfortable), then run on this host:",
            f"    {rerun}",
            rerun_effect,
        )
    else:
        planned = f" (POSTGRES_MEM_LIMIT={fresh_mib}M on this server)" if fresh_mib else ""
        how = (
            "  This install was sized by an older release. To fix it, after this upgrade finishes, "
            "run on this host:",
            f"    {rerun}",
            f"  It sizes PostgreSQL for this server's memory{planned}, keeps your data and settings, "
            "and stops Vector safely first, so no events are lost.",
        )
    return "\n".join((
        "WARNING: PostgreSQL has less memory than nano's database connections need.",
        f"  .env sets POSTGRES_MEM_LIMIT={limit}; nano's connection pools need at least {floor_mib}M.",
        f"  nano keeps working: it uses smaller pools ({sizes}) so PostgreSQL is not overloaded, and "
        "background jobs can wait for a connection, mostly in the first minute after a restart. "
        "No data is lost.",
        *how,
    ))


def vector_data_storage_mode(compose_model: dict[str, Any]) -> str:
    """install.sh's vector_data_storage_mode_from_json: "named" when Vector's
    /var/lib/vector is a plain local named volume (on the Docker root
    filesystem the sizer probes), else "bind" (bind mount, driver options or
    an external volume, whose capacity the probe cannot see)."""
    services = compose_model.get("services") or {}
    mounts = [
        mount for mount in ((services.get("vector") or {}).get("volumes") or [])
        if isinstance(mount, dict) and mount.get("target") == "/var/lib/vector"
    ]
    if len(mounts) != 1:
        raise UpgradeError("Vector must have exactly one /var/lib/vector mount")
    mount = mounts[0]
    if mount.get("type") != "volume":
        return "bind"
    definition = (compose_model.get("volumes") or {}).get(mount.get("source"), {}) or {}
    plain = (
        definition.get("driver", "local") == "local"
        and not definition.get("driver_opts") and not definition.get("external")
    )
    return "named" if plain else "bind"


def check_workload_identity_passwords(env: dict[str, str], role_split: bool) -> str:
    """NAN-5470: a single node gets missing workload-identity passwords from
    the upgrade's first step ([`backfill_single_node_env`]). A role-split cluster
    must share one value, generated once on the app host and copied before any
    ClickHouse host is upgraded, so a host whose .env lacks them is refused
    here, before anything changes. Values are never reported."""
    missing = [key for key in WORKLOAD_IDENTITY_KEYS if not env.get(key, "").strip()]
    if not missing:
        return "present"
    if not role_split:
        return f"the upgrade generates {', '.join(missing)} before preflight (a dry run writes nothing)"
    raise UpgradeError(
        f"this host's .env has no {', '.join(missing)} (v2.0.28: dedicated ClickHouse users for "
        "interactive search and dictionary sources and the ClickHouse cluster secret, used by every "
        "ClickHouse server from the shared .env). Fix, on the app host: run the install.sh from the NEW release bundle as "
        "`NANO_PREPARE_ONLY=1 ./install.sh --inventory <inventory> --role <its roles>` (it "
        "generates them into .env and starts nothing), securely copy that .env to every "
        "inventory host, then re-run nano upgrade"
    )


def backfill_workload_identity_passwords(env_file: "EnvFile") -> list[str]:
    """NAN-5470: generate missing workload-identity passwords (single node).
    Idempotent: a present value is never replaced. One atomic write (temp
    file in the same directory, mode 0600, fsync, rename; EnvFile has already
    checked the file is a regular file owned by this uid)."""
    values = env_file.values()
    generated = {
        key: secrets.token_hex(32)
        for key in WORKLOAD_IDENTITY_KEYS if not values.get(key, "").strip()
    }
    env_file.replace_many(generated)
    return list(generated)


NANO_NOFILE_DESIRED = 1048576
NANO_NOFILE_FALLBACK = 262144
NANO_NOFILE_WARN_FLOOR = 65536
_NOFILE_PROBE_PATTERNS = (
    "*nginx*alpine*", "*redis*alpine*", "*alpine*", "*nginx*", "*redis*", "*postgres*",
)


def _trim_nofile_horizontal(raw: str) -> str:
    """Strip trailing line endings and leading/trailing spaces/tabs only.

    Internal whitespace and embedded newlines stay intact so multi-token or
    multi-line values (e.g. '524 288' or '524288\\n10') fail strict integer
    checks instead of concatenating digits.
    """
    return raw.rstrip("\r\n").lstrip(" \t").rstrip(" \t\r")


def normalize_nofile_reading(raw: str) -> str:
    """Normalize a raw RLIMIT_NOFILE reading to 'unlimited', a 1-9 digit
    positive integer string, or '' when invalid/zero."""
    token = _trim_nofile_horizontal(raw).lower()
    if not token:
        return ""
    if token in {"unlimited", "infinity"}:
        return "unlimited"
    if not token.isascii() or not token.isdigit():
        return ""
    token = token.lstrip("0")
    if not token:
        return ""
    if len(token) > 9:
        return "unlimited"
    return token


def detect_safe_nofile_limit(detected: str) -> int:
    """Compute min(1048576, detected_hard_cap), falling back to 262144."""
    norm = normalize_nofile_reading(detected)
    if norm == "unlimited":
        return NANO_NOFILE_DESIRED
    if norm.isdigit():
        return min(NANO_NOFILE_DESIRED, int(norm))
    return NANO_NOFILE_FALLBACK


def _image_digest_only_ref(ref: str) -> str | None:
    """Turn 'repo:tag@sha256:...' into 'repo@sha256:...' (port-safe)."""
    if "@sha256:" not in ref:
        return None
    before_at, digest = ref.split("@", 1)
    last_slash = before_at.rfind("/")
    last_colon = before_at.rfind(":")
    repo = before_at[:last_colon] if last_colon > last_slash else before_at
    digest_ref = f"{repo}@{digest}"
    return digest_ref if digest_ref != ref else None


def _nanostore_nofile_probe_image(ops: "LocalOps") -> str | None:
    """Find an already-local lightweight stack image with /bin/sh (zero pull)."""
    runner = getattr(ops, "runner", None)
    if runner is None:
        return None
    compose_files: list[pathlib.Path] = []
    compose_args = list(getattr(ops, "compose_args", ()) or ())
    idx = 0
    while idx < len(compose_args):
        if compose_args[idx] == "-f" and idx + 1 < len(compose_args):
            compose_files.append(pathlib.Path(compose_args[idx + 1]))
            idx += 2
        else:
            idx += 1
    if not compose_files and hasattr(ops, "_nanostore_compose_file"):
        candidate_cf = ops._nanostore_compose_file()
        if candidate_cf is not None:
            compose_files.append(candidate_cf)
    candidates: list[str] = []
    seen: set[str] = set()
    for cf in compose_files:
        try:
            text = cf.read_text(encoding="utf-8")
        except OSError:
            continue
        for line in text.splitlines():
            match = re.match(r"^\s*image:\s*([^\s#]+)", line)
            if not match:
                continue
            ref = match.group(1).strip("\"'")
            if not ref or "$" in ref or ref in seen:
                continue
            seen.add(ref)
            candidates.append(ref)
    if not candidates:
        return None
    for pat in _NOFILE_PROBE_PATTERNS:
        for img in candidates:
            if not fnmatch.fnmatchcase(img, pat):
                continue
            refs_to_try = [img]
            digest_ref = _image_digest_only_ref(img)
            if digest_ref:
                refs_to_try.append(digest_ref)
            for ref in refs_to_try:
                try:
                    res = runner.run(["docker", "image", "inspect", ref], timeout=15, check=False)
                except (OSError, subprocess.SubprocessError, UpgradeError):
                    continue
                if res.returncode == 0:
                    return ref
    return None


def detect_host_nofile_hard_limit(ops: "LocalOps") -> str:
    """Dynamically detect the container runtime's effective hard RLIMIT_NOFILE
    ceiling (NAN-6455), mirroring install.sh's detection order."""
    override = os.environ.get("NANO_HOST_NOFILE_HARD", "")
    if override:
        return normalize_nofile_reading(override)

    runner = getattr(ops, "runner", None)
    if runner is not None and os.environ.get("NANO_SKIP_DOCKER_NOFILE_PROBE") != "1":
        probe_img = _nanostore_nofile_probe_image(ops)
        if probe_img:
            val = ""
            for extra in (
                ["--ulimit", f"nofile={NANO_NOFILE_DESIRED}:{NANO_NOFILE_DESIRED}"],
                [],
            ):
                try:
                    res = runner.run(
                        [
                            "docker", "run", "--rm", "--network", "none", "--pull=never",
                            *extra, "--entrypoint", "sh", probe_img, "-c", "ulimit -Hn",
                        ],
                        timeout=15, check=False,
                    )
                except (OSError, subprocess.SubprocessError, UpgradeError):
                    res = None
                if res is not None and res.returncode == 0:
                    val = normalize_nofile_reading(res.stdout or "")
                    if val:
                        break
            if val:
                if val == "unlimited":
                    try:
                        nr_val = normalize_nofile_reading(
                            pathlib.Path("/proc/sys/fs/nr_open").read_text(encoding="utf-8")
                        )
                    except OSError:
                        nr_val = ""
                    if nr_val.isdigit():
                        return nr_val
                return val

    if platform.system() == "Linux":
        cap: int | None = None
        saw_unlimited = False

        def _absorb(reading: str) -> None:
            nonlocal cap, saw_unlimited
            norm = normalize_nofile_reading(reading)
            if norm == "unlimited":
                saw_unlimited = True
            elif norm.isdigit():
                num = int(norm)
                if cap is None or num < cap:
                    cap = num

        if resource is not None:
            try:
                _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
                if hard == getattr(resource, "RLIM_INFINITY", -1) or hard < 0:
                    saw_unlimited = True
                else:
                    _absorb(str(hard))
            except (OSError, ValueError):
                pass

        try:
            _absorb(pathlib.Path("/proc/sys/fs/nr_open").read_text(encoding="utf-8"))
        except OSError:
            pass

        for pid_path in (
            "/run/docker.pid", "/var/run/docker.pid",
            "/run/containerd/containerd.pid", "/run/docker/containerd/containerd.pid",
        ):
            try:
                pid_str = _trim_nofile_horizontal(pathlib.Path(pid_path).read_text(encoding="utf-8"))
                if not pid_str.isascii() or not pid_str.isdigit() or int(pid_str) <= 0:
                    continue
                limits_text = pathlib.Path(f"/proc/{pid_str}/limits").read_text(encoding="utf-8")
            except OSError:
                continue
            for line in limits_text.splitlines():
                if line.startswith("Max open files") and len(line) > 14 and line[14] in " \t":
                    parts = line.split()
                    if len(parts) >= 5:
                        _absorb(parts[4])
                    break

        if cap is not None:
            return str(cap)
        if saw_unlimited:
            return "unlimited"
        return ""

    return ""


def ensure_nanostore_nofile_limit(ops: "LocalOps") -> dict[str, Any]:
    """NAN-6455: dynamically compute, clamp, and persist NANO_NOFILE_LIMIT in
    .env for nano/spool upgrades so existing bare-metal installs keep 1048576
    and LXC/constrained hosts clamp cleanly to their runtime ceiling."""
    if getattr(ops, "storage_engine", "clickhouse") != "nanostore":
        return {"action": "skipped (not nanostore)", "updated_keys": []}
    values = ops.env_file.values()
    recorded = values.get("NANO_NOFILE_LIMIT", "")
    last_auto = values.get("NANO_NOFILE_LIMIT_AUTO", "")
    detected = detect_host_nofile_hard_limit(ops)
    auto_limit = detect_safe_nofile_limit(detected)
    host_cap = int(detected) if detected.isdigit() else None

    is_auto = True
    chosen = auto_limit
    if recorded and recorded != last_auto:
        rec_norm = _trim_nofile_horizontal(recorded)
        if rec_norm.isascii() and rec_norm.isdigit():
            rec_stripped = rec_norm.lstrip("0")
            if not rec_stripped:
                eprint(
                    f"warning: invalid NANO_NOFILE_LIMIT={recorded!r} in .env; "
                    f"replacing with dynamically detected limit {auto_limit}."
                )
            elif host_cap is not None and (len(rec_stripped) > 9 or int(rec_stripped) > host_cap):
                eprint(
                    f"warning: recorded NANO_NOFILE_LIMIT={rec_stripped} in .env exceeds "
                    f"detected container hard RLIMIT_NOFILE cap ({host_cap}); "
                    f"clamping to {host_cap} so containers can start."
                )
                chosen = host_cap
            elif len(rec_stripped) > 9:
                eprint(
                    f"warning: recorded NANO_NOFILE_LIMIT={rec_stripped} in .env is out of range; "
                    f"clamping to {NANO_NOFILE_DESIRED}."
                )
                chosen = NANO_NOFILE_DESIRED
            else:
                chosen = int(rec_stripped)
                is_auto = False
        else:
            eprint(
                f"warning: invalid NANO_NOFILE_LIMIT={recorded!r} in .env; "
                f"replacing with dynamically detected limit {auto_limit}."
            )

    if chosen < NANO_NOFILE_WARN_FLOOR:
        eprint(
            f"warning: container RLIMIT_NOFILE is low (NANO_NOFILE_LIMIT={chosen} < {NANO_NOFILE_WARN_FLOOR}); "
            "nano/spool may hit open-file exhaustion under heavy ingest or search load."
        )

    want_auto = str(chosen) if is_auto else ""
    updates: dict[str, str] = {}
    if recorded != str(chosen):
        updates["NANO_NOFILE_LIMIT"] = str(chosen)
    if last_auto != want_auto:
        updates["NANO_NOFILE_LIMIT_AUTO"] = want_auto

    if updates and not getattr(ops, "dry_run", False):
        ops.env_file.replace_many(updates)
        ops.env = ops.env_file.values()
        eprint(
            f"note: recorded NANO_NOFILE_LIMIT={chosen} in .env "
            f"(detected container RLIMIT_NOFILE cap: {detected or 'unknown'})."
        )
    return {
        "action": "would update" if (updates and getattr(ops, "dry_run", False)) else ("updated" if updates else "unchanged"),
        "limit": chosen,
        "detected": detected or "unknown",
        "updated_keys": list(updates),
    }


def backfill_single_node_env(args: argparse.Namespace, ops: "LocalOps") -> list[str]:
    """NAN-5470: the first change a single-node `nano upgrade` makes, right
    after the bundle signature is verified and before preflight, the
    mandatory backup, prepare or any other compose call (never on a dry run).
    The new release's services need the workload-identity passwords; the
    Compose file itself tolerates their absence, so every tool keeps working
    on a v2.0.27 .env until then. A generated-but-unused password is harmless: v2.0.27 never reads it, so a
    failed preflight, an abandoned run or a rollback keeps working. Role-split
    hosts are never written here (preflight refuses them without the shared
    values). Returns the generated key names (never values), for the journal."""
    if args.inventory or ops.role_env:
        return []
    if getattr(ops, "storage_engine", "clickhouse") == "nanostore":
        return list(ensure_nanostore_nofile_limit(ops).get("updated_keys", []))
    added = backfill_workload_identity_passwords(ops.env_file)
    if added:
        ops.env = ops.env_file.values()
        eprint(
            f"note: generated {', '.join(added)} in .env (v2.0.28 ClickHouse workload "
            "identities; the new Compose file requires them)."
        )
    # NAN-5494: before any compose call can recreate ClickHouse from the new
    # Compose file, assemble the config.d / users.d it mounts (the Compose
    # file refuses to start ClickHouse without them). This never changes what
    # the RUNNING server reads: a changed tree is built beside the live one
    # and swapped in by rename, the running container keeps the retired tree
    # (v2.0.29+) or does not mount these trees at all (v2.0.27; v2.0.28's
    # users.d keeps its nested mounts on the retired tree), and the recorded
    # digest makes the ClickHouse rollout recreate it onto the new tree.
    recorded = ops.assemble_clickhouse_dirs()
    return added + recorded


def rotate_public_install_token(env_file: "EnvFile") -> bool:
    """Replace a publicly known VECTOR_AUTH_TOKEN with a generated one
    (single-node prepare, NAN-5013). Idempotent: a generated value is never
    public, so a resumed prepare changes nothing. The services recreated by
    the rollout read the new value; nano-api republishes Vector's tokens file
    from it, and named per-source tokens (hashes in PostgreSQL) are untouched."""
    install = env_file.values().get("VECTOR_AUTH_TOKEN", "").strip()
    if install not in PUBLIC_VECTOR_INSTALL_TOKENS:
        return False
    env_file.replace("VECTOR_AUTH_TOKEN", secrets.token_hex(32))
    return True


def pin_compatible_delivery_mode(env_file: "EnvFile") -> bool:
    """Write NANO_VECTOR_CONFIG_DELIVERY_STRICT=false into an upgraded
    role-split .env that has no such key (NAN-5042). Strict delivery refuses
    the install token once the dedicated token exists; a consumer whose .env
    predates the token is then refused, stops refreshing its readiness, and
    the load balancer drops that ingest host. Fresh installs write true.
    Idempotent; an operator's explicit value is never changed."""
    if "NANO_VECTOR_CONFIG_DELIVERY_STRICT" in env_file.values():
        return False
    env_file.replace("NANO_VECTOR_CONFIG_DELIVERY_STRICT", "false")
    return True


def pin_legacy_schema_profile(env_file: "EnvFile") -> bool:
    """Write NANO_SCHEMA_PROFILE=udm into an upgraded .env that has no value
    for it (NAN-5271). Until v2.0.12 an unset profile resolved to UDM in the
    compose files and in the services, so such an install holds UDM data. The
    new release defaults an unset profile to OCSF; recording the value the
    install already runs keeps it on UDM. Idempotent; an explicit value
    (udm or ocsf) is never changed, and nano/spool installs are always OCSF."""
    vals = env_file.values()
    if vals.get("NANO_SCHEMA_PROFILE", "").strip():
        return False
    raw_engine = vals.get("NANO_STORAGE_ENGINE", "").strip().lower()
    if (
        raw_engine in ("nanostore", "spool", "nano/spool", "nano-spool", "ocsf", "nano-ocsf")
        or vals.get("NANO_STORAGE_INPLACE") == "1"
        or bool(vals.get("NANO_OCSF_DATA_DIR", "").strip())
        or "docker-compose.inplace-nanostore.yml" in vals.get("NANO_COMPOSE_OVERLAYS", "").split()
    ):
        return False
    env_file.replace("NANO_SCHEMA_PROFILE", "udm")
    return True


def eprint(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def semver(value: str) -> tuple[int, int, int, int, int]:
    match = SEMVER_RE.fullmatch(value.strip())
    if not match:
        raise UpgradeError(f"invalid release version {value!r}; expected X.Y.Z[-rc.N]")
    major, minor, patch, rc = match.groups()
    if rc is not None:
        return (int(major), int(minor), int(patch), 0, int(rc))
    return (int(major), int(minor), int(patch), 1, 0)


def canonical_version(value: str) -> str:
    major, minor, patch, is_ga, rc = semver(value)
    base = f"{major}.{minor}.{patch}"
    return base if is_ga else f"{base}-rc.{rc}"


def json_object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise UpgradeError(f"{label} must be a JSON object")
    return value


def safe_name(value: Any, label: str) -> str:
    if not isinstance(value, str) or not SAFE_NAME_RE.fullmatch(value):
        raise UpgradeError(f"{label} contains unsupported characters")
    return value


def safe_compose_project_name(value: Any) -> str:
    if not isinstance(value, str) or not COMPOSE_PROJECT_NAME_RE.fullmatch(value):
        raise UpgradeError(
            "COMPOSE_PROJECT_NAME in .env must consist only of lowercase letters, digits, "
            "hyphens, and underscores, starting with a letter or digit"
        )
    return value


# NAN-5528: SIEM Health findings that come from ClickHouse `system.errors`
# running totals (the product's fallback analyzer titles, by signature).
# The counter keeps every occurrence until ClickHouse restarts and the finding
# looks back 24 h, so a burst the upgrade's own restarts caused (dictionaries
# reloading against the memory limit) would otherwise block the gate, and a
# plain `--resume`, for a day.
TRANSIENT_ERROR_FINDINGS: dict[str, str] = {
    "clickhouse is hitting its memory limit": "MEMORY_LIMIT_EXCEEDED",
    "cache dictionary updates are failing": "CACHE_DICTIONARY_UPDATE_FAIL",
}
TRANSIENT_ERROR_NAMES = tuple(sorted(set(TRANSIENT_ERROR_FINDINGS.values())))
FAILED_DICTIONARIES_KEY = "failed_dictionaries"
# How long an error class must stay silent after its last occurrence inside
# the rollout window before the gate treats it as a finished transient.
TRANSIENT_ERROR_QUIET_SECONDS = 300
# NAN-5958: the product's finding for rules that failed in the last 24 h and
# whose latest run succeeded (analyzer.rs `failing_rule_recommendations`),
# as a signature. A scheduled rule that runs while the upgrade restarts
# ClickHouse fails "[transient] Backend unavailable" once and recovers on
# its next run, but the finding stays for 24 h.
RECOVERED_RULE_FAILURES_SIGNATURE = (
    "detection rules failed to run or to store their matches in the last hours "
    "and have since recovered"
)
# How many failing rules the report's metrics list (`list_failing_rules`).
RULE_FAILURES_SNAPSHOT_LIMIT = 20
# NAN-6046 review r2 P2-2: PostgreSQL's NOW(), read right BEFORE the run's
# first step is journaled. A rule's last_error_at is PostgreSQL's clock too,
# so "failed before the upgrade started" never compares two hosts' clocks:
# every error the upgrade could cause is stamped at or after this reading.
POSTGRES_CLOCK_EVENT = "postgres_clock_before_first_step"
# NAN-5958 review P1: how long after a resume's nano-jobs restart finished a
# rule failure still counts as caused by that restart (the restarted jobs
# process reconnecting and re-claiming). Never open-ended.
RESUME_RESTART_SETTLE_SECONDS = 60
# The same bound for ClickHouse error counters (NAN-5528): nano-jobs reloads
# the enrichment dictionaries when it starts, and a reload against the memory
# limit can take a few minutes after the restart itself.
RESUME_DICTIONARY_RELOAD_SETTLE_SECONDS = 300
SIEM_HEALTH_STEP = "post-verify:siem-health"
SIEM_HEALTH_RESUME_ADVICE = (
    "The release is fully rolled out; only this final check failed. Fix the cause "
    "shown in Settings > SIEM Health, then run: scripts/nano upgrade --bundle "
    "<same-bundle> --resume. The resume requests a fresh SIEM Health report "
    "(it restarts nano-jobs, whose report runs about 5 minutes after start) and "
    "re-checks against it. To accept the regression instead, add "
    "--allow-siem-health-regression \"<reason>\" (audited)."
)
_PRIORITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def siem_health_finding_signatures(snapshot: dict[str, Any]) -> set[str]:
    findings = snapshot.get("findings", [])
    if not isinstance(findings, list):
        raise UpgradeError("SIEM Health findings are not an array")
    signatures: set[str] = set()
    for finding in findings:
        item = json_object(finding, "SIEM Health finding")
        title = item.get("title")
        priority = item.get("priority", "")
        if not isinstance(title, str) or not isinstance(priority, str):
            raise UpgradeError("SIEM Health finding title or priority is invalid")
        # Mirror the product's finding-signature normalization: volatile
        # numbers, common punctuation, whitespace, and priority changes do not
        # turn one pre-existing condition into a new finding.
        normalized: list[str] = []
        previous_space = True
        for character in title.lower():
            if character.isascii() and character.isdigit():
                continue
            if character in ".,%()":
                continue
            if character.isspace() or character in "-:;\"'":
                if not previous_space:
                    normalized.append(" ")
                    previous_space = True
                continue
            normalized.append(character)
            previous_space = False
        signatures.add("".join(normalized).strip())
    return signatures


def env_seconds(name: str, default: int, maximum: int = 3600) -> int:
    raw = os.environ.get(name, "")
    try:
        value = int(raw) if raw.strip() else default
    except ValueError as error:
        raise UpgradeError(f"{name} must be a whole number of seconds") from error
    return max(0, min(value, maximum))


def _parse_report_time(value: Any) -> dt.datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace(" ", "T", 1)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    # PostgreSQL may print a two-digit offset (+00); fromisoformat wants +00:00.
    match = re.fullmatch(r"(.*[+-])(\d{2})", text)
    if match:
        text = f"{match.group(1)}{match.group(2)}:00"
    # Older Pythons accept only 3 or 6 fractional digits.
    match = re.fullmatch(r"([^.]*)\.(\d+)(.*)", text)
    if match:
        text = f"{match.group(1)}.{match.group(2)[:6].ljust(6, '0')}{match.group(3)}"
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed


def siem_health_report_is_fresh(
    before: dict[str, Any], after: dict[str, Any], since: str | None,
) -> bool:
    """NAN-5279 F5: is `after` a report generated after the upgrade?

    The gate used to read the latest report straight after the rollout, which
    was normally the pre-upgrade report itself (the scheduler runs 5 minutes
    after the API leader starts, then every 12 hours), so it compared a report
    with itself. A report is stale when it is the baseline report, when it was
    created before `since` (the start of the application rollout), or when
    none exists yet."""
    status = str(after.get("status", ""))
    if status == "not-present":
        return True  # this release has no SIEM Health; nothing to wait for
    if status == "no-report-yet":
        return False
    after_id, before_id = after.get("id"), before.get("id")
    if after_id and before_id and after_id == before_id:
        return False
    created = _parse_report_time(after.get("created_at"))
    threshold = _parse_report_time(since) if since else None
    if created is not None and threshold is not None:
        return created >= threshold
    return True


def wait_for_fresh_siem_health(
    fetch: Callable[[], dict[str, Any]],
    before: dict[str, Any],
    since: str | None,
    wait_seconds: int,
    *,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    poll_seconds: int = 15,
) -> tuple[dict[str, Any], bool]:
    """Poll for a post-upgrade SIEM Health report for at most `wait_seconds`.
    Returns (latest report, fresh)."""
    deadline = clock() + max(0, wait_seconds)
    after = fetch()
    announced = False
    while not siem_health_report_is_fresh(before, after, since):
        remaining = deadline - clock()
        if remaining <= 0:
            return after, False
        if not announced:
            eprint(
                f"==> {utc_now()} waiting up to {int(remaining)}s for a SIEM Health report "
                f"generated after the upgrade (the latest is from "
                f"{after.get('created_at') or 'before the upgrade'})"
            )
            announced = True
        sleep(min(poll_seconds, max(1.0, remaining)))
        after = fetch()
    return after, True


def siem_health_gate_resumed(events: Iterable[dict[str, Any]]) -> bool:
    """Is this run re-entering a SIEM Health gate that already failed once?"""
    return any(
        event.get("event") == "step_failed" and event.get("step") == SIEM_HEALTH_STEP
        for event in events
    )


def siem_health_report_for_gate(
    fetch: Callable[[], dict[str, Any]],
    requesters: Sequence[Callable[[], dict[str, Any]]],
    before: dict[str, Any],
    rollout_started: str | None,
    wait_seconds: int,
    *,
    resumed: bool,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    now: Callable[[], str] = utc_now,
    on_requested: Callable[[], None] = lambda: None,
    on_restarted: Callable[[], None] = lambda: None,
) -> tuple[dict[str, Any], bool]:
    """The report the gate evaluates. Returns (report, fresh).

    NAN-5497: on `--resume` after a failed gate, the latest report is the one
    that failed, and the scheduler only writes a new one every 12 hours, so
    re-reading it can never see the operator's fix. Request a fresh report and
    wait (bounded) for one created after the request. If none arrives, fall
    back to the latest post-upgrade report, as before, and say so."""
    if not resumed:
        return wait_for_fresh_siem_health(
            fetch, before, rollout_started, wait_seconds, sleep=sleep, clock=clock,
        )
    # Fresh means a report id other than the one that failed (and not the
    # baseline): no clock comparison, so host clock skew cannot hide it.
    stale = fetch()
    restarted = False
    on_requested()  # journaled before the first restart: its reloads count
    # Restart nano-jobs on EVERY app host: only the leader runs the
    # scheduler, and any host may hold the lease.
    for request in requesters:
        try:
            restarted = bool(request().get("restarted")) or restarted
        except Exception as error:  # noqa: BLE001 - other hosts may still succeed
            eprint(f"WARNING: could not request a fresh SIEM Health report: {str(error)[:300]}")
    if restarted:
        # NAN-5958 review P1: bounds the restart's own window (only when a
        # restart really happened; before the report wait starts).
        on_restarted()
        eprint(
            f"==> {now()} requested a fresh SIEM Health report (restarted nano-jobs; "
            "its scheduler reports about 5 minutes after start)"
        )
        previous_ids = {value for value in (stale.get("id"), before.get("id")) if value}

        def fetch_new() -> dict[str, Any]:
            report = fetch()
            if report.get("id") in previous_ids:
                return {**report, "status": "no-report-yet"}
            return report

        after, fresh = wait_for_fresh_siem_health(
            fetch_new, {}, None, wait_seconds, sleep=sleep, clock=clock,
        )
        if fresh:
            return after, True
        eprint(
            f"WARNING: the requested SIEM Health report did not arrive within {wait_seconds}s "
            "(NANO_UPGRADE_SIEM_HEALTH_WAIT_SECONDS); checking the latest post-upgrade report "
            "instead. If it still lists a cause you have already fixed, run a report from "
            "Settings > SIEM Health and run --resume again."
        )
    else:
        eprint(
            "WARNING: no nano-jobs service was restarted to request a fresh SIEM Health "
            "report; checking the latest post-upgrade report. If it still lists a cause you "
            "have already fixed, run a report from Settings > SIEM Health and run --resume again."
        )
    return wait_for_fresh_siem_health(
        fetch, before, rollout_started, 0, sleep=sleep, clock=clock,
    )


def upgrade_transient_findings(
    before: dict[str, Any],
    after: dict[str, Any],
    baseline: dict[str, Any] | None,
    events: Sequence[dict[str, Any]],
    readers: Sequence[Callable[[], dict[str, Any]]],
    *,
    quiet_seconds: int = TRANSIENT_ERROR_QUIET_SECONDS,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], dt.datetime] = lambda: dt.datetime.now(dt.timezone.utc),
) -> dict[str, str]:
    """NAN-5528: new error-counter findings the upgrade's own rollout caused
    and that have since stopped (signature -> summary note).

    The window runs from the run's first step to the first start of the SIEM
    Health check. Errors still inside their quiet period are re-read after a
    bounded wait (at most `quiet_seconds` per round, two rounds)."""
    if str(after.get("status", "")) != "critical":
        return {}
    candidates = {
        signature
        for signature in siem_health_finding_signatures(after) - siem_health_finding_signatures(before)
        if transient_error_name(signature) is not None
    }
    if not candidates:
        return {}

    # A resume's own nano-jobs restart (to get a fresh report) can reload
    # dictionaries again: that span counts as upgrade-caused too, bounded to
    # the restart plus the dictionary-reload settle period, never "until now"
    # (NAN-5958 review: an open window let a later --resume excuse errors
    # that happened long after the upgrade).
    window_start, window_end, extra_windows = upgrade_rollout_windows(
        events, settle_seconds=RESUME_DICTIONARY_RELOAD_SETTLE_SECONDS,
    )
    transient: dict[str, str] = {}
    kept: dict[str, str] = {}
    for attempt in range(3):
        current = read_clickhouse_error_counters(readers, now)
        transient, kept, wait = classify_transient_errors(
            candidates, baseline, current.get("errors") if current else None,
            window_start, window_end, now(), quiet_seconds, extra_windows,
            failed_dictionaries=int((current or {}).get(FAILED_DICTIONARIES_KEY) or 0),
        )
        if wait <= 0 or attempt == 2:
            break
        delay = min(wait + 1, quiet_seconds + 1)
        eprint(
            f"==> {utc_now()} waiting {int(delay)}s to confirm the rollout's ClickHouse "
            "errors have stopped"
        )
        sleep(delay)
    for signature, reason in sorted(kept.items()):
        eprint(f"note: SIEM Health finding '{signature}' still counts: {reason}")
    return transient


def _strict_int(value: Any) -> bool:
    """An int that is not a bool (bool is an int subclass in Python)."""
    return isinstance(value, int) and not isinstance(value, bool)


def trim_rule_failures(snapshot: dict[str, Any]) -> dict[str, Any]:
    """NAN-5958: keep only what the gate needs from each failing rule (no
    rule names or error text in the journal beyond the failure class)."""
    rules = snapshot.pop("rule_failures", None)
    total = snapshot.pop("rule_failures_total", None)
    if not isinstance(rules, list) or not _strict_int(total):
        return snapshot
    kept: list[dict[str, Any]] = []
    for rule in rules[:RULE_FAILURES_SNAPSHOT_LIMIT]:
        if not isinstance(rule, dict):
            return snapshot
        error = rule.get("last_error")
        match = re.match(r"\[([a-z_:]{1,40})\]", error) if isinstance(error, str) else None
        kept.append({
            "last_error_at": rule.get("last_error_at") if isinstance(rule.get("last_error_at"), str) else None,
            "failing_since": rule.get("failing_since") if isinstance(rule.get("failing_since"), str) else None,
            # NAN-5958 review P2: an unknown value stays unknown (None), and
            # the gate treats it as still failing; never coerced to False.
            "failing_now": rule.get("failing_now") if isinstance(rule.get("failing_now"), bool) else None,
            "consecutive_failures": rule.get("consecutive_failures")
            if _strict_int(rule.get("consecutive_failures")) else None,
            "failure_class": match.group(1) if match else None,
        })
    snapshot["rule_failures"] = kept
    snapshot["rule_failures_total"] = total
    return snapshot


# NAN-6012: SIEM Health dimensions, with the weights the product's heuristic
# scorer uses for the overall score (nanosiem-core siem_health/analyzer.rs
# `fallback_report`), and the critical line (`HealthStatus::from_score`).
SIEM_HEALTH_DIMENSION_WEIGHTS: dict[str, float] = {
    "ingestion": 0.25, "parsing": 0.20, "enrichment": 0.15,
    "detection": 0.25, "alerting": 0.15,
}
SIEM_HEALTH_CRITICAL_BELOW = 50
# The dimensions the product can mark as having no data, and the neutral
# score its scorer gives them (`score_parsing` / `score_enrichment`).
SIEM_HEALTH_NO_DATA_CAPABLE = frozenset({"parsing", "enrichment"})
SIEM_HEALTH_NO_DATA_NEUTRAL = 50
# How far a dimension that was measured in the baseline may fall, alone and
# summed over all measured dimensions at the scorer's weights (overall score
# points), before the gate counts it as a regression (metric noise between
# two reports). Below the scorer's smallest silent penalty tier (10).
SIEM_HEALTH_DIMENSION_TOLERANCE = 5
SIEM_HEALTH_MEASURED_DROP_TOLERANCE = 2.5


def normalize_dimension_evidence(snapshot: dict[str, Any]) -> dict[str, Any]:
    """NAN-6012: reduce the report's dimension data to what the gate needs.

    `dimensions` keeps the five dimension scores (None when a report has no
    score for one). `no_data_dimensions` is the set of dimensions the report
    had no data to score (they get a neutral score, not a measured one):

    * from the report's own `metrics.no_data_dimensions` marker when present;
    * for reports written before the marker existed (the baseline of an
      upgrade from an older release), from the same metrics the product's
      scorer checks: parsing has no field coverage and no lowercase invariant
      violations; enrichment saw no events in the last 24 hours.

    Anything missing or malformed leaves `no_data_dimensions` as None, and the
    gate then counts every dimension as measured (never more permissive).
    """
    raw_scores = snapshot.pop("dimensions", None)
    marker = snapshot.pop("no_data_marker", None)
    legacy = snapshot.pop("no_data_legacy", None)
    snapshot.pop("no_data_dimensions", None)
    if isinstance(raw_scores, dict):
        snapshot["dimensions"] = {
            name: raw_scores.get(name) if _strict_int(raw_scores.get(name)) else None
            for name in SIEM_HEALTH_DIMENSION_WEIGHTS
        }
    no_data: list[str] | None = None
    if marker is not None:
        if isinstance(marker, list) and all(
            isinstance(name, str) and name in SIEM_HEALTH_NO_DATA_CAPABLE for name in marker
        ):
            no_data = sorted(set(marker))
    elif isinstance(legacy, dict):
        coverage = legacy.get("parsing_field_coverage")
        # The query reports 0 for a report written before NAN-1643 (no
        # violations list; the product reads that as empty) and NULL for a
        # malformed one.
        violations = legacy.get("parsing_invariant_violations")
        events = legacy.get("enrichment_events_24h")
        if _strict_int(coverage) and _strict_int(violations) and _strict_int(events):
            no_data = []
            if coverage == 0 and violations == 0:
                no_data.append("parsing")
            if events == 0:
                no_data.append("enrichment")
    if no_data is not None:
        snapshot["no_data_dimensions"] = sorted(no_data)
    return snapshot


def _weighted_score(scores: dict[str, int]) -> int:
    """The overall score the product's heuristic scorer gives these
    dimension scores (it truncates toward zero, like Rust's `as i32`)."""
    return int(sum(weight * scores[name] for name, weight in SIEM_HEALTH_DIMENSION_WEIGHTS.items()))


def _scored_report(snapshot: dict[str, Any]) -> dict[str, int] | None:
    """The report's five dimension scores, when its overall score is exactly
    the weighted sum of them (so no AI judgment and no finding cap moved it),
    else None."""
    scores = snapshot.get("dimensions")
    overall = snapshot.get("score")
    if not isinstance(scores, dict) or not _strict_int(overall) or not 0 <= overall <= 100:
        return None
    clean: dict[str, int] = {}
    for name in SIEM_HEALTH_DIMENSION_WEIGHTS:
        value = scores.get(name)
        if not _strict_int(value) or not 0 <= value <= 100:
            return None
        clean[name] = value
    if _weighted_score(clean) != overall:
        return None
    return clean


def no_data_status_drop(
    before: dict[str, Any], after: dict[str, Any],
) -> dict[str, list[str]] | None:
    """NAN-6012: is a warning-to-critical drop explained only by dimensions
    that had no data in the baseline?

    Returns None when the reports do not carry the evidence, or when either
    overall score is not the plain weighted sum of its dimensions (an AI
    judgment or a finding cap): the gate then behaves as it did before.
    Otherwise returns `measured`: reasons the drop is not explained (a
    measured dimension fell beyond the tolerance, or the no-data dimensions
    do not account for crossing the critical line); and `no_data`: baseline
    no-data dimensions that fell. The drop is explained only when `measured`
    is empty and `no_data` is not.
    """
    if before.get("status") != "warning":
        return None
    no_data = before.get("no_data_dimensions")
    if not isinstance(no_data, list) or not set(no_data) <= SIEM_HEALTH_NO_DATA_CAPABLE:
        return None
    before_scores, after_scores = _scored_report(before), _scored_report(after)
    if before_scores is None or after_scores is None:
        return None
    measured: list[str] = []
    no_data_drops: list[str] = []
    no_data_points = 0.0
    measured_points = 0.0
    for name, weight in SIEM_HEALTH_DIMENSION_WEIGHTS.items():
        old, new = before_scores[name], after_scores[name]
        if new >= old:
            continue
        if name in no_data:
            no_data_drops.append(f"{name} {old} to {new}")
            # Credit at most the neutral placeholder's worth (an AI-scored
            # baseline may have given a no-data dimension 100).
            no_data_points += weight * max(0, min(old, SIEM_HEALTH_NO_DATA_NEUTRAL) - new)
        else:
            measured_points += weight * (old - new)
            if old - new > SIEM_HEALTH_DIMENSION_TOLERANCE:
                measured.append(f"{name} {old} to {new}")
    if measured_points > SIEM_HEALTH_MEASURED_DROP_TOLERANCE and not measured:
        measured.append(
            f"measured dimensions together cost {measured_points:.1f} overall points"
        )
    if not measured and no_data_drops:
        # The no-data drops alone must take the baseline across the critical
        # line, and undoing them must lift the new report out of it.
        if before["score"] - no_data_points >= SIEM_HEALTH_CRITICAL_BELOW:
            measured.append(
                "the dimensions that had no data before the upgrade do not explain "
                "the drop to critical on their own"
            )
        elif after["score"] + no_data_points < SIEM_HEALTH_CRITICAL_BELOW:
            measured.append(
                f"overall score would still be critical ({int(after['score'] + no_data_points)}) "
                "without the dimensions that had no data before the upgrade"
            )
    return {"measured": measured, "no_data": no_data_drops}


def upgrade_rollout_windows(
    events: Sequence[dict[str, Any]],
    *,
    settle_seconds: int = RESUME_RESTART_SETTLE_SECONDS,
) -> tuple[dt.datetime | None, dt.datetime | None, list[tuple[dt.datetime, dt.datetime]]]:
    """The upgrade's own maintenance windows, all bounded: the run's first
    step to the first start of the SIEM Health check, plus each resume's
    nano-jobs restart, from the request to `settle_seconds` after the
    restart finished (`siem_health_refresh_restarted`). A request whose
    restart never completed opens no window (NAN-5958 review P1: an
    open-ended "until now" window let a later --resume excuse steady-state
    failures that happened long after the upgrade)."""
    def first_start(predicate: Callable[[str], bool]) -> dt.datetime | None:
        for event in events:
            if event.get("event") == "step_started" and predicate(str(event.get("step", ""))):
                return _parse_report_time(event.get("at"))
        return None

    settle = dt.timedelta(seconds=settle_seconds)
    extra: list[tuple[dt.datetime, dt.datetime]] = []
    requested: dt.datetime | None = None
    for event in events:
        kind = event.get("event")
        if kind == "siem_health_refresh_requested":
            requested = _parse_report_time(event.get("at"))
        elif kind == "siem_health_refresh_restarted" and requested is not None:
            restarted = _parse_report_time(event.get("at"))
            if restarted is not None and restarted >= requested:
                extra.append((requested, restarted + settle))
            requested = None
    return first_start(lambda step: True), first_start(lambda step: step == SIEM_HEALTH_STEP), extra


# NAN-5976: SIEM Health reads `system.errors` over 24 hours, so a ClickHouse
# error the gate already called an upgrade transient kept the product's own
# report CRITICAL for a day. The upgrade records the SAME windows the gate
# uses for error counters (upgrade_rollout_windows with the dictionary-reload
# settle) plus its pre-upgrade baseline in PostgreSQL
# (`upgrade_rollout_windows`, migration 405); SIEM Health applies the gate's
# rule to them (nanosiem-core siem_health/upgrade_transients.rs).
ROLLOUT_WINDOW_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
ROLLOUT_WINDOWS_MAX = 64


ROLLOUT_CLOCK_READ_MAX_SECONDS = 10


def rollout_window_record(
    events: Sequence[dict[str, Any]], baseline: dict[str, Any] | None,
    *, clickhouse_now: dt.datetime, read_started: dt.datetime, read_finished: dt.datetime,
) -> dict[str, Any] | None:
    """The record SIEM Health reads, or None while the main window is not
    known yet (before the SIEM Health check has started) or ClickHouse's
    clock could not be tied to this host's.

    The bounds are moved onto ClickHouse's clock (review r2: SIEM Health then
    compares them with `last_error_time` directly, no other clock involved).
    `clickhouse_now` was read between `read_started` and `read_finished` on
    this host; each start uses the earliest and each end the latest possible
    pairing, so the uncertainty only ever shrinks a window."""
    start, end, extra = upgrade_rollout_windows(
        events, settle_seconds=RESUME_DICTIONARY_RELOAD_SETTLE_SECONDS,
    )
    if start is None or end is None or end < start:
        return None
    spread = (read_finished - read_started).total_seconds()
    if spread < 0 or spread > ROLLOUT_CLOCK_READ_MAX_SECONDS:
        return None
    windows = [(start, end), *[(a, b) for a, b in extra if b >= a]][:ROLLOUT_WINDOWS_MAX]
    converted = []
    for a, b in windows:
        a_ch = clickhouse_now + (a - read_started)
        b_ch = clickhouse_now + (b - read_finished)
        if b_ch < a_ch:
            continue
        converted.append([
            a_ch.astimezone(dt.timezone.utc).isoformat(), b_ch.astimezone(dt.timezone.utc).isoformat(),
        ])
    if not converted:
        return None
    return {
        "clock": "clickhouse",
        "windows": converted,
        "clickhouse_errors_before": _rollout_baseline(baseline),
    }


def _rollout_baseline(baseline: dict[str, Any] | None) -> dict[str, Any] | None:
    """The gate's baseline in the shape SIEM Health parses, or None (a window
    without a baseline never excuses an error, as in the gate)."""
    if not isinstance(baseline, dict):
        return None
    captured = _parse_report_time(baseline.get("captured_at"))
    errors = baseline.get("errors")
    if captured is None or not isinstance(errors, dict):
        return None
    kept: dict[str, Any] = {}
    for name, entry in errors.items():
        if name not in TRANSIENT_ERROR_NAMES or not isinstance(entry, dict):
            return None
        last = _parse_report_time(entry.get("last_at"))
        value = entry.get("value")
        kept[name] = {
            "value": value if isinstance(value, int) and value >= 0 else 0,
            "last_at": last.astimezone(dt.timezone.utc).isoformat() if last else None,
        }
    return {"captured_at": captured.astimezone(dt.timezone.utc).isoformat(), "errors": kept}


def rollout_windows_sql(run_id: str, record: dict[str, Any]) -> str:
    """Add this run's windows; never replace or extend what is stored.

    Every value is validated and re-rendered here; the baseline JSON travels
    hex-encoded, so no quoting can break out of the statement. Inserts only
    (ON CONFLICT DO NOTHING): a stored window is never changed. Nothing is
    added once SIEM Health froze the run (`error_scored_at`), or, when the
    run already has windows, once any SIEM Health report since the run
    started (estimated on PostgreSQL's clock and widened by a minute) scored
    a ClickHouse error counter (review r2 P2-3: a later window must never
    excuse an error a report already counted)."""
    if not ROLLOUT_WINDOW_RUN_ID.fullmatch(run_id):
        raise UpgradeError("upgrade run id is invalid")
    if record.get("clock") != "clickhouse":
        raise UpgradeError("upgrade rollout window record is not on ClickHouse's clock")
    windows = record.get("windows")
    if not isinstance(windows, list) or not windows or len(windows) > ROLLOUT_WINDOWS_MAX:
        raise UpgradeError("upgrade rollout windows are invalid")
    baseline = _rollout_baseline(record.get("clickhouse_errors_before"))
    baseline_sql = (
        "convert_from(decode('"
        + json.dumps(baseline, sort_keys=True, separators=(",", ":")).encode("utf-8").hex()
        + "', 'hex'), 'UTF8')::jsonb"
        if baseline is not None else "NULL::jsonb"
    )
    values: list[str] = []
    seen: set[str] = set()
    for window in windows:
        if not isinstance(window, list) or len(window) != 2:
            raise UpgradeError("upgrade rollout window is invalid")
        start, end = (_parse_report_time(window[0]), _parse_report_time(window[1]))
        if start is None or end is None or end < start:
            raise UpgradeError("upgrade rollout window is invalid")
        start_text = start.astimezone(dt.timezone.utc).isoformat()
        end_text = end.astimezone(dt.timezone.utc).isoformat()
        if start_text in seen:
            continue
        seen.add(start_text)
        values.append(
            f"('{run_id}', '{start_text}'::timestamptz, '{end_text}'::timestamptz, {baseline_sql})"
        )
    scored = (
        "COALESCE(((h.metrics::jsonb)->'ingestion'->'insert_integrity'->>'memory_limit_errors')::bigint, 0) > 0 "
        "OR COALESCE(((h.metrics::jsonb)->'ingestion'->'insert_integrity'->>'cache_dictionary_update_fails')::bigint, 0) > 0"
    )
    run_started = (
        "(SELECT r.recorded_at - (r.ends_at - r.starts_at) - interval '60 seconds' "
        f"FROM upgrade_rollout_windows r WHERE r.run_id = '{run_id}' ORDER BY r.starts_at LIMIT 1)"
    )
    return (
        "BEGIN; "
        "INSERT INTO upgrade_rollout_windows (run_id, starts_at, ends_at, clickhouse_errors_before) "
        f"SELECT v.run_id, v.starts_at, v.ends_at, v.baseline FROM (VALUES {', '.join(values)}) "
        "AS v(run_id, starts_at, ends_at, baseline) "
        f"WHERE NOT EXISTS (SELECT 1 FROM upgrade_rollout_windows f WHERE f.run_id = '{run_id}' "
        "AND f.error_scored_at IS NOT NULL) "
        # A window overlapping one already stored (the same window converted
        # again with a second of clock-read jitter, or a longer version of
        # it) is never added: stored windows are never extended.
        "AND NOT EXISTS (SELECT 1 FROM upgrade_rollout_windows o WHERE o.run_id = v.run_id "
        "AND o.starts_at <= v.ends_at AND v.starts_at <= o.ends_at) "
        f"AND (NOT EXISTS (SELECT 1 FROM upgrade_rollout_windows e WHERE e.run_id = '{run_id}') "
        f"OR NOT EXISTS (SELECT 1 FROM siem_health_reports h WHERE h.created_at >= {run_started} "
        f"AND ({scored}))) "
        "ON CONFLICT (run_id, starts_at) DO NOTHING; "
        "DELETE FROM upgrade_rollout_windows WHERE ends_at < now() - interval '30 days'; "
        "COMMIT;"
    )


def rollout_error_findings(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    """NAN-5976 review P2-3: new ClickHouse error-counter findings in the
    report the gate read, at ANY status (one MEMORY_LIMIT_EXCEEDED costs a
    healthy install 5 points and can flip it to warning). Such a report was
    written before the rollout window was recorded, so a fresh one is asked
    for; that only regenerates the report and never excuses anything."""
    return sorted(
        signature
        for signature in siem_health_finding_signatures(after) - siem_health_finding_signatures(before)
        if transient_error_name(signature) is not None
    )


def refresh_report_after_rollout_errors(
    executors: Sequence[Any], *, on_requested: Callable[[], None],
) -> bool:
    """NAN-5976: the report the gate just read counts a ClickHouse error from
    the rollout (it was written before the window was recorded), and SIEM
    Health writes the next one only every 12 hours. Ask for a fresh one the
    same credential-free way a --resume does (restart nano-jobs; its scheduler
    reports about 5 minutes later) and do not wait for it.

    This restart opens NO window (review r2 P2-3): it is journaled as its own
    event, not the resume's requested/restarted pair, so anything it causes is
    counted. Best effort: the upgrade has already passed."""
    on_requested()
    restarted = False
    for executor in executors:
        try:
            restarted = bool(executor.request_siem_health_report().get("restarted")) or restarted
        except Exception as error:  # noqa: BLE001 - never fails a finished upgrade
            eprint(f"note: could not request a fresh SIEM Health report: {str(error)[:300]}")
    if restarted:
        eprint(
            "note: the latest SIEM Health report still counts a ClickHouse error from the "
            "upgrade's own restart; a fresh report that leaves it out of the score runs in "
            "about 5 minutes"
        )
    return restarted


def _leading_count(title: Any) -> int | None:
    match = re.match(r"\s*(\d+)\b", title) if isinstance(title, str) else None
    return int(match.group(1)) if match else None


def postgres_window_start(events: Sequence[dict[str, Any]]) -> dt.datetime | None:
    """NAN-6046 review r2 P2-2: the upgrade's start on PostgreSQL's clock,
    or None (nothing then counts as pre-existing). Only a reading journaled
    BEFORE the run's first step counts: it is then at or before PostgreSQL's
    time of every error the upgrade could cause, whatever the hosts' skew."""
    for event in events:
        kind = event.get("event")
        if kind == "step_started":
            return None
        if kind == POSTGRES_CLOCK_EVENT:
            return _parse_report_time(event.get("postgres_now"))
    return None


def recovered_rule_failures_verdict(
    before: dict[str, Any],
    after: dict[str, Any],
    events: Sequence[dict[str, Any]],
) -> tuple[str, str] | None:
    """The verdict on the "rules failed ... and have since recovered"
    finding, judged RULE BY RULE: ("excused", summary note), ("counts",
    reason), or None when the report it applies to is not critical or has no
    such finding.

    NAN-6046: the finding's title loses its count in the signature ("1" and
    "2 detection rule(s) ..." are the same finding), and the "before" report
    can be 12 hours old. So subtracting titles both blamed the upgrade for a
    rule that failed in those hours (CT122 RC3: a 14:52 failure, the upgrade
    at 15:28) and, when "before" already had the title, hid every new
    failure behind it (a "[crash]" or "[deterministic]" after the upgrade).
    Whenever `after` has the finding, each rule it lists is judged on its own:

    * pre-existing, not counted: it is not failing now, has no failure
      streak (`failing_since` is empty: it recovered), and its last error is
      before the upgrade started, judged on PostgreSQL's clock (the reading
      journaled just before the first step, the backup; none, none is);
    * otherwise it must meet the NAN-5958 rule unchanged (recovered, a
      transient error, inside the upgrade's own window), or the finding
      counts, even when `before` had the same title.

    Fail-closed: either report's rule list truncated, totals that do not add
    up, an unknown window, and any unknown or invalid value keep it."""
    if str(after.get("status", "")) != "critical":
        return None
    if RECOVERED_RULE_FAILURES_SIGNATURE not in siem_health_finding_signatures(after):
        return None

    def keep(reason: str) -> tuple[str, str]:
        return "counts", reason

    rules, total = after.get("rule_failures"), after.get("rule_failures_total")
    if not isinstance(rules, list) or not _strict_int(total) or not rules:
        return keep("the report does not list the failing rules")
    if total != len(rules):
        return keep(f"the report lists {len(rules)} of {total} failing rules")
    for finding in after.get("findings", []) or []:
        if not isinstance(finding, dict):
            continue
        if siem_health_finding_signatures({"findings": [finding]}) == {RECOVERED_RULE_FAILURES_SIGNATURE}:
            count = _leading_count(finding.get("title"))
            if count is not None and count != total:
                return keep(f"the finding counts {count} rules but the report lists {total}")
    if "rule_failures" in before or "rule_failures_total" in before:
        before_rules, before_total = before.get("rule_failures"), before.get("rule_failures_total")
        if not isinstance(before_rules, list) or not _strict_int(before_total) \
                or before_total != len(before_rules):
            return keep("the report from before the upgrade does not list all of its failing rules")
    window_start, window_end, extra = upgrade_rollout_windows(events)
    if window_start is None or window_end is None:
        return keep("the upgrade rollout window is unknown")
    # Pre-existing is judged on PostgreSQL's clock only (review r2 P2-2).
    pg_start = postgres_window_start(events)
    last_seen: dt.datetime | None = None
    counted = 0
    for rule in rules:
        if not isinstance(rule, dict):
            return keep("a failing rule entry is invalid")
        streak = rule.get("consecutive_failures")
        if rule.get("failing_now") is not False or not _strict_int(streak) or streak != 0:
            return keep("a rule has not recovered")
        at = _parse_report_time(rule.get("last_error_at"))
        if at is None:
            return keep("a rule's last error time is unknown")
        # Review r2 P2-1: a rule with a failure start has not recovered (an
        # unsettled "[crash?]" suspect awaiting its isolated rerun), however
        # old its error: never pre-existing. Every recovery clears it.
        if rule.get("failing_since") is not None:
            return keep("a rule has not recovered")
        if pg_start is not None and at < pg_start:
            continue  # pre-existing: it failed before the upgrade started
        # NAN-5958, unchanged.
        if rule.get("failure_class") != "transient":
            return keep(f"a rule failed with a {rule.get('failure_class') or 'unclassified'} error")
        inside = window_start <= at <= window_end or any(start <= at <= end for start, end in extra)
        if not inside:
            return keep(f"a rule failed at {_hhmmss(at)}, outside the upgrade's own window")
        counted += 1
        last_seen = at if last_seen is None or at > last_seen else last_seen
    earlier = len(rules) - counted
    parts: list[str] = []
    if counted:
        assert last_seen is not None
        parts.append(
            f"{counted} detection rule(s) failed with a transient error while the upgrade "
            f"restarted services (last at {_hhmmss(last_seen)}) and have since recovered"
        )
    if earlier:
        assert pg_start is not None
        parts.append(
            f"{earlier} detection rule(s) failed before the upgrade started "
            f"({_hhmmss(pg_start)}) and have since recovered"
        )
    return "excused", "; ".join(parts)


def recovered_rule_failure_transients(
    before: dict[str, Any],
    after: dict[str, Any],
    events: Sequence[dict[str, Any]],
    *,
    now: Callable[[], dt.datetime] = lambda: dt.datetime.now(dt.timezone.utc),
) -> dict[str, str]:
    """NAN-5958 / NAN-6046: the recovered-rule-failures finding as an upgrade
    transient (signature -> summary note) when `recovered_rule_failures_verdict`
    excuses it; otherwise nothing, with a note saying why it still counts."""
    verdict = recovered_rule_failures_verdict(before, after, events)
    if verdict is None:
        return {}
    kind, text = verdict
    if kind != "excused":
        eprint(f"note: SIEM Health finding '{RECOVERED_RULE_FAILURES_SIGNATURE}' still counts: {text}")
        return {}
    return {RECOVERED_RULE_FAILURES_SIGNATURE: text}


def recovered_rule_failures_counted(
    before: dict[str, Any], after: dict[str, Any], events: Sequence[dict[str, Any]],
) -> list[str]:
    """NAN-6046: the finding when its per-rule verdict counts it, so the gate
    counts it even when `before` already had the same title."""
    verdict = recovered_rule_failures_verdict(before, after, events)
    return [RECOVERED_RULE_FAILURES_SIGNATURE] if verdict is not None and verdict[0] == "counts" else []


def transient_error_name(signature: str) -> str | None:
    """The `system.errors` name behind a finding signature, if it is one."""
    if signature in TRANSIENT_ERROR_FINDINGS:
        return TRANSIENT_ERROR_FINDINGS[signature]
    # AI-written titles vary; only an explicit error name maps.
    if "memory_limit_exceeded" in signature:
        return "MEMORY_LIMIT_EXCEEDED"
    if "cache_dictionary_update_fail" in signature:
        return "CACHE_DICTIONARY_UPDATE_FAIL"
    return None


def _finding_priorities(snapshot: dict[str, Any]) -> dict[str, int]:
    ranks: dict[str, int] = {}
    for finding in snapshot.get("findings", []) or []:
        if not isinstance(finding, dict):
            continue
        signature = next(iter(siem_health_finding_signatures({"findings": [finding]})))
        rank = _PRIORITY_RANK.get(str(finding.get("priority", "")).lower(), 0)
        ranks[signature] = max(rank, ranks.get(signature, 0))
    return ranks


def _hhmmss(moment: dt.datetime) -> str:
    return moment.astimezone(dt.timezone.utc).strftime("%H:%M:%SZ")


def classify_transient_errors(
    signatures: Iterable[str],
    baseline: dict[str, Any] | None,
    current: dict[str, dict[str, Any]] | None,
    window_start: dt.datetime | None,
    window_end: dt.datetime | None,
    now: dt.datetime,
    quiet_seconds: int = TRANSIENT_ERROR_QUIET_SECONDS,
    extra_windows: Sequence[tuple[dt.datetime, dt.datetime]] = (),
    *,
    failed_dictionaries: int = 0,
) -> tuple[dict[str, str], dict[str, str], float]:
    """NAN-5528: split new error-counter findings into upgrade transients.

    Returns (transient signature -> summary note, kept signature -> why it
    still counts, seconds to wait before a pending one can be decided).

    A finding is transient only when ALL hold: the pre-upgrade baseline shows
    no activity of that error in the 24 h before the upgrade; every current
    occurrence falls inside the upgrade window (first step to the start of the
    SIEM Health check); and none has occurred for `quiet_seconds`. An error
    that was already happening, that happened outside the window, or that is
    still happening keeps failing the gate."""
    transient: dict[str, str] = {}
    kept: dict[str, str] = {}
    wait = 0.0
    baseline_errors = (baseline or {}).get("errors") if isinstance(baseline, dict) else None
    baseline_at = _parse_report_time((baseline or {}).get("captured_at")) if baseline else None
    for signature in sorted(set(signatures)):
        name = transient_error_name(signature)
        if name is None:
            continue
        if not isinstance(baseline_errors, dict) or baseline_at is None:
            kept[signature] = "no pre-upgrade ClickHouse error baseline to compare with"
            continue
        if window_start is None or window_end is None:
            kept[signature] = "the upgrade rollout window is unknown"
            continue
        if current is None:
            kept[signature] = "ClickHouse system.errors could not be read"
            continue
        before = baseline_errors.get(name) or {}
        before_last = _parse_report_time(before.get("last_at"))
        if before_last is not None and baseline_at - before_last <= dt.timedelta(hours=24):
            kept[signature] = (
                f"{name} was already occurring before the upgrade "
                f"(last at {_hhmmss(before_last)})"
            )
            continue
        if failed_dictionaries:
            kept[signature] = (
                f"{failed_dictionaries} ClickHouse dictionaries are still failing to load"
            )
            continue
        entry = current.get(name) or {}
        last = _parse_report_time(entry.get("last_at"))
        if last is None:
            kept[signature] = f"no {name} occurrences remain to attribute to the upgrade"
            continue
        in_refresh = any(start <= last <= end for start, end in extra_windows)
        if last < window_start:
            kept[signature] = f"{name} occurred at {_hhmmss(last)}, before the upgrade started"
            continue
        if last > window_end and not in_refresh:
            kept[signature] = (
                f"{name} continued after the rollout (last at {_hhmmss(last)})"
            )
            continue
        silent = (now - last).total_seconds()
        if silent < quiet_seconds:
            wait = max(wait, quiet_seconds - silent)
            kept[signature] = f"{name} last occurred {int(silent)}s ago; waiting for it to stay quiet"
            continue
        count = int(entry.get("value") or 0)
        before_value = int(before.get("value") or 0)
        if 0 < before_value <= count:
            count -= before_value
        transient[signature] = (
            f"{count} {name} during the upgrade rollout "
            f"(last at {_hhmmss(last)}), none since"
        )
    return transient, kept, wait


def merge_clickhouse_error_counters(
    per_node: Iterable[dict[str, Any]], now: dt.datetime,
) -> dict[str, Any]:
    """Fold per-host `system.errors` totals into one snapshot: summed counts
    and the most recent occurrence, as coordinator UTC times."""
    errors: dict[str, dict[str, Any]] = {}
    failed_dictionaries = 0
    for counters in per_node:
        counters = dict(counters)
        failed = counters.pop(FAILED_DICTIONARIES_KEY, 0)
        if not isinstance(failed, int) or failed < 0:
            raise UpgradeError("ClickHouse failed-dictionary count is invalid")
        failed_dictionaries += failed
        for name, entry in counters.items():
            if name not in TRANSIENT_ERROR_NAMES or not isinstance(entry, dict):
                raise UpgradeError("ClickHouse error counters are invalid")
            value, age = entry.get("value"), entry.get("age_seconds")
            if not isinstance(value, int) or not isinstance(age, int) or value < 0 or age < 0:
                raise UpgradeError("ClickHouse error counters are invalid")
            last = (now - dt.timedelta(seconds=age)).replace(microsecond=0)
            merged = errors.setdefault(name, {"value": 0, "last_at": None})
            merged["value"] += value
            previous = _parse_report_time(merged["last_at"])
            if previous is None or last > previous:
                merged["last_at"] = last.isoformat().replace("+00:00", "Z")
    return {
        "captured_at": now.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "errors": errors, FAILED_DICTIONARIES_KEY: failed_dictionaries,
    }


def read_clickhouse_error_counters(
    readers: Iterable[Callable[[], dict[str, Any]]],
    now: Callable[[], dt.datetime] = lambda: dt.datetime.now(dt.timezone.utc),
) -> dict[str, Any] | None:
    """Best effort: None when any ClickHouse host cannot be read, which makes
    the gate keep every error-counter finding (never more permissive)."""
    try:
        per_node = [reader() for reader in readers]
        return merge_clickhouse_error_counters(per_node, now())
    except Exception as error:  # noqa: BLE001 - a missing probe only narrows the gate
        eprint(f"note: ClickHouse error counters unavailable ({str(error)[:200]})")
        return None


def gate_siem_health_regressions(
    before: dict[str, Any], after: dict[str, Any], override_reason: str | None = None,
    transient: dict[str, str] | None = None, counted: Iterable[str] = (),
) -> dict[str, Any]:
    before_status = str(before.get("status", "not-present"))
    after_status = str(after.get("status", "not-present"))
    transient = dict(transient or {})
    regressions: list[str] = []
    excused: list[str] = []
    no_data_notes: list[str] = []
    if after_status == "critical":
        after_signatures = siem_health_finding_signatures(after)
        new_findings = sorted(
            (after_signatures - siem_health_finding_signatures(before))
            # NAN-6046: a finding judged per rule counts even when `before`
            # had the same (count-stripped) title.
            | {signature for signature in counted if signature in after_signatures}
        )
        excused = [finding for finding in new_findings if finding in transient]
        remaining = [finding for finding in new_findings if finding not in transient]
        if before_status != "critical":
            # The status worsening is excused only when it is fully explained
            # by upgrade transients: no other new finding and no pre-existing
            # finding that rose in priority.
            before_ranks = _finding_priorities(before)
            worsened = [
                signature for signature, rank in _finding_priorities(after).items()
                if signature in before_ranks and rank > before_ranks[signature]
            ]
            # NAN-6012: with no new or worsened finding, a drop caused only by
            # dimensions the baseline had no data for (a quiet install scores
            # them a neutral 50; the first real data scores them for real) is
            # not a regression. A measured dimension that fell still is.
            drop = None if (remaining or worsened or excused) else no_data_status_drop(before, after)
            if drop is not None and drop["no_data"] and not drop["measured"]:
                no_data_notes = drop["no_data"]
            elif remaining or worsened or not excused:
                regressions.append(f"status worsened from {before_status} to critical")
                if worsened:
                    regressions.append(
                        f"pre-existing findings worsened: {', '.join(sorted(worsened))}"
                    )
                if drop is not None and drop["measured"]:
                    regressions.append(
                        f"measured SIEM Health dimensions dropped: {', '.join(drop['measured'])}"
                    )
        if remaining:
            regressions.append(f"new critical-report findings: {', '.join(remaining)}")
    if regressions and not override_reason:
        raise UpgradeError(
            "SIEM Health regressed after upgrade: " + "; ".join(regressions)
            + ". " + SIEM_HEALTH_RESUME_ADVICE
        )
    return {
        "before": before,
        "after": after,
        "regressions": regressions,
        "transient": [transient[finding] for finding in excused],
        "no_data_dimensions": no_data_notes,
        "override": bool(regressions and override_reason),
    }


def check_backup_output_writable(output: pathlib.Path) -> str:
    """NAN-5285 (v2.0.13 retest F1): the upgrade's backup writes each
    component's archive on the host that owns it (the PostgreSQL dump on the
    current leader, wherever it is), under ``--backup-output``. A parent that
    exists only on the coordinator passed the dry run and then stopped the real
    run at ``backup:consistent-set`` with ``mkdir: Permission denied``.

    Passes when ``output`` is a writable directory, or when its nearest
    existing ancestor is a directory this user can create entries in (the
    backup's own ``mkdir -p`` will then succeed). Otherwise raises with the
    exact command that fixes this host."""
    output = pathlib.Path(output)
    if not output.is_absolute():
        output = pathlib.Path.cwd() / output
    ancestor = output
    while not ancestor.exists() and ancestor != ancestor.parent:
        ancestor = ancestor.parent
    try:
        import grp
        import pwd
        user = pwd.getpwuid(os.getuid()).pw_name
        group = grp.getgrgid(os.getgid()).gr_name
    except (ImportError, KeyError):
        user, group = str(os.getuid()), str(os.getgid())
    fix_dir = output if ancestor == output else output.parent
    fix = (
        f"on this host run: sudo install -d -o {user} -g {group} -m 0700 {fix_dir} "
        "(create it on every postgres host: the backup is written on the "
        "PostgreSQL leader, which can be any of them)"
    )
    if not ancestor.is_dir():
        raise UpgradeError(f"backup output {output}: {ancestor} is not a directory; {fix}")
    if not os.access(ancestor, os.W_OK | os.X_OK):
        raise UpgradeError(
            f"backup output {output}: {ancestor} is not writable by {user}; {fix}"
        )
    if ancestor == output:
        return f"{output} is writable"
    return f"{output} will be created under {ancestor}"


# NAN-6132: the upgrade's backup step runs `scripts/nano backup --key-file KEY`
# with NANO_BACKUP_SIGNING_KEY from the same environment. These helpers run
# the same key checks in preflight (dry run included), so a key the backup
# would refuse fails before anything changes, with the fix spelled out. They
# never print, log or return key material: openssl output is compared in
# memory and dropped.
BACKUP_KEYS_DIR = ".nano-backup/keys"


def _this_user() -> str:
    try:
        import pwd
        return pwd.getpwuid(os.getuid()).pw_name
    except (ImportError, KeyError):
        return str(os.getuid())


def _owner_name(uid: int) -> str:
    try:
        import pwd
        return pwd.getpwuid(uid).pw_name
    except (ImportError, KeyError):
        return f"uid {uid}"


def _openssl(arguments: Sequence[str]) -> subprocess.CompletedProcess[bytes]:
    """openssl with no terminal: stdin is /dev/null and an encrypted private
    key gets an empty passphrase instead of a prompt (an unattended backup
    cannot answer one either). The caller never prints the output."""
    try:
        return subprocess.run(
            ["openssl", *arguments], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60, check=False,
        )
    except FileNotFoundError as error:
        raise UpgradeError(
            "OpenSSL is not installed on this host, and the backup needs it. "
            "Install it (for example: sudo apt-get install openssl), then run the upgrade again"
        ) from error
    except subprocess.TimeoutExpired as error:
        raise UpgradeError("openssl did not answer within 60 seconds while reading the backup key") from error


def _has_certificate(path: pathlib.Path) -> bool:
    return _openssl(["x509", "-in", str(path), "-noout"]).returncode == 0


def _has_private_key(path: pathlib.Path) -> bool:
    return _openssl(["pkey", "-in", str(path), "-noout", "-passin", "pass:"]).returncode == 0


def _private_key_matches_certificate(path: pathlib.Path) -> bool:
    """Whether the file's first private key belongs to its first certificate
    (scripts/nano signs with that key and ships that certificate)."""
    private = _openssl(["pkey", "-in", str(path), "-pubout", "-passin", "pass:"])
    public = _openssl(["x509", "-in", str(path), "-pubkey", "-noout"])
    return (
        private.returncode == 0 and public.returncode == 0
        and private.stdout.strip() != b"" and private.stdout.strip() == public.stdout.strip()
    )


def looks_like_key_text(value: str) -> bool:
    """NAN-6132 review P1-2: a value that is key or certificate text rather
    than a path (pasted with $(cat ...)). Never echo such a value."""
    return (
        "-----BEGIN" in value or "-----END" in value
        or any(character in value for character in "\n\r\x00") or len(value) > 4096
    )


def not_a_path_error(label: str, how_to_pass: str) -> UpgradeError:
    return UpgradeError(
        f"the value given for {label} is not a file path: it looks like key text. Pass the path to "
        f"the key file instead ({how_to_pass}). The value is not shown here"
    )


def _require_private_0600_file(path: pathlib.Path, label: str, how_to_pass: str) -> None:
    """scripts/nano validate_regular_0600, with the fix in the message: a
    regular file (not a symbolic link), owned by the user the upgrade runs
    as, mode 600."""
    if looks_like_key_text(str(path)):
        raise not_a_path_error(label, how_to_pass)
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise UpgradeError(
            f"{label} was not found at {path}. Check the path ({how_to_pass}). "
            "If the key is on another computer, copy it to this server first"
        ) from None
    except OSError as error:
        raise UpgradeError(
            f"cannot read {label} at {path} ({error.strerror or error}). "
            f"Make sure {_this_user()} can open that folder"
        ) from None
    if stat.S_ISLNK(info.st_mode):
        raise UpgradeError(
            f"{label} at {path} is a symbolic link, and the backup refuses links. "
            "Pass the real file's path instead"
        )
    if not stat.S_ISREG(info.st_mode):
        raise UpgradeError(f"{label} at {path} is not a regular file. Pass the key file itself")
    user = _this_user()
    if info.st_uid != os.getuid():
        raise UpgradeError(
            f"{label} at {path} is owned by {_owner_name(info.st_uid)}, but the upgrade runs as {user}, "
            f"and the backup only uses a key its own user owns. Fix: sudo chown {user} {shlex.quote(str(path))} "
            f"&& sudo chmod 600 {shlex.quote(str(path))} (or run the upgrade as {_owner_name(info.st_uid)})"
        )
    mode = stat.S_IMODE(info.st_mode)
    if mode != 0o600:
        raise UpgradeError(
            f"{label} at {path} has mode {mode:o}, and the backup needs mode 600 (only {user} can read it). "
            f"Fix: chmod 600 {shlex.quote(str(path))}"
        )
    if not os.access(path, os.R_OK):
        raise UpgradeError(f"{user} cannot read {label} at {path}. Fix: chmod 600 {shlex.quote(str(path))}")


def check_backup_key(
    key: pathlib.Path, signing_key: str, install_dir: pathlib.Path,
) -> str:
    """NAN-6132: the checks `scripts/nano backup` runs on its key
    (validate_key_file KEY encrypt + resolve_signer), before anything changes.

    ``key`` is the path the backup step will get (already resolved, as the
    upgrade resolves it); ``signing_key`` is NANO_BACKUP_SIGNING_KEY exactly as
    the backup will read it (empty when unset). Returns a short PASS detail;
    raises UpgradeError with the fix. Never includes key material."""
    _require_private_0600_file(key, "the backup key", "--backup-key-file or NANO_BACKUP_KEY_FILE")
    if not _has_certificate(key):
        raise UpgradeError(
            f"the backup key at {key} has no PEM certificate, so the backup cannot encrypt to it. "
            "Pass the certificate file backups are encrypted to: with automatic backups that is "
            f"{install_dir / BACKUP_KEYS_DIR / 'recipient.crt'}"
        )
    if signing_key:
        signer = pathlib.Path(signing_key)
        _require_private_0600_file(signer, "the backup signing key (NANO_BACKUP_SIGNING_KEY)", "NANO_BACKUP_SIGNING_KEY")
        if not _has_private_key(signer):
            raise UpgradeError(
                f"the backup signing key at {signer} (NANO_BACKUP_SIGNING_KEY) has no usable private key "
                "(or it is protected by a passphrase, which the backup cannot enter). With automatic backups, "
                f"set NANO_BACKUP_SIGNING_KEY={shlex.quote(str(install_dir / BACKUP_KEYS_DIR / 'signing.pem'))}"
            )
        if not _has_certificate(signer):
            raise UpgradeError(
                f"the backup signing key at {signer} (NANO_BACKUP_SIGNING_KEY) has no certificate next to its "
                "private key. Use the signing.pem file that scripts/nano backup-keygen wrote; it holds both"
            )
        if not _private_key_matches_certificate(signer):
            raise UpgradeError(
                f"the private key in the backup signing key at {signer} (NANO_BACKUP_SIGNING_KEY) does not "
                "belong to the certificate in the same file, so restores could not verify the backup. Use the "
                "signing.pem file that scripts/nano backup-keygen wrote, unchanged"
            )
        return f"{key.name}: certificate present; signs with NANO_BACKUP_SIGNING_KEY ({signer.name})"
    if _has_private_key(key):
        if not _private_key_matches_certificate(key):
            raise UpgradeError(
                f"the private key in the backup key at {key} does not belong to the certificate in the same "
                "file, so restores could not verify the backup. Pass the file unchanged, as "
                "scripts/nano backup-keygen wrote it"
            )
        return f"{key.name}: certificate present; signs with its own private key"
    default_signer = install_dir / BACKUP_KEYS_DIR / "signing.pem"
    example = (
        f"NANO_BACKUP_SIGNING_KEY={shlex.quote(str(default_signer))}" if default_signer.is_file()
        else "NANO_BACKUP_SIGNING_KEY=<path to signing.pem>"
    )
    raise UpgradeError(
        f"the backup key at {key} holds only a certificate, so the backup also needs the signing key, and "
        "NANO_BACKUP_SIGNING_KEY is not set. Fix: put it in front of the command, for example "
        f"{example} scripts/nano upgrade ... --backup-key-file {shlex.quote(str(key))}"
    )


def missing_backup_key_detail(install_dir: pathlib.Path) -> str:
    """NAN-6132: the real run stops at the backup with "backup is mandatory"
    when no key is given; the dry run now says so first, with the command.
    Never suggests making a new key: the upgrade's backup must use the key
    the saved recovery key can restore (live docs: "Never make a new key for
    an upgrade")."""
    keys = install_dir / BACKUP_KEYS_DIR
    if (keys / "recipient.crt").is_file() and (keys / "signing.pem").is_file():
        how = (
            "This install has automatic backups, so add these to the upgrade command: "
            f"NANO_BACKUP_SIGNING_KEY={shlex.quote(str(keys / 'signing.pem'))} in front of scripts/nano upgrade, "
            f"and --backup-key-file {shlex.quote(str(keys / 'recipient.crt'))} after it"
        )
    else:
        how = (
            "Find the backup key this install already uses: a key made with scripts/nano backup-keygen "
            "--output is wherever you saved it (nano does not record where). Add it to the upgrade command "
            "with --backup-key-file <path to that key file>. Never make a new key for an upgrade: the "
            "upgrade's backup must use the same key as your other backups. If you cannot find your key, "
            "stop, do not upgrade, and contact nano support"
        )
    return (
        "no backup key was given, and the upgrade backs up PostgreSQL and the configuration before it "
        f"changes anything. {how}"
    )


def recovery_keys_left_on_host(
    install_dir: pathlib.Path, key_dirs: Iterable[pathlib.Path] = (),
) -> list[pathlib.Path]:
    """NAN-6135: recovery-key.pem files still next to a recipient.crt on this
    host (the install's key folder, and the folder of the key the upgrade was
    given). Best effort: a folder this user cannot read finds nothing."""
    found: list[pathlib.Path] = []
    for folder in [install_dir / BACKUP_KEYS_DIR, *key_dirs]:
        recovery = folder / "recovery-key.pem"
        with contextlib.suppress(OSError):
            if recovery.is_file() and (folder / "recipient.crt").exists() and recovery not in found:
                found.append(recovery)
    return found


# NAN-6135: the off-server copy check, the same commands as the live upgrade
# docs ("Find the backup key you already use"). It proves the copy holds the
# private key for recipient.crt plus both certificates restore needs, and
# prints only match or MISMATCH, never a key. Keep in step with install.sh
# and scripts/nano-backup-scheduler.py (scripts/tests checks all three).
RECOVERY_KEY_CHECK_LINES = (
    "chmod 600 recovery-key.pem",
    "a=$(openssl pkey -in recovery-key.pem -pubout 2>/dev/null)",
    "b=$(openssl x509 -in recipient.crt -noout -pubkey 2>/dev/null)",
    "if [ -n \"$a\" ] && [ \"$a\" = \"$b\" ] && [ \"$(grep -c -e '-----BEGIN' recovery-key.pem)\" = 3 ]; then",
    "  echo match",
    "else",
    "  echo MISMATCH",
    "fi",
)


def recovery_key_warning(path: pathlib.Path) -> str:
    """NAN-6135: the WARN row's one line. The steps are a Check note."""
    return (
        f"the backup recovery key is still on this server ({path}). It is the only key that can decrypt "
        "your backups. The upgrade does not need it here. The steps to copy it off and check the copy "
        "are printed below the table"
    )


def recovery_key_steps(path: pathlib.Path, user: str = "<user>") -> str:
    """NAN-6135: copy the recovery key off the server, prove the copy works,
    and only then (optionally) remove the server copy. Never deleted for the
    operator: it can be their only copy."""
    recovery = shlex.quote(str(path))
    recipient = shlex.quote(str(path.parent / "recipient.crt"))
    check = "\n".join(f"       {line}" for line in RECOVERY_KEY_CHECK_LINES)
    return "\n".join((
        f"  The backup recovery key is still on this server: {path}",
        "  It is the only key that can decrypt your backups, so anyone who copies this server's files",
        "  can read every backup while it is here. Backups and upgrades do not need it on this server.",
        "  1. On another computer, in a folder only you can read, copy it and its certificate",
        "     (the certificate is not secret):",
        f"       scp {user}@<server>:{recovery} {user}@<server>:{recipient} .",
        "  2. In that folder, check the copy. It prints match or MISMATCH and never prints a key:",
        check,
        "  3. Keep the copy somewhere safe, such as a vault, as well. Only when the copy prints match and",
        "     is stored safely, you can remove the server copy. This cannot be undone: if your copy is",
        "     lost or wrong, no backup can ever be restored. If you are not sure, leave it where it is.",
        f"       rm {recovery}",
    ))


def legacy_backup_retention_check(
    backup_output: str | None, install_dir: pathlib.Path,
) -> Check:
    backup_value = str(backup_output or "")
    if not backup_value:
        return Check(
            "legacy-backup-retention", False,
            "legacy transition requires an explicit independent --backup-output",
            "single",
        )
    backup_path = pathlib.Path(backup_value).expanduser().resolve()
    install_root = install_dir.resolve()
    independent = backup_path != install_root and install_root not in backup_path.parents
    detail = (
        "explicit backup destination is outside the mutable install tree"
        if independent else
        "legacy transition backup destination must be outside the install tree"
    )
    return Check("legacy-backup-retention", independent, detail, "single")


def read_json(path: pathlib.Path) -> dict[str, Any]:
    try:
        return json_object(json.loads(secure_read_text(path, str(path))), str(path))
    except (OSError, json.JSONDecodeError) as error:
        raise UpgradeError(f"cannot read JSON from {path}: {type(error).__name__}") from error


def write_json_atomic(path: pathlib.Path, value: Any, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.fchmod(descriptor, mode)
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            json.dump(value, output, sort_keys=True, separators=(",", ":"))
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(descriptor)
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise


class ManualBackupFence:
    """Single durable recovery record for a manual recovery-set fence."""

    def __init__(self, install_dir: pathlib.Path):
        self.path = install_dir / "upgrade-journal" / "manual-backup-fence.json"
        self.value: dict[str, Any] | None = None

    def exists(self) -> bool:
        return self.path.exists() or self.path.is_symlink()

    def load(self) -> dict[str, Any]:
        if not self.exists():
            raise UpgradeError("manual backup fence record does not exist")
        value = read_json(self.path)
        if value.get("version") != 1 or not isinstance(value.get("run_id"), str):
            raise UpgradeError("manual backup fence recovery record is invalid")
        self.value = value
        return value

    def begin(self, value: dict[str, Any]) -> None:
        if self.exists():
            raise UpgradeError(
                "an unrecovered manual backup fence exists; recover it before starting a new operation"
            )
        self.value = {"version": 1, **value}
        write_json_atomic(self.path, self.value)

    def phase(self, phase: str) -> None:
        if self.value is None:
            raise UpgradeError("manual backup fence was not initialized")
        self.value = {**self.value, "phase": phase, "updated_at": utc_now()}
        write_json_atomic(self.path, self.value)

    def complete(self) -> None:
        if not self.exists():
            self.value = None
            return
        self.path.unlink()
        directory = os.open(
            self.path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
        )
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        self.value = None

def secure_read_text(
    path: pathlib.Path, label: str, *, maximum_bytes: int | None = None,
) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise UpgradeError(f"cannot securely open {label}: {path}") from error
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise UpgradeError(f"{label} must be a uid-owned regular file with mode 0600: {path}")
        if maximum_bytes is not None and not 0 < info.st_size <= maximum_bytes:
            raise UpgradeError(f"{label} exceeds its bounded size: {path}")
        with os.fdopen(descriptor, "r", encoding="utf-8") as source:
            descriptor = -1
            value = source.read(None if maximum_bytes is None else maximum_bytes + 1)
            if maximum_bytes is not None and len(value.encode("utf-8")) > maximum_bytes:
                raise UpgradeError(f"{label} grew beyond its bounded size: {path}")
            return value
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def recover_legacy_backup_services(
    install_dir: pathlib.Path, runner: Runner,
) -> bool:
    """Restart the exact service set journaled before a legacy physical backup."""
    path = install_dir / ".nano-legacy-backup-recovery.json"
    if not (path.exists() or path.is_symlink()):
        return False
    try:
        value = json.loads(secure_read_text(
            path, "legacy backup recovery journal", maximum_bytes=65536,
        ))
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise UpgradeError("legacy backup recovery journal is invalid") from error
    if (
        value.get("format") != "nano-legacy-backup-recovery-v1"
        or value.get("install_dir") != str(install_dir)
    ):
        raise UpgradeError("legacy backup recovery journal identity is invalid")
    raw_compose = value.get("compose_files")
    if not isinstance(raw_compose, list) or len(raw_compose) not in {1, 2}:
        raise UpgradeError("legacy backup recovery Compose plan is invalid")
    expected_names = ["docker-compose.yml"]
    if len(raw_compose) == 2:
        expected_names.append("docker-compose.override.yml")
    compose_files: list[pathlib.Path] = []
    if len(raw_compose) != len(expected_names):  # zip strict mode needs Python 3.10
        raise UpgradeError("legacy compose file list changed while it was read")
    for raw, expected_name in zip(raw_compose, expected_names):
        if not isinstance(raw, str):
            raise UpgradeError("legacy backup recovery Compose plan is invalid")
        compose = pathlib.Path(raw)
        if (
            compose != install_dir / expected_name
            or compose.is_symlink()
            or not compose.is_file()
        ):
            raise UpgradeError("legacy backup recovery Compose file is unsafe")
        compose_files.append(compose)
    services = value.get("services")
    if (
        not isinstance(services, list) or not services
        or len(set(services)) != len(services)
        or not all(
            isinstance(service, str)
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}", service)
            for service in services
        )
    ):
        raise UpgradeError("legacy backup recovery service plan is invalid")
    env_file = install_dir / ".env"
    if env_file.is_symlink() or not env_file.is_file():
        raise UpgradeError("legacy backup recovery environment is unsafe")
    compose = [
        "docker", "compose", "--project-directory", str(install_dir),
        "--env-file", str(env_file),
    ]
    for compose_file in compose_files:
        compose.extend(("-f", str(compose_file)))
    runner.run([*compose, "start", *services], timeout=300)
    running = set(runner.run(
        [*compose, "ps", "--status", "running", "--services"], timeout=60,
    ).stdout.splitlines())
    missing = sorted(set(services) - running)
    if missing:
        raise UpgradeError(
            "legacy backup recovery could not restart the exact service set: "
            + ", ".join(missing)
        )
    path.unlink()
    directory = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return True


# NAN-5521: overlays install.sh adds and removes itself (from Agent Lane and
# NANO_METRICS_BIND_ADDRESS), never carried over from a running stack.
# NAN-5880: docker-compose.agentlane.yml (v2.0.23-v2.0.35) is dropped on
# upgrade; the enterprise gate overlays are managed by install.sh and by
# _prepare_agentlane_gate below.
AGENTLANE_OLD_OVERLAY = "docker-compose.agentlane.yml"
AGENTLANE_GATE_OVERLAYS = ("docker-compose.agentlane-gate.yml", "docker-compose.agentlane-imported-tls.yml")
SELF_MANAGED_COMPOSE_FILES = frozenset({
    "docker-compose.opensource.yml", AGENTLANE_OLD_OVERLAY, *AGENTLANE_GATE_OVERLAYS, METRICS_EXPOSE_OVERLAY,
})
COMPOSE_OVERLAY_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.ya?ml")
VECTOR_NATIVE_PORT = 6000
PROC_NET = pathlib.Path("/proc/net")


def running_compose_overlays(
    runner: Any, install_dir: pathlib.Path, project: str = "",
) -> list[str] | None:
    """NAN-5521: the overlay file names (in INSTALL_DIR) the running
    single-node stack was started with, from the
    com.docker.compose.project.config_files label of its nginx container (else
    any container of the project). Installs made before 2.0.30 were given
    NANO_COMPOSE_OVERLAYS (docker-compose.tls.yml) in the environment only, so
    .env does not list them. None when it cannot tell. Mirrors
    nano_running_compose_overlays in scripts/lib/install-preflight.sh."""
    directories = [str(install_dir)]
    with contextlib.suppress(OSError):
        physical = str(install_dir.resolve())
        if physical not in directories:
            directories.append(physical)
    filters = [f"label=com.docker.compose.project.working_dir={directory}" for directory in directories]
    if project:
        filters.append(f"label=com.docker.compose.project={project}")
    line = ""
    for selector in filters:
        for extra in (["--filter", "label=com.docker.compose.service=nginx"], []):
            try:
                result = runner.run(
                    ["docker", "ps", "-a", "--filter", selector, *extra,
                     "--format", '{{.Label "com.docker.compose.project.config_files"}}'],
                    timeout=20, check=False,
                )
            except UpgradeError:
                return None
            if result.returncode != 0:
                continue
            line = next((item.strip() for item in (result.stdout or "").splitlines() if item.strip()), "")
            if line:
                break
        if line:
            break
    if not line:
        return None
    overlays: list[str] = []
    for path in line.split(","):
        directory, _, name = path.strip().rpartition("/")
        if directory not in directories or not COMPOSE_OVERLAY_NAME_RE.fullmatch(name):
            continue
        if name in SELF_MANAGED_COMPOSE_FILES or name in overlays:
            continue
        candidate = install_dir / name
        if candidate.is_symlink() or not candidate.is_file():
            continue
        overlays.append(name)
    return overlays


def _proc_net_address(hex_address: str) -> str:
    raw = bytes.fromhex(hex_address)
    if len(raw) == 4:
        return socket.inet_ntop(socket.AF_INET, raw[::-1])
    # /proc/net/tcp6: four 32-bit words, each in host (little-endian) order.
    swapped = b"".join(raw[index:index + 4][::-1] for index in range(0, 16, 4))
    return socket.inet_ntop(socket.AF_INET6, swapped)


def host_tcp_listeners(port: int, proc_net: pathlib.Path = PROC_NET) -> list[str] | None:
    """NAN-5521: local addresses with a TCP listener on PORT (Linux
    /proc/net/tcp and tcp6, every process, no privileges needed). None when
    /proc/net is not readable (not Linux)."""
    found: list[str] = []
    readable = False
    for name in ("tcp", "tcp6"):
        try:
            lines = (proc_net / name).read_text(encoding="ascii", errors="replace").splitlines()[1:]
        except OSError:
            continue
        readable = True
        for line in lines:
            fields = line.split()
            if len(fields) < 4 or fields[3] != "0A":
                continue
            address, _, hex_port = fields[1].partition(":")
            try:
                if int(hex_port, 16) != port:
                    continue
                listener = _proc_net_address(address)
            except ValueError:
                continue
            if listener not in found:
                found.append(listener)
    return found if readable else None


WILDCARD_ADDRESSES = frozenset({"", "*", "0.0.0.0", "::", "[::]"})


def listener_blocks_bind(listener: str, bind: str) -> bool:
    """True when a listener on LISTENER stops Docker publishing on BIND."""
    listener = listener.strip("[]")
    bind = bind.strip("[]")
    if listener in WILDCARD_ADDRESSES:
        return True
    # A specific IPv6 listener (::1) does not hold an IPv4 bind, nor the
    # reverse; Compose publishes "0.0.0.0:6000" on IPv4 only.
    ipv6_listener = ":" in listener and not listener.startswith("::ffff:")
    if (":" in bind) != ipv6_listener:
        return False
    if bind in WILDCARD_ADDRESSES:
        return True
    return listener == bind


def published_addresses(ports_field: str, port: int) -> set[str]:
    """Host addresses a `docker ps`/`docker compose ps` .Ports value publishes
    TCP PORT on ("0.0.0.0:6000->6000/tcp, [::]:6000->6000/tcp", ranges too)."""
    addresses: set[str] = set()
    for entry in ports_field.replace("\n", ",").split(","):
        entry = entry.strip()
        if "->" not in entry or not entry.endswith("/tcp"):
            continue
        host = entry.split("->", 1)[0]
        address, _, host_ports = host.rpartition(":")
        low, _, high = host_ports.partition("-")
        try:
            if not int(low) <= port <= int(high or low):
                continue
        except ValueError:
            continue
        addresses.add(address.strip("[]") or "0.0.0.0")
    return addresses


def test_compose_override_arguments(install_dir: pathlib.Path) -> list[str]:
    """Return the build-bound N-1 overlay without coupling layout selection."""
    raw_override = os.environ.get("NANO_UPGRADE_TEST_COMPOSE_OVERRIDE", "")
    if not raw_override:
        return []
    if os.environ.get("NANO_NON_RELEASE_BUILD") != "1":
        raise UpgradeError(
            "NANO_UPGRADE_TEST_COMPOSE_OVERRIDE requires one embedded TEST root in a non-release build"
        )
    embedded_test_root_key_id(install_dir)
    override = pathlib.Path(raw_override).expanduser()
    if not override.is_absolute() or override.is_symlink() or not override.is_file():
        raise UpgradeError(
            "NANO_UPGRADE_TEST_COMPOSE_OVERRIDE must be an absolute regular non-symlink file"
        )
    return ["-f", str(override.resolve())]


def embedded_test_root_key_id(install_dir: pathlib.Path) -> str:
    """Authenticate a non-release install through its build-embedded TEST root."""
    if len(EMBEDDED_LAB_KEY_IDS) != 1:
        raise UpgradeError("TEST-only rehearsal requires one embedded TEST root")
    marker = install_dir / ".nano-test-upgrade-root"
    expected_key_id = EMBEDDED_LAB_KEY_IDS[0]
    try:
        marker_value = secure_read_text(
            marker, "embedded TEST-root marker", maximum_bytes=256,
        )
    except UnicodeDecodeError as error:
        raise UpgradeError("embedded TEST-root marker must be UTF-8") from error
    if marker_value != f"{expected_key_id}\n":
        raise UpgradeError(
            "embedded TEST-root marker does not match the build-embedded lab key id"
        )
    return expected_key_id


VECTOR_ENV_INTERPOLATION_FLAG = "--dangerously-allow-env-var-interpolation"


def vector_validation_arguments(
    current_layout: bool, *, managed_legacy_layout: bool = False,
    allow_env_var_interpolation: bool = False,
) -> list[str]:
    """Keep the v2 and v0.1.703 Vector CLI contracts independently testable.

    `current_layout` is the role-split runtime (`/etc/vector/runtime/reload.toml`),
    which always runs a nano Vector with interpolation on. Every other layout
    shares the `/etc/vector` + `dynamic/sources/{parsers,configs}` directories,
    but two Vector CLI contracts run there: v2 single-host Compose passes
    `--dangerously-allow-env-var-interpolation` (Vector 0.57+ needs it for the
    shipped `${VAR:-default}` values), and the v0.1.703 upstream Vector 0.56
    predates the flag. NAN-5403: the caller must say which one the running
    container uses (`allow_env_var_interpolation`); the layout alone cannot.
    """
    if current_layout:
        return [
            "exec", "-T", "vector", "vector",
            VECTOR_ENV_INTERPOLATION_FLAG, "validate", "--no-environment",
            "--config-dir", "/etc/vector/config",
            "--config-dir", "/etc/vector/runtime/current/parsers",
            "--config-dir", "/etc/vector/runtime/current/configs",
            "/etc/vector/runtime/reload.toml",
        ]
    return [
        "exec", "-T", "vector", "vector",
        *([VECTOR_ENV_INTERPOLATION_FLAG] if allow_env_var_interpolation else []),
        "validate", "--no-environment",
        "--config-dir", "/etc/vector/config" if managed_legacy_layout else "/etc/vector",
        "--config-dir", "/etc/vector/dynamic/sources/parsers",
        "--config-dir", "/etc/vector/dynamic/sources/configs",
    ]


def running_vector_allows_env_var_interpolation(container_args_json: str) -> bool:
    """Whether a running Vector container was started with interpolation on.

    `container_args_json` is `docker inspect --format '{{json .Args}}'`: the
    argv after the executable, i.e. any entrypoint wrapper arguments followed
    by the Compose `command`. The flag is a standalone token there in every
    shipped layout (nano entrypoint `exec`s Vector with "$@").
    """
    try:
        arguments = json.loads(container_args_json)
    except ValueError as error:
        raise UpgradeError("cannot read the running Vector command line") from error
    if not isinstance(arguments, list) or not all(isinstance(value, str) for value in arguments):
        raise UpgradeError("cannot read the running Vector command line")
    return VECTOR_ENV_INTERPOLATION_FLAG in arguments


def secure_append_line(path: pathlib.Path, encoded: str, label: str) -> None:
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError as error:
        raise UpgradeError(f"cannot securely open {label}: {path}") from error
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise UpgradeError(f"{label} must be a uid-owned regular file with mode 0600: {path}")
        with os.fdopen(descriptor, "a", encoding="utf-8") as output:
            descriptor = -1
            output.write(encoded + "\n")
            output.flush()
            os.fsync(output.fileno())
    finally:
        if descriptor >= 0:
            os.close(descriptor)


ENV_ASSIGNMENT = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=")


def collapse_env_duplicates(lines: list[str]) -> list[str]:
    """Keep one assignment per key: the LAST one (the value Compose uses), at the
    first one's position. An earlier installer (v2.0.8) could leave two
    NANO_LICENSE_MODE lines; same rule as install.sh's nano_env_collapse_duplicates.

    Lines inside an installer-managed block (``# BEGIN NANO ...`` / ``# END NANO
    ...``) are neither counted nor rewritten: a key there plus an operator line
    below it is the documented override, not a duplicate (NAN-5282). The kept
    line goes at the first outside occurrence after the key's last block
    assignment, never above it, or the block value would take effect."""
    managed: set[int] = set()
    in_block = False
    for index, line in enumerate(lines):
        if line.startswith("# BEGIN NANO "):
            in_block = True
        elif line.startswith("# END NANO "):
            in_block = False
        elif in_block:
            managed.add(index)
    last: dict[str, str] = {}
    counts: dict[str, int] = {}
    anchor: dict[str, int] = {}
    block_line: dict[str, int] = {}
    for index, line in enumerate(lines):
        match = ENV_ASSIGNMENT.match(line)
        if not match:
            continue
        key = match.group(1)
        if index in managed:
            block_line[key] = index
            continue
        counts[key] = counts.get(key, 0) + 1
        last[key] = re.sub(r"^export\s+", "", line.lstrip())
        if key not in anchor or anchor[key] < block_line.get(key, -1):
            anchor[key] = index
    out: list[str] = []
    for index, line in enumerate(lines):
        match = ENV_ASSIGNMENT.match(line)
        if not match or index in managed:
            out.append(line)
            continue
        key = match.group(1)
        if counts[key] < 2:
            out.append(line)
        elif index == anchor[key]:
            out.append(last[key])
    return out


def _managed_env_lines(lines: list[str]) -> set[int]:
    """Indexes of lines inside installer-managed ``# BEGIN NANO`` blocks."""
    managed: set[int] = set()
    in_block = False
    for index, line in enumerate(lines):
        if line.startswith("# BEGIN NANO "):
            in_block = True
        elif line.startswith("# END NANO "):
            in_block = False
        elif in_block:
            managed.add(index)
    return managed


def duplicate_env_keys(lines: list[str]) -> list[str]:
    """Keys (never values) assigned more than once outside managed blocks, in
    first-seen order: what ``collapse_env_duplicates`` will collapse."""
    managed = _managed_env_lines(lines)
    counts: dict[str, int] = {}
    for index, line in enumerate(lines):
        match = ENV_ASSIGNMENT.match(line)
        if match and index not in managed:
            counts[match.group(1)] = counts.get(match.group(1), 0) + 1
    return [key for key, count in counts.items() if count > 1]


def set_env_keys_in_place(lines: list[str], replacements: dict[str, str]) -> list[str]:
    """Set each key where it already is (NAN-5285, v2.0.13 retest F6).

    The upgrade used to delete a replaced key and append it, so NANO_VERSION
    moved from line 1 to the end and every upgrade reordered an operator's
    .env. Now the assignment that takes effect (the last outside a managed
    block, else the last inside one) is rewritten in its line; any other
    assignment of the key is dropped, as before. Only a key the file does not
    have is appended. Same rule as install.sh's nano_env_set_keys."""
    managed = _managed_env_lines(lines)
    target: dict[str, int] = {}
    target_managed: dict[str, bool] = {}
    for index, line in enumerate(lines):
        match = ENV_ASSIGNMENT.match(line)
        if not match or match.group(1) not in replacements:
            continue
        key = match.group(1)
        inside = index in managed
        if key in target and not target_managed[key] and inside:
            continue  # an outside assignment already wins over the block
        target[key] = index
        target_managed[key] = inside
    out: list[str] = []
    for index, line in enumerate(lines):
        match = ENV_ASSIGNMENT.match(line)
        if match and match.group(1) in replacements:
            key = match.group(1)
            if target[key] == index:
                out.append(f"{key}={replacements[key]}")
            continue
        out.append(line)
    out.extend(f"{key}={value}" for key, value in replacements.items() if key not in target)
    return out


def add_keys_to_managed_block(
    lines: list[str], begin: str, end: str, additions: dict[str, str],
) -> list[str] | None:
    """NAN-5669: `lines` with each key of `additions` that no line assigns
    inserted just above the `end` line of the first block opened by a line
    starting with `begin`. None when there is no such complete block."""
    start = next((i for i, line in enumerate(lines) if line.startswith(begin)), None)
    if start is None:
        return None
    stop = next((i for i in range(start + 1, len(lines)) if lines[i].startswith(end)), None)
    if stop is None:
        return None
    assigned = {match.group(1) for match in map(ENV_ASSIGNMENT.match, lines) if match}
    new = [f"{key}={value}" for key, value in additions.items() if key not in assigned]
    return [*lines[:stop], *new, *lines[stop:]]


def _parse_env_assignment_value(raw: str) -> str:
    """Parse the RHS of a `.env` assignment as Docker Compose reads it:
    unquote matching single/double quotes (allowing trailing inline comments
    after the closing quote) and strip unquoted trailing ` # ...` comments."""
    value = raw.rstrip("\r").strip()
    if not value:
        return ""
    if value[0] in "\"'":
        quote = value[0]
        quoted = re.fullmatch(rf"{quote}([^{quote}]*){quote}(?:\s+#.*)?", value)
        if quoted:
            return quoted.group(1)
    return re.sub(r"\s+#.*$", "", value).strip()


def raise_memory_key_in_env_lines(
    lines: list[str], key: str, target_value: str, floor_mib: int,
) -> list[str]:
    """NAN-6292: rewrite every assignment of `key` whose memory limit is below
    `floor_mib` in place to `KEY=target_value`, leaving line order, comments,
    managed-block markers, and any assignment already >= `floor_mib` intact."""
    out: list[str] = []
    for line in lines:
        match = ENV_ASSIGNMENT.match(line)
        if match and match.group(1) == key:
            raw_value = _parse_env_assignment_value(line[match.end():])
            parsed = memory_limit_mib(raw_value)
            if parsed is not None and parsed < floor_mib:
                out.append(f"{key}={target_value}")
                continue
        out.append(line)
    return out


def effective_env_value(lines: Sequence[str], key: str) -> str:
    """Last assignment of `key` in `.env` lines (matching Docker Compose /
    ENV_ASSIGNMENT semantics, including `export`, indented lines, and unquoted
    trailing inline comments)."""
    found = ""
    for line in lines:
        match = ENV_ASSIGNMENT.match(line)
        if match and match.group(1) == key:
            found = _parse_env_assignment_value(line[match.end():])
    return found


def ip_allowlist_warnings(nodes: Sequence["Node"], executors: dict[str, Any], runner: Any) -> list[str]:
    """NAN-6347: the hosts whose .env switches the IP allowlist off. Up to v2.7.6
    that line did nothing on Compose. Read-only and advisory: it never raises.

    The other hosts still have the old release, so scripts/lib/allowlist-switch.sh
    of this package goes to them over SSH, on stdin."""
    try:
        library = (SCRIPT_DIR / "lib/allowlist-switch.sh").read_text(encoding="utf-8")
    except OSError as error:
        return [f"could not check if NANO_IP_ALLOWLIST_DISABLED in .env switches the IP allowlist off: {error}"]
    warnings = []
    for node in nodes:
        if "app" not in node.roles:
            continue  # the API, search and Agent Lane services enforce the allowlist
        executor = executors[node.name]
        where = f"{node.name}: " if len(nodes) > 1 else ""
        try:
            command = ["bash", "-s", "--", str(executor.remote_install_dir / ".env")]
            if not executor.local:
                ssh, target, _ = executor._remote_command("", [])
                command = [*ssh, target, shlex.join(command)]
            result = runner.run(
                command, timeout=30, check=False,
                # A tagged line, because a login shell can print text of its own.
                input_text=library + """
code=0; nano_ip_allowlist_off "$1" || code=$?
if [ "$code" = 1 ]; then text=on; else text=$(nano_ip_allowlist_warning "$code"); fi
printf '\\n__NANO_ALLOWLIST__=%s\\n' "$text"
""",
            )
            tag = "__NANO_ALLOWLIST__="
            answer = next((line[len(tag):] for line in result.stdout.splitlines() if line.startswith(tag)), "")
            if not answer:
                raise UpgradeError("no answer")
        except Exception:  # noqa: BLE001 - advisory
            warnings.append(f"{where}could not read .env to see if NANO_IP_ALLOWLIST_DISABLED switches the IP allowlist off. Look for that line yourself.")
            continue
        if answer != "on":
            warnings.append(where + answer)
    return warnings


def _container_stability_failure(
    service: str,
    state: dict[str, Any],
    *,
    baseline: dict[str, Any] | None = None,
    settle_seconds: int = 0,
    api_floor_mib: int = API_MEM_FLOOR_MIB,
    api_floor_resolver: Callable[[], int] | None = None,
) -> str | None:
    """NAN-6292: detect OOM kills, exit-code-137 SIGKILLs, unexpected restarts,
    or unhealthy/stopped states after post-verify health checks pass."""
    status = str(state.get("status") or "")
    exit_code = int(state.get("exit_code") or 0)
    oom_killed = bool(state.get("oom_killed"))
    restart_count = int(state.get("restart_count") or 0)
    started_at = str(state.get("started_at") or "")
    health = str(state.get("health") or "")
    mem_bytes = int(state.get("memory_limit_bytes") or 0)
    container = str(state.get("container") or "")

    reason = ""
    restarted_during_settle = False
    if baseline is not None:
        base_restarts = int(baseline.get("restart_count") or 0)
        base_started = str(baseline.get("started_at") or "")
        base_container = str(baseline.get("container") or "")
        if (
            restart_count > base_restarts
            or (base_started and started_at and started_at != base_started)
            or (base_container and container and container != base_container)
        ):
            restarted_during_settle = True

    if oom_killed:
        reason = "container was OOM-killed (OOMKilled=true)"
    elif exit_code == 137:
        reason = "container exited with code 137 (SIGKILL/OOM)"
    elif restarted_during_settle:
        base_restarts = int((baseline or {}).get("restart_count") or 0)
        reason = (
            f"container restarted during {settle_seconds}s settle window "
            f"(RestartCount {base_restarts} -> {restart_count})"
        )
    elif status != "running":
        reason = f"container is not running (status={status or 'unknown'})"
    elif health == "unhealthy":
        reason = "container healthcheck is unhealthy"
    elif service in FIRST_PARTY_APP_SERVICES and restart_count > 0:
        reason = f"upgraded app container already restarted after boot (RestartCount={restart_count})"
    else:
        return None

    details = [
        f"status={status or 'unknown'}",
        f"exit_code={exit_code}",
        f"OOMKilled={str(oom_killed).lower()}",
        f"RestartCount={restart_count}",
    ]
    if health:
        details.append(f"health={health}")
    if mem_bytes > 0:
        details.append(f"memory_limit={mem_bytes // 1048576} MiB")
    hint = ""
    if service in API_SERVICE_NAMES and (
        oom_killed or exit_code == 137 or restart_count > 0 or restarted_during_settle
    ):
        resolved_floor = api_floor_resolver() if api_floor_resolver is not None else api_floor_mib
        hint = (
            f" Check docker logs and raise NANO_API_MEM_LIMIT in .env "
            f"(at least {format_memory_mib(resolved_floor)}) before retrying."
        )
    return f"post-verify stability check failed for {service}: {reason} ({', '.join(details)}).{hint}"


class EnvFile:
    def __init__(self, path: pathlib.Path):
        self.path = path
        self._validate()

    def _validate(self) -> None:
        try:
            info = self.path.lstat()
        except OSError as error:
            raise UpgradeError(f"required environment file is missing: {self.path}") from error
        if self.path.is_symlink() or not self.path.is_file():
            raise UpgradeError(f"environment file must be a regular non-symlink: {self.path}")
        if info.st_uid != os.getuid():
            raise UpgradeError(f"environment file is not owned by uid {os.getuid()}: {self.path}")
        if info.st_mode & 0o077:
            raise UpgradeError(f"environment file must have mode 0600: {self.path}")

    def values(self) -> dict[str, str]:
        result: dict[str, str] = {}
        lines = secure_read_text(self.path, "environment file").splitlines()
        for line in lines:
            if not line or line.lstrip().startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                continue
            value = value.rstrip("\r")
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            result[key] = value
        return result

    def replace(self, key: str, value: str) -> None:
        self.replace_many({key: value})

    def replace_many(self, replacements: dict[str, str]) -> None:
        if not replacements:
            return
        for key, value in replacements.items():
            if not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
                raise UpgradeError("unsafe environment key")
            if "\n" in value or "\r" in value:
                raise UpgradeError("unsafe environment value")
        lines = secure_read_text(self.path, "environment file").splitlines()
        collapsed = duplicate_env_keys(lines)
        if collapsed:
            eprint(
                "Collapsed duplicate .env line(s) for "
                f"{', '.join(collapsed)} (kept the value in effect)"
            )
        self._write_lines(set_env_keys_in_place(collapse_env_duplicates(lines), replacements))

    def add_to_managed_block(self, begin: str, end: str, additions: dict[str, str]) -> bool:
        """NAN-5669: append KEY=VALUE lines at the end of the installer-managed
        block that starts with `begin` (before its `end` line), so a later
        install.sh run replaces them like the rest of the block and an operator
        line below the block still wins. Keys the file already assigns are
        never touched. Returns False (and writes nothing) without that block."""
        for key, value in additions.items():
            if not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
                raise UpgradeError("unsafe environment key")
            if "\n" in value or "\r" in value:
                raise UpgradeError("unsafe environment value")
        lines = secure_read_text(self.path, "environment file").splitlines()
        merged = add_keys_to_managed_block(lines, begin, end, additions)
        if merged is None:
            return False
        if merged != lines:
            self._write_lines(merged)
        return True

    def raise_memory_key(self, key: str, target_value: str, floor_mib: int) -> bool:
        """NAN-6292: raise any assignment of `key` below `floor_mib` in place
        to `target_value` without disturbing comments, line order, or managed
        block markers. Returns True when .env was updated."""
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise UpgradeError("unsafe environment key")
        if "\n" in target_value or "\r" in target_value:
            raise UpgradeError("unsafe environment value")
        lines = secure_read_text(self.path, "environment file").splitlines()
        updated = raise_memory_key_in_env_lines(lines, key, target_value, floor_mib)
        if updated == lines:
            return False
        self._write_lines(updated)
        return True

    def _write_lines(self, kept: list[str]) -> None:
        descriptor, temporary = tempfile.mkstemp(prefix=".env.upgrade.", dir=self.path.parent)
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as output:
                output.write("\n".join(kept) + "\n")
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, self.path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(descriptor)
            with contextlib.suppress(OSError):
                os.unlink(temporary)
            raise


@dataclasses.dataclass(frozen=True)
class Check:
    name: str
    passed: bool
    detail: str
    node: str = "local"
    # NAN-6135: a passed check that still needs the operator's attention
    # (printed as WARN, counted as a pass; it never stops the upgrade).
    warning: bool = False
    # NAN-6135: multi-line steps printed once below the table (not in it).
    note: str = ""

    def as_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class Node:
    name: str
    address: str
    roles: frozenset[str]
    clickhouse_shard: int | None = None
    clickhouse_replica: int | None = None
    keeper_id: int | None = None
    ssh_user: str | None = None
    ssh_port: int = 22
    ssh_identity: str | None = None
    host_id: str | None = None


@dataclasses.dataclass
class RunState:
    run_id: str
    journal: pathlib.Path
    events: list[dict[str, Any]]

    @property
    def done_steps(self) -> set[str]:
        completed: set[str] = set()
        for event in self.events:
            if event.get("event") == "step_done":
                completed.add(str(event["step"]))
            elif event.get("event") == "step_reset":
                completed.discard(str(event["step"]))
        return completed

    @property
    def started_steps(self) -> set[str]:
        return {
            str(event["step"])
            for event in self.events
            if event.get("event") == "step_started" and "step" in event
        }

    def latest(self, event_name: str) -> dict[str, Any] | None:
        return next((event for event in reversed(self.events) if event.get("event") == event_name), None)


class Journal:
    def __init__(self, install_dir: pathlib.Path):
        self.directory = install_dir / "upgrade-journal"

    def ensure_directory(self) -> None:
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            info = self.directory.lstat()
        except OSError as error:
            raise UpgradeError(f"cannot inspect upgrade journal directory: {self.directory}") from error
        if self.directory.is_symlink() or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
            raise UpgradeError(f"upgrade journal directory must be a uid-owned non-symlink directory: {self.directory}")
        if info.st_mode & 0o077:
            raise UpgradeError(f"upgrade journal directory must have mode 0700: {self.directory}")

    def create(self, run_id: str, initial: dict[str, Any]) -> RunState:
        self.ensure_directory()
        path = self.directory / f"{run_id}.jsonl"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(path, flags, 0o600)
        except FileExistsError as error:
            raise UpgradeError(f"upgrade journal already exists: {path}") from error
        os.close(descriptor)
        state = RunState(run_id, path, [])
        self.append(state, "run_started", **initial)
        return state

    def append(self, state: RunState, event: str, **fields: Any) -> None:
        record = {"at": utc_now(), "event": event, "run_id": state.run_id, **fields}
        encoded = json.dumps(record, sort_keys=True, separators=(",", ":"))
        secure_append_line(state.journal, encoded, "upgrade journal")
        state.events.append(record)

    @staticmethod
    def _terminal(events: Sequence[dict[str, Any]]) -> bool:
        return any(
            event.get("event") in {"run_completed", "rollback_completed", "run_abandoned"}
            for event in events
        )

    @staticmethod
    def _journal_paths(directory: pathlib.Path) -> list[pathlib.Path]:
        """Return upgrade run journal files newest first, ignoring audit.jsonl."""
        candidates = [
            item for item in directory.glob("*.jsonl")
            if item.stem != "audit"
            and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", item.stem)
        ]
        return sorted(candidates, key=lambda item: item.stat().st_mtime, reverse=True)

    def find_latest_incomplete(self) -> RunState | None:
        if not self.directory.exists():
            return None
        self.ensure_directory()
        for path in self._journal_paths(self.directory):
            events = self._events(path)
            if events and not self._terminal(events):
                return RunState(path.stem, path, events)
        return None

    def find_all_incomplete(self) -> list[RunState]:
        """NAN-5969: every unfinished run, newest first. Reads every journal,
        so an unreadable one raises instead of hiding behind a newer one."""
        if not self.directory.exists():
            return []
        self.ensure_directory()
        unfinished: list[RunState] = []
        for path in self._journal_paths(self.directory):
            events = self._events(path)
            if events and not self._terminal(events):
                unfinished.append(RunState(path.stem, path, events))
        return unfinished

    def load_latest_incomplete(self) -> RunState:
        state = self.find_latest_incomplete()
        if state is not None:
            return state
        raise UpgradeError("no incomplete upgrade journal exists to resume")

    def load_latest_completed(self) -> RunState:
        if not self.directory.exists():
            raise UpgradeError("no completed upgrade journal exists")
        self.ensure_directory()
        for path in self._journal_paths(self.directory):
            events = self._events(path)
            if any(event.get("event") == "run_completed" for event in events) and not any(
                event.get("event") == "rollback_completed" for event in events
            ):
                return RunState(path.stem, path, events)
        raise UpgradeError("no completed, non-rolled-back upgrade journal exists")

    @staticmethod
    def _events(path: pathlib.Path) -> list[dict[str, Any]]:
        if path.is_symlink() or not path.is_file():
            raise UpgradeError(f"invalid journal file: {path}")
        events: list[dict[str, Any]] = []
        try:
            for number, line in enumerate(secure_read_text(path, "upgrade journal").splitlines(), 1):
                value = json_object(json.loads(line), f"{path}:{number}")
                events.append(value)
        except (OSError, json.JSONDecodeError) as error:
            raise UpgradeError(f"invalid upgrade journal: {path}") from error
        return events


# NAN-5969: the step families a single-host upgrade journals. A journal
# that started any other step is unknown here and is never closed for the
# operator.
FINISHED_ROLLOUT_STEP_PREFIXES = (
    "backup-skipped", "backup:", "prepare:", "render-config:", "network-pin:",
    "rollout:", "post-verify:",
)


def stuck_at_siem_health(
    state: RunState, *, installed_version: str, edition: str,
    new_target: str | None = None,
    running_versions: Sequence[str] | None = None,
    role_split: bool = False,
) -> str | None:
    """NAN-5969: None when `state` is an unfinished upgrade the new upgrade may
    close on the operator's behalf, else the plain-English reason it may not.

    Closable means exactly this (the 2.0.35 -> 2.0.36 NAN-5957/5958 state): a
    single-host run whose every change step finished, which stopped only at
    the read-only `post-verify:siem-health` gate, whose target release is the
    one installed (and running) now, for a different, newer release than the
    one about to be installed. There is nothing left to roll forward or back.
    Anything else (stopped mid-change, another target, an unknown step, a
    rollback, a multi-host run) keeps the explicit resume/abandon contract."""
    events = state.events
    if not events or events[0].get("event") != "run_started":
        return "its journal does not start with a recorded run"
    started = events[0]
    if role_split or started.get("inventory"):
        return "it is a multi-host upgrade"
    if started.get("legacy_layout"):
        return "it is a legacy layout transition"
    try:
        source = canonical_version(str(started.get("installed_version", "")))
        journal_target = canonical_version(str(started.get("target_version", "")))
        installed = canonical_version(str(installed_version))
    except UpgradeError:
        return "its recorded versions cannot be read"
    if source == journal_target:
        return "it did not change the release"
    if started.get("edition") != edition:
        return "it was for a different edition"
    if installed != journal_target:
        return f"the installed release is {installed}, not its target {journal_target}"
    if running_versions is not None:
        try:
            running = [canonical_version(str(value)) for value in running_versions]
        except UpgradeError:
            running = []
        if not running or any(value != journal_target for value in running):
            return f"not every nano service is running its target {journal_target}"
    if new_target is not None:
        try:
            if semver(new_target) <= semver(journal_target):
                return f"it is for the same release {journal_target}; resume it instead"
        except UpgradeError:
            return "the new release version cannot be read"
    if any(str(event.get("event", "")).startswith("rollback") for event in events):
        return "a rollback was started for it"
    activated = max(
        (index for index, event in enumerate(events)
         if event.get("event") == "api_mutation_fence_activated"),
        default=-1,
    )
    cleared = max(
        (index for index, event in enumerate(events)
         if event.get("event") == "api_mutation_fence_cleared"),
        default=-1,
    )
    if activated > cleared:
        return "it left the API write fence on"
    started_steps = state.started_steps
    unknown = sorted(
        step for step in started_steps
        if not step.startswith(FINISHED_ROLLOUT_STEP_PREFIXES)
    )
    if unknown:
        return f"it started a step this upgrader does not know ({unknown[0]})"
    done = state.done_steps
    unfinished = started_steps - done
    if unfinished != {SIEM_HEALTH_STEP}:
        pending = sorted(unfinished - {SIEM_HEALTH_STEP})
        if pending:
            return f"it stopped in the middle of a change step ({pending[0]})"
        return "it did not stop at the final SIEM Health check"
    if "post-verify:smoke-search" not in done or not any(
        step.startswith("rollout:") for step in done
    ):
        return "its rollout steps are not all recorded as finished"
    return None


def unfinished_upgrade_next_step(state: RunState) -> str:
    """The exact command that finishes `state` with the bundle it started."""
    started = state.latest("run_started") or {}
    bundle = str(started.get("bundle") or "<the bundle it started with>")
    return f"scripts/nano upgrade --bundle {shlex.quote(bundle)} --resume"


def unfinished_upgrade_check(
    journal: Journal, *, installed_version: str, edition: str, new_target: str,
    running_versions: Callable[[], Sequence[str]], role_split: bool,
) -> Check:
    """NAN-5969: the dry run's view of an unfinished upgrade journal. It
    PASSes when there is none or when the real upgrade will close it on its
    own; otherwise it FAILs with the exact next step, because the real
    upgrade will refuse to start."""
    name = "unfinished-upgrade"
    try:
        unfinished = journal.find_all_incomplete()
    except UpgradeError as error:
        return Check(
            name, False,
            f"the upgrade journal cannot be read ({error}). The upgrade will not start "
            f"until it can. Next step: check the files in {journal.directory} and contact "
            "support before you change them.",
        )
    if not unfinished:
        return Check(name, True, "no unfinished upgrade")
    if len(unfinished) > 1:
        names = ", ".join(item.run_id for item in unfinished)
        return Check(
            name, False,
            f"{len(unfinished)} unfinished upgrades ({names}). The upgrade will refuse to "
            "start. Next step: finish or close each one; for the newest: "
            f"{unfinished_upgrade_next_step(unfinished[0])}",
        )
    state = unfinished[0]
    started = state.latest("run_started") or {}
    span = f"{started.get('installed_version', '?')} to {started.get('target_version', '?')}"
    running = list(running_versions())
    why_not = stuck_at_siem_health(
        state, installed_version=installed_version, edition=edition,
        new_target=new_target, running_versions=running, role_split=role_split,
    )
    if why_not is None:
        return Check(
            name, True,
            f"unfinished upgrade {state.run_id} ({span}) stopped only at the final SIEM "
            "Health check after every change step finished, and its release is installed "
            "and running. "
            "The upgrade will close it (recorded in the journal and the audit log) "
            "before it starts.",
        )
    return Check(
        name, False,
        f"unfinished upgrade {state.run_id} ({span}) must be finished first: {why_not}. "
        f"The upgrade will refuse to start. Next step: {unfinished_upgrade_next_step(state)}",
    )


class Runner:
    @staticmethod
    def _safe_command_label(argv: Sequence[str]) -> str:
        """Identify a failed operation without echoing paths, SQL, or secrets."""
        program = pathlib.Path(argv[0]).name
        if program != "docker" or len(argv) < 2:
            return program
        if argv[1] == "compose":
            operations = {
                "config", "down", "exec", "logs", "ps", "rm", "run", "stop", "up",
            }
            operation = next((value for value in argv[2:] if value in operations), "operation")
            label = f"docker compose {operation}"
            if operation in {"run", "up"}:
                safe_services = set().union(*ROLE_SERVICES.values(), {"clickhouse-migrate"})
                selected = sorted({value for value in argv[2:] if value in safe_services})
                if selected:
                    label += f" ({','.join(selected)})"
            return label
        if argv[1] == "image" and len(argv) >= 3 and argv[2] in {"inspect", "load", "tag"}:
            return f"docker image {argv[2]}"
        if argv[1] in {"inspect", "load", "tag"}:
            return f"docker {argv[1]}"
        return "docker"

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: int = 60,
        input_text: str | None = None,
        check: bool = True,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        try:
            result = subprocess.run(
                list(argv),
                input=input_text,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                env=env,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise UpgradeError(
                f"command timed out after {timeout}s: {self._safe_command_label(argv)}"
            ) from error
        except OSError as error:
            raise UpgradeError(
                f"cannot execute required command: {self._safe_command_label(argv)}"
            ) from error
        if check and result.returncode != 0:
            raise UpgradeError(
                f"command failed (exit {result.returncode}): {self._safe_command_label(argv)}"
            )
        return result


# The online checker auto-locks a cache older than this (nanosiem-core
# license/checker.rs STALE_LICENSE_DAYS); the preflight uses the same bound.
ONLINE_LICENSE_STALE_DAYS = 14


def parse_role_env(path: pathlib.Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.exists():
        return values
    EnvFile(path)
    for number, line in enumerate(secure_read_text(path, "role environment file").splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise UpgradeError(f"invalid role environment line {number}")
        key, encoded = line.split("=", 1)
        try:
            value = json.loads(encoded)
        except json.JSONDecodeError as error:
            raise UpgradeError(f"invalid role environment value on line {number}") from error
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", key) or not isinstance(value, str):
            raise UpgradeError(f"invalid role environment entry on line {number}")
        values[key] = value
    return values


# NAN-6000: simdjson's only kernel in the official amd64 ClickHouse build
# (Haswell) also needs these beside AVX2; without them every JSON parse fails.
SIMDJSON_CPU_FLAGS = ("bmi1", "bmi2", "pclmulqdq")


def simdjson_cpu_message(missing: list[str]) -> str:
    return (
        f"this CPU does not report {' '.join(missing)}, so ClickHouse cannot read any JSON value "
        "(setup fails with 'Cannot parse JSON object here: {}'). Proxmox CPU types x86-64-v3 and "
        "x86-64-v4 lack pclmulqdq: set the VM's CPU type to 'host' (or a custom model with "
        "+pclmulqdq), stop and start the VM, then run the upgrade again. If you cannot, copy "
        "clickhouse/preflight/zz-local-no-simdjson.xml into clickhouse/users.d/ first "
        "(slower JSON parsing)."
    )


class LocalOps:
    def __init__(self, install_dir: pathlib.Path, nano_cli: pathlib.Path, runner: Runner | None = None):
        self.install_dir = install_dir.resolve()
        self.nano_cli = nano_cli.resolve()
        self.runner = runner or Runner()
        self.env_file = EnvFile(self.install_dir / ".env")
        self.env = self.env_file.values()
        self.role_env = parse_role_env(self.install_dir / ".nano-role.env")
        self.legacy_layout: Any | None = None
        self._legacy_transition_rollout = False
        self._legacy_bridge_rollout = False
        self.transition_record = self.install_dir / ".nano-legacy-transition.json"
        self.bridge_record = self.install_dir / ".nano-legacy-bridge.json"
        transition = read_json(self.transition_record) if self.transition_record.is_file() else {}
        bridge = read_json(self.bridge_record) if self.bridge_record.is_file() else {}
        if (
            bridge.get("format") == "nano-legacy-bridge-v1"
            and bridge.get("state") in {"started", "image-tag-published"}
        ):
            self._legacy_bridge_rollout = True
        raw_engine = (
            self.env.get("NANO_STORAGE_ENGINE")
            or self.role_env.get("NANO_STORAGE_ENGINE")
            or ""
        ).strip().lower()
        if raw_engine in ("nanostore", "spool", "nano/spool", "nano-spool", "ocsf", "nano-ocsf") or (
            self.env.get("NANO_STORAGE_INPLACE") == "1"
            or bool((self.env.get("NANO_OCSF_DATA_DIR") or "").strip())
        ):
            self.storage_engine = "nanostore"
        else:
            self.storage_engine = "clickhouse"
        canonical_version_value = self.env.get("NANO_VERSION", "")
        canonical_ready = bool(
            canonical_version_value
            and (
                (self.install_dir / "docker-compose.opensource.yml").is_file()
                or (self.storage_engine == "nanostore" and self._nanostore_compose_file() is not None)
            )
        )
        if not self.role_env and not canonical_ready:
            try:
                self.legacy_layout = nano_legacy_layout.resolve_legacy_layout(
                    self.install_dir,
                    self.nano_cli.parent.parent / "deploy/release/legacy",
                    self.runner,
                )
            except nano_legacy_layout.LegacyLayoutError as error:
                if transition.get("format") == "nano-legacy-transition-v1":
                    raise UpgradeError(
                        "incomplete legacy transition cannot resolve either its source or target layout"
                    ) from error
                raise UpgradeError(str(error)) from error
        self.roles = frozenset(filter(None, self.role_env.get("NANO_ROLE_PROFILES", "").split(",")))
        if not self.roles:
            if self.storage_engine == "nanostore":
                self.roles = frozenset({"postgres", "ingest", "app"})
            else:
                self.roles = frozenset({"clickhouse", "postgres", "ingest", "app"})
            # NAN-5434: a single node's optional monitoring profile is the
            # monitoring role, rolled (and its floor charged) as on a cluster's
            # monitoring host. install.sh sizes it the same way.
            if self._enabled_profiles() & {"monitoring", "*"}:
                self.roles = self.roles | {"monitoring"}
        elif self.storage_engine == "nanostore":
            self.roles = self.roles - frozenset({"clickhouse", "keeper"})
        # NAN-5214: a Patroni member when the inventory has 2+ postgres hosts.
        self.pg_ha = self.role_env.get("NANO_POSTGRES_HA") == "true"
        self.pg_service = "postgres-ha" if self.pg_ha else "postgres"
        self.host_name = self.role_env.get("NANO_HOST_NAME", "single")
        if self.legacy_layout is not None:
            self.edition = self.legacy_layout.edition
            qualified_version = canonical_version(self.legacy_layout.version)
            try:
                self.version = nano_legacy_bridge.effective_runtime_version(
                    qualified_version, self.env.get("IMAGE_TAG", ""), bridge,
                    edition=self.edition,
                )
            except nano_legacy_bridge.LegacyBridgeError as error:
                raise UpgradeError(str(error)) from error
            self.schema_profile = self.legacy_layout.schema_profile
        else:
            self.edition = self.env.get("NANO_EDITION", "open")
            self.version = canonical_version(self.env.get("NANO_VERSION", ""))
            default_schema = "ocsf" if self.storage_engine == "nanostore" else "udm"
            self.schema_profile = self.env.get("NANO_SCHEMA_PROFILE", default_schema)
        self.compose_args = self._compose_args()

    def _nanostore_compose_file(self) -> pathlib.Path | None:
        topo = (self.env.get("NANO_NANOSTORE_TOPOLOGY") or "").strip().lower()
        candidates: list[pathlib.Path] = []
        if topo in ("multivm", "multi-vm"):
            candidates += [
                self.install_dir / "deploy/compose/docker-compose.nanostore-multivm.yml",
                self.install_dir / "docker-compose.nanostore-multivm.yml",
            ]
        candidates += [
            self.install_dir / "deploy/compose/docker-compose.nanostore.yml",
            self.install_dir / "docker-compose.nanostore.yml",
            self.install_dir / "deploy/compose/docker-compose.nanostore-multivm.yml",
            self.install_dir / "docker-compose.nanostore-multivm.yml",
        ]
        for path in candidates:
            if path.is_file() and not path.is_symlink():
                return path
        return None

    def _enabled_profiles(self) -> frozenset[str]:
        """The Compose profiles this host enables (COMPOSE_PROFILES, the
        environment over .env, as Compose reads it)."""
        profiles = os.environ.get(
            "COMPOSE_PROFILES", getattr(self, "env", {}).get("COMPOSE_PROFILES", "")
        )
        return frozenset(item.strip() for item in profiles.split(",") if item.strip())

    def _resource_roles(self) -> frozenset[str]:
        """Return the services that contribute signed resource minima.

        Topology roles remain sourced from ``.nano-role.env``.  On the
        single-node layout, Tenzir is an optional Compose profile rather than
        a topology role, so both the effective environment and the rendered
        service model must say it is enabled before its floor is charged.
        """
        roles = set(self.roles)
        if getattr(self, "role_env", {}):
            return frozenset(roles)
        enabled = self._enabled_profiles()
        if "tenzir" in enabled or "*" in enabled:
            if not self._service_exists("tenzir"):
                raise UpgradeError(
                    "COMPOSE_PROFILES enables tenzir but rendered Compose has no tenzir service"
                )
            roles.add("tenzir")
        return frozenset(roles)

    def runtime_identity(self) -> dict[str, Any]:
        def coordinate(name: str) -> int | None:
            raw = self.role_env.get(name, "")
            if not raw:
                return None
            if not raw.isdigit() or int(raw) < 1:
                raise UpgradeError(f"rendered runtime identity has invalid {name}")
            return int(raw)

        return {
            "host_name": self.host_name,
            "host_id": self.role_env.get("NANO_HOST_ID") or None,
            "address": self.role_env.get(
                "NANO_HOST_ADDRESS",
                self.role_env.get("NANO_CLUSTER_BIND_ADDRESS", "127.0.0.1"),
            ),
            "roles": sorted(self.roles),
            "clickhouse_shard": coordinate("NANO_CLICKHOUSE_SHARD"),
            "clickhouse_replica": coordinate("NANO_CLICKHOUSE_REPLICA"),
            "keeper_id": coordinate("NANO_KEEPER_ID"),
            "deployment_id": self.role_env.get("NANO_DEPLOYMENT_ID", "single"),
            "deployment_identity_sha256": self.role_env.get(
                "NANO_DEPLOYMENT_IDENTITY_SHA256", "single"
            ),
            "version": self.version,
            "edition": self.edition,
        }

    def legacy_physical_archive_inputs(
        self,
    ) -> tuple[nano_legacy_layout.LegacyArchiveInput, ...]:
        """Expose qualified bind roots and conservative bytes to disk planning."""
        if getattr(self, "legacy_layout", None) is None:
            return ()
        return self.legacy_layout.archive_inputs

    def _legacy_compose_args(self) -> list[str]:
        if self.legacy_layout is None:
            raise UpgradeError("legacy Compose arguments requested for a canonical layout")
        arguments = [
            "docker", "compose", "--project-directory", str(self.install_dir),
            "--env-file", str(self.install_dir / ".env"),
        ]
        for compose in self.legacy_layout.compose_files:
            arguments.extend(("-f", str(compose)))
        return arguments

    def _with_preserved_compose_overlays(self, arguments: list[str]) -> list[str]:
        overlays = self.env.get("NANO_COMPOSE_OVERLAYS", "").split()
        for overlay in overlays:
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.ya?ml", overlay):
                raise UpgradeError("NANO_COMPOSE_OVERLAYS contains an invalid file name")
            path = self.install_dir / overlay
            if path.is_symlink() or not path.is_file():
                raise UpgradeError(f"NANO_COMPOSE_OVERLAYS file is missing or symbolic: {overlay}")
            if overlay == METRICS_EXPOSE_OVERLAY:
                # NAN-5408: never publish metrics on an address install.sh refuses.
                reason = metrics_bind_error(
                    self.env.get("NANO_METRICS_BIND_ADDRESS", ""),
                    self.env.get("NANO_METRICS_ALLOW_PUBLIC", ""),
                )
                if reason is not None:
                    raise UpgradeError(
                        f"NANO_METRICS_BIND_ADDRESS in .env: {reason}. Fix it (or remove it) and rerun install.sh"
                    )
            arguments.extend(("-f", str(path)))
        return arguments

    def _compose_args(self) -> list[str]:
        if self.legacy_layout is not None:
            arguments = self._legacy_compose_args()
        elif self.role_env:
            compose = self.install_dir / "deploy/compose/docker-compose.enterprise.yml"
            if not compose.is_file():
                raise UpgradeError("role-split compose file is missing")
            arguments = [
                # Match scripts/nano's installed-layout invocation. Anchoring
                # Compose at the enterprise file's directory resolves its
                # ../../docker-compose.opensource.yml extend to the install
                # root on a real /opt/nano host.
                "docker", "compose", "--project-directory", str(compose.parent),
                "--env-file", str(self.install_dir / ".env"),
                "--env-file", str(self.install_dir / ".nano-role.env"),
                "-f", str(compose),
            ]
        else:
            compose = None
            overlays = self.env.get("NANO_COMPOSE_OVERLAYS", "").split()
            inplace_flag = self.env.get("NANO_STORAGE_INPLACE") == "1"
            has_inplace_overlay = "docker-compose.inplace-nanostore.yml" in overlays
            if inplace_flag and not has_inplace_overlay:
                raise UpgradeError(
                    "NANO_STORAGE_INPLACE=1 is set in .env, but NANO_COMPOSE_OVERLAYS is missing "
                    "docker-compose.inplace-nanostore.yml. Refusing to fall back to bare ClickHouse "
                    "Compose; restore docker-compose.inplace-nanostore.yml in NANO_COMPOSE_OVERLAYS "
                    "or complete rollback with ./install.sh --rollback-to-clickhouse."
                )
            inplace_nanostore = inplace_flag or has_inplace_overlay
            if (
                getattr(self, "storage_engine", "clickhouse") == "nanostore"
                and not inplace_nanostore
            ):
                compose = self._nanostore_compose_file()
            if compose is None:
                compose = self.install_dir / "docker-compose.opensource.yml"
            if not compose.is_file():
                raise UpgradeError("single-node compose file is missing")
            compose_base = [
                "docker", "compose", "--project-directory", str(compose.parent),
                "--env-file", str(self.install_dir / ".env"),
            ]
            project_name = self.env.get("COMPOSE_PROJECT_NAME", "").strip()
            if project_name:
                # Docker Compose v2 gives top-level `name:` (such as
                # `name: nanosiem-nanostore` in deploy/compose/docker-compose.nanostore.yml)
                # precedence over `COMPOSE_PROJECT_NAME` inside `--env-file` unless `-p`
                # is passed explicitly on the CLI.
                compose_base.extend(("-p", safe_compose_project_name(project_name)))
            compose_base.extend(("-f", str(compose)))
            arguments = self._with_preserved_compose_overlays(compose_base)

        # Kept separate from layout selection so the legacy-layout lane can
        # compose its production overlays without replacing this N-1 seam.
        arguments.extend(test_compose_override_arguments(self.install_dir))
        return arguments

    def _ensure_network_pin(self) -> None:
        """NAN-5387: before the first `up`, recreate nano's pinned Compose
        network on NANO_COMPOSE_SUBNET if it has gone missing, so Compose does
        not create an unpinned one that ClickHouse's allow-list refuses.
        Never removes or replaces a network (install.sh owns that)."""
        if getattr(self, "_network_pin_checked", False):
            return
        self._network_pin_checked = True
        subnet = self.env.get("NANO_COMPOSE_SUBNET", "")
        helper = self.install_dir / "scripts/lib/network-pin.sh"
        if not subnet or self.role_env or self.legacy_layout is not None or not helper.is_file():
            return
        self.runner.run(
            ["bash", str(helper), "ensure", subnet, *self.compose_args[2:]],
            timeout=120, check=False,
        )

    def _ensure_vector_native_pki(self) -> None:
        """NAN-5515: before the first `up`, prepare the Vector-native
        listener's mutual-TLS files with scripts/lib/vector-native-pki.sh,
        exactly as install.sh does (same commands, same SAN rule). The upgraded
        Vector config refuses plaintext on :6000; without these files Vector's
        entrypoint locks the listener (every sender refused) rather than
        failing. Single host: listener CA, listener certificate and the sender
        anchor bundle. Role-split ingest host: the anchor bundle from the shared
        .env (its listener is the cluster TLS certificate). Other role-split
        hosts run no Vector. A running Vector is restarted when its files
        changed (it reads them only when the source starts)."""
        if getattr(self, "_vector_native_pki_checked", False):
            return
        self._vector_native_pki_checked = True
        if getattr(self, "storage_engine", "clickhouse") == "nanostore":
            self._grant_spool_key_access()
            return
        helper = self.install_dir / "scripts/lib/vector-native-pki.sh"
        role_env = getattr(self, "role_env", None) or {}
        if getattr(self, "legacy_layout", None) is not None or not helper.is_file():
            return
        if role_env and "ingest" not in (getattr(self, "roles", None) or ()):
            return
        tls_dir = self.install_dir / "config/vector-native"
        if role_env:
            had = (tls_dir / "client-ca.crt").is_file()
            arguments = ["bash", str(helper), "ensure-ingest", "--tls-dir", str(tls_dir),
                         "--env-file", str(self.install_dir / ".env")]
            environment = None
        else:
            had = (tls_dir / "server.crt").is_file()
            environment = {**os.environ, "NANO_VECTOR_NATIVE_SANS": self.env.get("NANO_VECTOR_NATIVE_SANS", "")}
            arguments = [
                "bash", str(helper), "ensure",
                "--pki-dir", str(self.install_dir / ".nano-pki/vector-native"),
                "--tls-dir", str(tls_dir),
                "--base-url", self.env.get("BASE_URL", ""),
            ]
            # Same rule as install.sh: only a specific native bind address.
            bind = self.env.get("NANO_VECTOR_NATIVE_BIND_ADDRESS", "")
            if bind:
                arguments += ["--san", bind]
        result = self.runner.run(arguments, timeout=120, check=False, env=environment)
        if result.returncode != 0:
            detail = ((result.stderr or "").strip().splitlines() or [f"exit {result.returncode}"])[-3:]
            eprint(
                "warning: the Vector-native TLS files were not prepared (" + " ".join(detail)[:600] + "); port "
                "6000 refuses every sender until this is fixed and `./install.sh` is re-run on this host."
            )
            return
        output = result.stdout or ""
        if had and ("server=issued" in output or "anchors=changed" in output or "changed=1" in output):
            # Vector reads its TLS files when the source starts: restart a
            # running one (the `up` may not recreate it).
            self.runner.run([*self.compose_args, "restart", "vector"], timeout=180, check=False)
        if role_env and self.role_env.get("NANO_PRIVATE_TLS", "") != "true":
            eprint("warning: Vector native :6000 is locked on this host: the cluster has no private TLS (plaintext lab).")
        if not had:
            # NAN-5521: repeated in the final summary (role-split hosts print it here only).
            self.vector_native_cutover = not role_env
            eprint("!! Vector native port 6000 now REQUIRES mutual TLS (NAN-5515).")
            eprint("!! Senders without a client certificate from this install's Vector-native anchors are refused.")
            eprint("!! Issue one per sender: scripts/nano vector-client-cert <name>  (prints the Vector sink config;")
            eprint("!! on a role-split cluster, on the first app host)")
        if not role_env:
            expiring = self.runner.run(
                ["bash", str(helper), "expiring", "--pki-dir", str(self.install_dir / ".nano-pki/vector-native"),
                 "--tls-dir", str(tls_dir)], timeout=60, check=False)
            for line in (expiring.stdout or "").splitlines():
                if line.strip():
                    eprint(f"warning: {line.strip()}")

    def _grant_spool_key_access(self) -> None:
        """NAN-6340: the rollout starts nano-spool with `up --no-deps`, which
        skips the one-shot that lets it (uid 999) read the :6000 listener key.
        Run that one-shot here. An in-place nanostore has no port 6000 listener
        and an older release has no such service."""
        if self.env.get("NANO_STORAGE_INPLACE") == "1" or not self._service_exists("spool-key-access"):
            return
        result = self.compose(
            ["run", "--rm", "--no-deps", "--pull", "never", "-T", "spool-key-access"],
            timeout=120, check=False,
        )
        if result.returncode != 0:
            eprint(
                "warning: nano-spool may not be able to read the port 6000 listener key: "
                + self._safe_service_failure(result)
            )

    def _network_pin_owned(self) -> bool:
        """NAN-5435: a canonical single node, where install.sh pins nano's
        Compose network; role-split hosts and legacy layouts never pin."""
        return not (
            getattr(self, "role_env", None)
            or getattr(self, "legacy_layout", None) is not None
            or getattr(self, "_legacy_transition_rollout", False)
            or getattr(self, "_legacy_bridge_rollout", False)
        )

    def _network_pin_helpers(self) -> bool:
        return all(
            (self.install_dir / "scripts/lib" / name).is_file()
            for name in ("network-pin.sh", "compose_network_pin.py")
        )

    def _network_pin(self, command: str) -> dict[str, str]:
        """`scripts/lib/network-pin.sh plan|preview|apply`: install.sh's own
        pin steps (preview is plan without creating anything)."""
        result = self.runner.run(
            ["bash", str(self.install_dir / "scripts/lib/network-pin.sh"), command,
             self.env.get("NANO_COMPOSE_SUBNET", ""), *self.compose_args[2:]],
            timeout=600, check=False,
        )
        if result.returncode != 0:
            raise UpgradeError(
                f"could not {command} nano's Compose network pin: {self._safe_service_failure(result)}"
            )
        lines = (result.stdout or "").strip().splitlines()
        fields = (lines[-1] if lines else "").split("\t")
        fields += [""] * (5 - len(fields))
        return {
            "action": fields[0] or "none", "subnet": fields[1],
            "network": fields[2], "reason": fields[3], "status": fields[4],
        }

    def _network_pin_failure(self, plan: dict[str, str]) -> str | None:
        """Why a plan would leave a RECORDED pin unpinned: the Compose config,
        the subnet choice or the network create failed. Rendering the
        allow-list from the Docker pools then would widen it, so the caller
        refuses instead. `managed` (the operator's Compose files own the
        network) is not a failure: install.sh renders the pools there too."""
        recorded = self.env.get("NANO_COMPOSE_SUBNET", "")
        if not recorded or plan.get("subnet") or plan.get("status") == "managed":
            return None
        return (
            f"nano's Compose network is pinned to {recorded} (NANO_COMPOSE_SUBNET in .env) "
            f"but the pin could not be planned: {plan.get('reason') or 'unknown reason'}. "
            f"Fix the cause ({self.compose_text('config')}; docker network ls) and rerun the upgrade "
            "with --resume; the ClickHouse allow-list was not changed."
        )

    def _render_networks_candidate(
        self, compose_subnet: str, output: pathlib.Path, users_dir: pathlib.Path | None = None,
    ) -> str:
        """Render the ClickHouse user allow-list to `output` with the same
        scripts/lib/clickhouse_networks.py call install.sh makes, and (NAN-5470)
        the users.d ClickHouse mounts (shipped users + workload identities)
        to `users_dir`."""
        script = self.install_dir / "scripts/lib/clickhouse_networks.py"
        users = self.install_dir / "clickhouse/users.d/nanosiem-users.xml"
        extra: list[str] = []
        if users_dir is not None:
            extra = [
                "--workload-template", str(self.install_dir / WORKLOAD_TEMPLATE),
                "--workload-env-file", str(self.install_dir / ".env"),
                "--users-dir-output", str(users_dir),
            ]
        result = self.runner.run(
            ["python3", "-I", str(script), "--users-xml", str(users), *extra,
             "--output", str(output),
             "--compose-subnet", compose_subnet,
             "--ingest-networks", self.env.get("NANO_CLICKHOUSE_INGEST_ALLOWED_NETWORKS", ""),
             "--from-docker", "--", *self.compose_args[2:]],
            timeout=180, check=False,
        )
        if result.returncode != 0:
            raise UpgradeError(
                "could not render the ClickHouse network allow-list: "
                f"{self._safe_service_failure(result)}"
            )
        return (result.stdout or "").strip()

    def _check_agentlane_networks(self, networks_xml: pathlib.Path) -> None:
        """NAN-5361: the Agent Lane allow-list must not overlap nano's users'
        networks (install.sh's check-networks gate)."""
        script = self.install_dir / "deploy/compose/agentlane.py"
        if not script.is_file():
            return
        result = self.runner.run(
            ["python3", "-I", str(script), "check-networks",
             "--env-file", str(self.install_dir / ".env"),
             "--networks-xml", str(networks_xml)],
            timeout=60, check=False,
        )
        if result.returncode != 0:
            raise UpgradeError(
                "the Agent Lane allow-list overlaps the ClickHouse network allow-list: "
                f"{self._safe_service_failure(result)}. Nothing was restarted; fix "
                "NANO_AGENTLANE_ALLOW_CIDRS in .env and rerun the upgrade with --resume."
            )

    def _render_workload_users(self, compose_subnet: str) -> str:
        """NAN-5470: render the users.d ClickHouse mounts (the shipped users
        plus the workload identities with password_sha256_hex from .env and
        the same networks as every other nano user) to CLICKHOUSE_USERS_DIR,
        and record it in .env. Safe at any time: complete users with hashed
        passwords, nothing from the ClickHouse container's environment, and a
        directory no installer package contains. Single node only (role-split
        renders its users.d with render-inventory.py)."""
        if getattr(self, "role_env", None):
            return "role-split: rendered by render-inventory.py"
        if not (self.install_dir / WORKLOAD_TEMPLATE).is_file():
            return "this release ships no workload identities"
        target = self.install_dir / CLICKHOUSE_USERS_DIR
        with tempfile.TemporaryDirectory(prefix="nano-ch-networks.") as scratch:
            self._render_networks_candidate(
                compose_subnet, pathlib.Path(scratch) / "networks.xml", users_dir=target,
            )
        relative = "./" + CLICKHOUSE_USERS_DIR
        if self.env.get("NANO_CLICKHOUSE_USERS_DIR") != relative:
            self.env_file.replace("NANO_CLICKHOUSE_USERS_DIR", relative)
            self.env["NANO_CLICKHOUSE_USERS_DIR"] = relative
        return "rendered"

    def assemble_clickhouse_dirs(self) -> list[str]:
        """NAN-5494: assemble .nano-generated/clickhouse/config.d and users.d
        (scripts/lib/clickhouse_config_dirs.py --record-env, as install.sh
        does): NANO_CLICKHOUSE_CONFIG_DIR, NANO_CLICKHOUSE_USERS_DIR and the
        trees' digest NANO_CLICKHOUSE_CONFIG_SHA256 in .env. A changed tree is
        swapped in beside the running server's, never edited under it.
        Canonical single node only (role-split renders its own with
        render-inventory.py). Also before a legacy-layout transition: the
        v2 Compose file it moves onto refuses to start ClickHouse without the
        trees. Returns the .env keys whose value changed."""
        if getattr(self, "role_env", None):
            return []
        script = self.install_dir / CLICKHOUSE_CONFIG_DIRS_SCRIPT
        if not script.is_file() or not (self.install_dir / "clickhouse/config.d").is_dir() \
                or not (self.install_dir / "docker-compose.opensource.yml").is_file():
            return []
        keys = ("NANO_CLICKHOUSE_CONFIG_DIR", "NANO_CLICKHOUSE_USERS_DIR", "NANO_CLICKHOUSE_CONFIG_SHA256")
        before = {key: self.env.get(key) for key in keys}
        result = self.runner.run(
            ["python3", "-I", str(script), "--root", str(self.install_dir),
             "--env-file", str(self.install_dir / ".env"), "--record-env"],
            timeout=60, check=False,
        )
        if result.returncode != 0:
            raise UpgradeError(
                "could not assemble the ClickHouse config.d / users.d directories: "
                f"{self._safe_service_failure(result)}"
            )
        self.env = self.env_file.values()
        return [key for key in keys if self.env.get(key) != before[key]]

    def _sizing_argv(self, extra: Sequence[str]) -> list[str]:
        """install.sh's resource-sizing.sh call for a single node: the same
        roles (Tenzir / monitoring from COMPOSE_PROFILES in .env), edition and
        planned volume (NANO_PLANNED_GB_PER_DAY / NANO_INGEST_PATH /
        NANO_AVG_EVENT_BYTES in .env, with install.sh's defaults)."""
        profiles_value = self.env.get("COMPOSE_PROFILES", "")
        profiles = {item.strip() for item in profiles_value.split(",") if item.strip()}
        roles = "app,ingest,clickhouse,postgres"
        # install.sh: grep '^COMPOSE_PROFILES=.*tenzir' .env
        tenzir = "tenzir" in profiles_value
        if tenzir:
            roles += ",tenzir"
        if "monitoring" in profiles:
            roles += ",monitoring"
        edition = getattr(self, "edition", "") or self.env.get("NANO_EDITION", "") or "open"
        return [
            "bash", str(self.install_dir / RESOURCE_SIZING_SCRIPT),
            "--topology", "single", "--roles", roles, "--edition", edition, "--shards", "1",
            "--planned-gb-per-day", self.env.get("NANO_PLANNED_GB_PER_DAY", "").strip() or "0",
            "--ingest-path",
            self.env.get("NANO_INGEST_PATH", "").strip() or ("preshaped" if tenzir else "raw"),
            "--avg-event-bytes", self.env.get("NANO_AVG_EVENT_BYTES", "").strip() or "1000",
            *extra, "--format", "env",
        ]

    @staticmethod
    def _sizing_values(stdout: str) -> dict[str, str]:
        values: dict[str, str] = {}
        for line in stdout.splitlines():
            key, separator, value = line.partition("=")
            if not separator or not re.fullmatch(r"[A-Z][A-Z0-9_]*", key) or not value \
                    or "\r" in value:
                raise UpgradeError("resource sizing returned an invalid line")
            values[key] = value
        return values

    def _api_mem_floor_mib(self) -> int:
        """NAN-6292: query this release's scripts/lib/resource-sizing.sh for
        nano-api's minimum memory floor (api_refuse_mib), falling back to
        API_MEM_FLOOR_MIB when the sizer is absent or predates --api-mem-floor."""
        script = self.install_dir / RESOURCE_SIZING_SCRIPT
        runner = getattr(self, "runner", None)
        if script.is_file() and runner is not None:
            edition = (getattr(self, "edition", "") or self.env.get("NANO_EDITION", "") or "open").strip() or "open"
            try:
                result = runner.run(
                    ["bash", str(script), "--edition", edition, "--api-mem-floor"],
                    timeout=30, check=False,
                )
                if result.returncode == 0:
                    values = self._sizing_values(result.stdout)
                    floor = values.get("NANO_API_MEM_FLOOR_MIB", "")
                    if floor.isdigit() and int(floor) > 0:
                        return int(floor)
            except (UpgradeError, OSError, ValueError, subprocess.SubprocessError):
                pass
        return API_MEM_FLOOR_MIB

    def ensure_api_mem_floor(self) -> dict[str, str] | None:
        """NAN-6292: on a single-node upgrade, automatically raise an existing
        NANO_API_MEM_LIMIT in .env that is below this release's safe floor
        (768 MiB, preventing the v2.7.x 566 MiB startup spike from OOM-looping
        on legacy 8-10 GiB installs that recorded 384M-522M). Any configured
        value already >= the floor (auto-sized or operator override) is kept
        untouched. Returns a summary dict when .env was updated, else None."""
        if (
            getattr(self, "role_env", None)
            or getattr(self, "legacy_layout", None) is not None
        ):
            return None
        env_path = self.install_dir / ".env"
        if not env_path.is_file():
            return None
        lines = secure_read_text(env_path, "environment file").splitlines()
        current_raw = effective_env_value(lines, "NANO_API_MEM_LIMIT") or self.env.get("NANO_API_MEM_LIMIT", "").strip()
        current_mib = memory_limit_mib(current_raw)
        if current_mib is None:
            return None
        floor_mib = self._api_mem_floor_mib()
        if current_mib >= floor_mib:
            return None
        operator_line = key_set_by_operator(lines, "NANO_API_MEM_LIMIT")
        target_value = format_memory_mib(floor_mib)
        if not self.env_file.raise_memory_key("NANO_API_MEM_LIMIT", target_value, floor_mib):
            return None
        self.env = self.env_file.values()
        if operator_line:
            eprint(
                f"note: raised NANO_API_MEM_LIMIT in .env from {current_raw} to {target_value} "
                f"(configured value was below this release's {floor_mib} MiB minimum for nano-api, "
                "which causes startup out-of-memory kills). Re-run ./install.sh after the upgrade "
                "to recalculate all container limits together."
            )
        else:
            eprint(
                f"note: raised auto-sized NANO_API_MEM_LIMIT in .env from {current_raw} to {target_value} "
                f"(below this release's {floor_mib} MiB minimum for nano-api, which causes startup "
                "out-of-memory kills). Re-run ./install.sh after the upgrade to recalculate all "
                "container limits together."
            )
        return {"key": "NANO_API_MEM_LIMIT", "previous": current_raw, "value": target_value}

    def _best_effort_ensure_api_mem_floor(self) -> dict[str, str] | None:
        try:
            return self.ensure_api_mem_floor()
        except (UpgradeError, OSError, ValueError, AttributeError) as error:
            eprint(
                f"warning: could not check NANO_API_MEM_LIMIT against this release's memory floor ({error}); "
                "keeping the installed value."
            )
            return None

    def fill_missing_sizing_keys(self, *, ensure_api_floor: bool = True) -> list[str]:
        """NAN-5669: a single-node upgrade keeps the installed host sizing (the
        installer-managed block of .env and the ClickHouse sizing XML), so a
        sizing key a release introduces (v2.0.33's ClickHouse spill caps,
        NAN-5636) never reached an upgraded install, which then ran the static
        80 GB server cap. Fill exactly those keys, as an install.sh re-run on
        this host writes them: install.sh's first sizing pass (host defaults,
        the invoking environment's overrides) gives the block value of each
        key the .env does not assign anywhere; every key it does assign (block
        default or operator line) keeps its value, so nothing else is
        re-sized (small installs keep their light defaults). install.sh's
        second pass (the merged .env as overrides) then renders the ClickHouse
        sizing XML, and the assembled config digest is recorded, so the
        ClickHouse rollout recreates the server onto it. Canonical single node
        only: role-split hosts re-render their sizing with
        render-inventory.py. Best effort: any sizing failure keeps the
        installed sizing with a warning. Returns the keys added (names only)."""
        if (
            getattr(self, "role_env", None)
            or getattr(self, "legacy_layout", None) is not None
            or getattr(self, "storage_engine", "clickhouse") == "nanostore"
        ):
            return []
        if not (self.install_dir / RESOURCE_SIZING_SCRIPT).is_file():
            return []
        # NAN-6292: raise a legacy below-floor NANO_API_MEM_LIMIT before pass 2
        # renders host.env and even when no new sizing keys are missing.
        if ensure_api_floor:
            self._best_effort_ensure_api_mem_floor()
        try:
            missing = self._fill_missing_sizing_keys()
        except (UpgradeError, OSError, ValueError, AttributeError) as error:
            eprint(
                f"warning: could not size this release's new sizing keys ({error}); ClickHouse "
                "keeps its installed limits. Re-run install.sh on this host once that is fixed."
            )
            return []
        self.warn_small_postgres_pools()
        if not missing:
            return []
        eprint(
            "note: added this release's new sizing keys to the .env sizing block, sized for this "
            "host as install.sh sizes them: "
            + ", ".join(f"{key}={value}" for key, value in missing.items())
            + ". Existing values were kept; ClickHouse restarts onto them in the rollout."
        )
        self.assemble_clickhouse_dirs()
        return list(missing)

    def warn_small_postgres_pools(self) -> bool:
        """NAN-5892: on EVERY single-node upgrade (not only the one that first
        sized the pools), warn loudly when the installed PostgreSQL limit is
        below what nano's connection pools need, with the exact setting to
        raise. Best effort: an unreadable limit or sizing prints nothing.
        Returns whether it warned."""
        limit = self.env.get("POSTGRES_MEM_LIMIT", "").strip()
        mib = memory_limit_mib(limit)
        if mib is None:
            return False
        try:
            result = self.runner.run(
                ["bash", str(self.install_dir / RESOURCE_SIZING_SCRIPT), "--pg-pool-plan", str(mib)],
                timeout=60, check=False,
            )
            plan = self._sizing_values(result.stdout) if result.returncode == 0 else {}
        except (UpgradeError, OSError, ValueError, subprocess.SubprocessError):
            return False
        if plan.get("NANO_PG_UNDERFUNDED") != "1" or not plan.get("NANO_PG_BUDGET_FLOOR_MIB", "").isdigit():
            return False
        try:
            lines = secure_read_text(self.install_dir / ".env", "environment file").splitlines()
        except (UpgradeError, OSError):
            lines = []
        pools = {key: self.env.get(key, "").strip() or plan.get(key, "") for key in PG_POOL_SIZING_KEYS}
        eprint(small_postgres_pool_warning(
            limit, int(plan["NANO_PG_BUDGET_FLOOR_MIB"]), pools,
            operator_line=key_set_by_operator(lines, "POSTGRES_MEM_LIMIT"),
            install_dir=self.install_dir, fresh_mib=self._fresh_postgres_limit_mib(),
            has_sizing_block=any(line.strip().startswith(SIZING_BLOCK_END) for line in lines),
            git_checkout=(self.install_dir / ".git").exists(),
        ))
        return True

    def _fresh_postgres_limit_mib(self) -> int | None:
        """NAN-6133: the POSTGRES_MEM_LIMIT an install.sh re-run writes into
        the sizing block on this host, from the host facts the install
        recorded (no Docker probe). None when unknown; best effort."""
        recorded = [
            self.env.get(key, "").strip()
            for key in ("NANO_DETECTED_CPU_CORES", "NANO_DETECTED_MEMORY_MIB", "VECTOR_DATA_CAPACITY_BYTES")
        ]
        if not all(value.isdigit() and int(value) > 0 for value in recorded):
            return None
        environment = dict(os.environ)
        environment["NANO_SKIP_HOST_MINIMUMS"] = "1"
        environment["NANO_VECTOR_DATA_STORAGE_MODE"] = "named"
        try:
            values, _ = self._run_sizing(
                ["--cpu", recorded[0], "--memory-mib", recorded[1],
                 "--vector-data-capacity-bytes", recorded[2]],
                environment,
            )
        except (UpgradeError, OSError, ValueError, subprocess.SubprocessError):
            return None
        return memory_limit_mib(values.get("POSTGRES_MEM_LIMIT", ""))

    def _run_sizing(self, extra: Sequence[str], environment: dict[str, str]) -> tuple[dict[str, str], str]:
        """resource-sizing.sh with install.sh's arguments: (values, stdout)."""
        result = self.runner.run(self._sizing_argv(extra), timeout=300, check=False, env=environment)
        if result.returncode != 0:
            reason = (result.stderr or "").strip().splitlines()
            raise UpgradeError(
                "resource sizing refused this host: "
                + (reason[-1] if reason else f"exit {result.returncode}")
            )
        return self._sizing_values(result.stdout), result.stdout

    def _fill_missing_sizing_keys(self) -> dict[str, str]:
        env_path = self.install_dir / ".env"
        lines = secure_read_text(env_path, "environment file").splitlines()
        if add_keys_to_managed_block(lines, SIZING_BLOCK_BEGIN, SIZING_BLOCK_END, {}) is None:
            return {}  # no installer sizing block: install.sh writes it
        assigned = {match.group(1) for match in map(ENV_ASSIGNMENT.match, lines) if match}
        environment = dict(os.environ)
        # The host already runs nano: an upgrade fills keys, it never
        # refuses a running host over install-time minimums.
        environment["NANO_SKIP_HOST_MINIMUMS"] = "1"
        # Cheap key listing first, from the recorded host facts (no Docker
        # probe): most upgrades add no sizing key and stop here.
        recorded = [
            self.env.get(key, "").strip()
            for key in ("NANO_DETECTED_CPU_CORES", "NANO_DETECTED_MEMORY_MIB", "VECTOR_DATA_CAPACITY_BYTES")
        ]
        if all(value.isdigit() and int(value) > 0 for value in recorded):
            with contextlib.suppress(UpgradeError):
                listed, _ = self._run_sizing(
                    ["--cpu", recorded[0], "--memory-mib", recorded[1],
                     "--vector-data-capacity-bytes", recorded[2]],
                    {**environment, "NANO_VECTOR_DATA_STORAGE_MODE": "named"},
                )
                if set(listed) <= assigned:
                    return {}
        model = json.loads(self.compose(["config", "--format", "json"], timeout=120).stdout)
        storage_mode = vector_data_storage_mode(model)
        extra: list[str] = []
        if storage_mode == "bind" and not environment.get("NANO_VECTOR_DATA_CAPACITY_BYTES"):
            # install.sh needs the operator's capacity here; it is recorded.
            capacity = self.env.get("VECTOR_DATA_CAPACITY_BYTES", "").strip()
            if capacity.isdigit():
                extra = ["--vector-data-capacity-bytes", capacity]
        environment["NANO_VECTOR_DATA_STORAGE_MODE"] = storage_mode
        # install.sh pass 1: the block defaults, with the operator's own lines
        # (outside the block) as overrides, exactly as install.sh runs it.
        defaults, _ = self._run_sizing([*extra, "--operator-env", str(env_path)], environment)
        missing = {key: value for key, value in defaults.items() if key not in assigned}
        if not missing:
            return {}
        # The pools are re-derived by pass 2 from the installed limits, so
        # they stay out of the overrides it reads.
        staged_keys = {key: value for key, value in missing.items() if key not in PG_POOL_SIZING_KEYS}
        merged = add_keys_to_managed_block(lines, SIZING_BLOCK_BEGIN, SIZING_BLOCK_END, staged_keys)
        if merged is None:
            return {}
        generated = self.install_dir / ".nano-generated"
        generated.mkdir(mode=0o755, exist_ok=True)
        stage = pathlib.Path(tempfile.mkdtemp(prefix=".sizing-fill-", dir=generated))
        try:
            staged_env = stage / "merged.env"
            descriptor = os.open(staged_env, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write("\n".join(merged) + "\n")
            # install.sh pass 2: the merged .env as overrides renders the XML.
            # NAN-5822: the PostgreSQL limit and shared_buffers the install
            # runs (block or operator line) are passed as explicit overrides,
            # so the pools are re-derived for them; block keys alone never
            # count as overrides.
            installed_pg = [
                f"{key}={self.env[key].strip()}"
                for key in ("POSTGRES_MEM_LIMIT", "POSTGRES_SHARED_BUFFERS")
                if self.env.get(key, "").strip()
            ]
            pg_overrides = [arg for pair in installed_pg for arg in ("--override", pair)]
            rendered_values, rendered = self._run_sizing([
                *extra, "--override-env", str(staged_env), *pg_overrides,
                "--server-output", str(stage / "clickhouse-config.xml"),
                "--users-output", str(stage / "clickhouse-users.xml"),
            ], environment)
            for key in PG_POOL_SIZING_KEYS:
                if key in missing and key in rendered_values:
                    missing[key] = rendered_values[key]
            if any(key in missing and missing[key] != defaults.get(key) for key in PG_POOL_SIZING_KEYS):
                eprint(
                    "note: sized this install's PostgreSQL connection pools for its PostgreSQL limit "
                    f"(POSTGRES_MEM_LIMIT={self.env.get('POSTGRES_MEM_LIMIT', '?')}), which is below what "
                    "a fresh install on this host gets. Re-run install.sh on this host to resize "
                    "PostgreSQL and the pools together (NAN-5822)."
                )
            # The rendered files first, then .env: a crash in between leaves
            # the keys missing, so a resumed prepare renders both again.
            # install.sh always renders into .nano-generated/sizing.
            sizing_dir = self.install_dir / SIZING_DIR_DEFAULT
            sizing_dir.mkdir(parents=True, exist_ok=True)
            (stage / "host.env").write_text(rendered, encoding="utf-8")
            for name, mode in (
                ("clickhouse-config.xml", 0o644), ("clickhouse-users.xml", 0o644), ("host.env", 0o600),
            ):
                (stage / name).chmod(mode)
                os.replace(stage / name, sizing_dir / name)
        finally:
            shutil.rmtree(stage, ignore_errors=True)
        if not self.env_file.add_to_managed_block(SIZING_BLOCK_BEGIN, SIZING_BLOCK_END, missing):
            return {}
        self.env = self.env_file.values()
        return missing

    def _render_clickhouse_networks(self, compose_subnet: str) -> str:
        """NAN-5435: render the allow-list to a private candidate, gate it
        (Agent Lane overlap), then install it in place (Compose bind-mounts the
        file; ClickHouse reloads it within seconds)."""
        if getattr(self, "storage_engine", "clickhouse") == "nanostore":
            return "skipped (nanostore)"
        script = self.install_dir / "scripts/lib/clickhouse_networks.py"
        users = self.install_dir / "clickhouse/users.d/nanosiem-users.xml"
        if not script.is_file() or not users.is_file():
            eprint(
                "warning: scripts/lib/clickhouse_networks.py or clickhouse/users.d is missing; "
                "ClickHouse users keep their current network allow-list."
            )
            return "skipped"
        target = self.install_dir / ".nano-generated/clickhouse/networks.xml"
        with tempfile.TemporaryDirectory(prefix="nano-ch-networks.") as scratch:
            candidate = pathlib.Path(scratch) / "networks.xml"
            self._render_networks_candidate(compose_subnet, candidate)
            self._check_agentlane_networks(candidate)
            text = candidate.read_text(encoding="utf-8")
        changed = not target.is_file() or target.read_text(encoding="utf-8") != text
        if changed:
            target.parent.mkdir(parents=True, exist_ok=True)
            mode = "r+" if target.is_file() else "w"
            with open(target, mode, encoding="utf-8") as handle:
                handle.seek(0)
                handle.write(text)
                handle.truncate()
            target.chmod(0o644)
        # NAN-5470: the workload identities follow the same allow-list.
        self._render_workload_users(compose_subnet)
        # NAN-5494: copy the new allow-list (and the sizing / tiering) into the
        # directories ClickHouse mounts.
        self.assemble_clickhouse_dirs()
        networks_file = "./.nano-generated/clickhouse/networks.xml"
        if self.env.get("NANO_CLICKHOUSE_NETWORKS_FILE") != networks_file:
            self.env_file.replace("NANO_CLICKHOUSE_NETWORKS_FILE", networks_file)
            self.env["NANO_CLICKHOUSE_NETWORKS_FILE"] = networks_file
        ingest = self.env.get("NANO_CLICKHOUSE_INGEST_ALLOWED_NETWORKS", "")
        eprint(
            f"ClickHouse users accept connections from loopback and "
            f"{compose_subnet or 'the Docker networks'} only"
            + (f" (nanosiem_ingest also from {ingest})" if ingest else "")
        )
        return "changed" if changed else "unchanged"

    def _check_clickhouse_network_clients(self) -> str:
        """NAN-5435 preflight: clients that used nano's ClickHouse users in the
        last 7 days from an address the upgraded allow-list refuses (an
        external direct-OCSF writer, a BI tool on the LAN). Same pattern as
        install.sh's clickhouse_default_user_preflight; read-only."""
        script = self.install_dir / "scripts/lib/clickhouse_networks.py"
        users_xml = self.install_dir / "clickhouse/users.d/nanosiem-users.xml"
        if not script.is_file() or not users_xml.is_file():
            return "allow-list renderer is not installed; nothing changes"
        preview = {"subnet": "", "status": "", "reason": "", "action": "none"}
        if self._network_pin_helpers():
            preview = self._network_pin("preview")
            failure = self._network_pin_failure(preview)
            if failure:
                raise UpgradeError(failure)
        with tempfile.TemporaryDirectory(prefix="nano-ch-networks.") as scratch:
            candidate = pathlib.Path(scratch) / "networks.xml"
            self._render_networks_candidate(preview["subnet"], candidate)
            self._check_agentlane_networks(candidate)
            allowed = allow_list_networks(candidate)
        names = [name for name in allowed if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name)]
        if not names:
            return "no ClickHouse users to check"
        quoted = ", ".join(f"'{name}'" for name in names)
        try:
            rows = self._ch_query(
                # NAN-5474: only queries a client sent. ClickHouse's own work
                # (refreshable materialized views, distributed sub-queries,
                # clickhouse-local) never crosses the allow-list.
                "SELECT user, IPv6NumToString(address), count(), max(event_time) "
                "FROM system.query_log WHERE event_date >= today() - 7 AND type = 'QueryStart' "
                "AND is_initial_query = 1 AND toString(interface) NOT IN ('Local', 'Background') "
                "AND address NOT IN (toIPv6('::'), toIPv6('::ffff:0.0.0.0'), toIPv6('::1')) "
                "AND NOT isIPAddressInRange(IPv6NumToString(address), '::ffff:127.0.0.0/104') "
                # No LIMIT: the rows are (user, address) groups, a handful per
                # client, and a cap would drop a low-volume external writer
                # behind busy internal ones before the filtering in Python.
                f"AND user IN ({quoted}) GROUP BY user, address ORDER BY count() DESC",
                timeout=120,
            )
        except UpgradeError as error:
            # As install.sh's clickhouse_default_user_preflight: no query log
            # (disabled, or ClickHouse down) means nothing to report.
            return f"could not read system.query_log ({error}); clients not checked"
        enforced = self._current_clickhouse_allow_list(names)
        # NAN-5494: a package extract over a v2.0.27/v2.0.28 install could
        # detach the allow-list mount, so ClickHouse enforces the SHIPPED
        # fallback (every private range) instead of the rendered pin. Judge
        # clients against the rendered pin, never the widened fallback. A
        # client the widened list admits but the pin refuses is:
        #   * from before the detach: refused by the pin when it last
        #     connected (nano's own pre-pin containers), so the upgrade
        #     changes nothing for it; listed, no acknowledgement;
        #   * from after it (or when the detach time is unknown): it only got
        #     in through the widening, and the upgrade locks it out again, so
        #     it is reported like any other refused client (ack required).
        current, widened, detached_at = self._undo_widened_allow_list(enforced)
        refused = refused_clients(rows, allowed, current)
        note = ""
        if widened:
            via_fallback = [row for row in refused_clients(rows, allowed, enforced) if row not in refused]
            since = [row for row in via_fallback if not _seen_before(row[3], detached_at)]
            earlier = [row for row in via_fallback if row not in since]
            refused += since
            note = (
                f" WARNING: ClickHouse enforces the shipped fallback allow-list (loopback and every "
                f"private range) for {', '.join(widened)} instead of the rendered pin "
                f"({self._rendered_networks_path().relative_to(self.install_dir)}): a ClickHouse config "
                "file mount was detached when an installer package was extracted (NAN-5494). Clients were "
                "judged against the rendered pin. The upgrade re-renders ClickHouse's configuration and "
                "recreates ClickHouse onto it; to restore the pin without upgrading, re-run install.sh from "
                "this release."
            )
            if earlier:
                note += (
                    " Refused by the pin before the extract, unchanged by the upgrade: "
                    + "; ".join(f"{user} from {address} ({count} queries, last {last})"
                                for user, address, count, last in earlier) + "."
                )
            if since:
                note += (
                    " Connected only while the allow-list was widened"
                    + ("" if detached_at else " (detach time unknown)")
                    + ", refused again after the upgrade: "
                    + "; ".join(f"{user} from {address}" for user, address, _, _ in since)
                    + " (listed below)."
                )
            else:
                note += " NANO_ACK_CH_NETWORK_LOCKOUT is not needed for this."
            eprint(f"warning:{note}")
        if not refused:
            return (
                f"no client of {len(names)} ClickHouse users in the last 7 days is outside "
                f"the upgraded allow-list ({preview['subnet'] or 'Docker networks'})"
            ) + note
        listing = "; ".join(f"{user} from {address} ({count} queries, last {last})"
                            for user, address, count, last in refused)
        ingest = [address for user, address, _, _ in refused if user == INGEST_USER_NAME]
        others = sorted({user for user, _, _, _ in refused if user != INGEST_USER_NAME})
        advice = []
        if ingest:
            current = [item for item in re.split(r"[,\s]+", self.env.get(
                "NANO_CLICKHOUSE_INGEST_ALLOWED_NETWORKS", "")) if item]
            value = ",".join(dict.fromkeys([*current, *ingest]))
            advice.append(
                f"keep the direct writers: set NANO_CLICKHOUSE_INGEST_ALLOWED_NETWORKS={value} in .env"
            )
        if others:
            advice.append(
                f"{', '.join(others)} accept only loopback and nano's network after the upgrade: "
                "move those clients to nanosiem_ingest (writers) or accept that they stop"
            )
        message = (
            "after the upgrade ClickHouse refuses these clients (last 7 days): "
            f"{listing}. To continue, {'; '.join(advice)}, or rerun with "
            "--ack-clickhouse-network-lockout (NANO_ACK_CH_NETWORK_LOCKOUT=1)."
        ) + note
        if os.environ.get("NANO_ACK_CH_NETWORK_LOCKOUT") == "1":
            return f"acknowledged (NANO_ACK_CH_NETWORK_LOCKOUT=1): {message}"
        raise UpgradeError(message)

    def _rendered_networks_path(self) -> pathlib.Path:
        value = (self.env.get("NANO_CLICKHOUSE_NETWORKS_FILE") or "").strip() or "./.nano-generated/clickhouse/networks.xml"
        path = pathlib.Path(value)
        return path if path.is_absolute() else self.install_dir / path

    def _undo_widened_allow_list(
        self, current: dict[str, list[Any]] | None,
    ) -> tuple[dict[str, list[Any]] | None, list[str], dt.datetime | None]:
        """NAN-5494: users for which ClickHouse enforces exactly the shipped
        fallback networks (clickhouse/users.d/nanosiem-users.xml) while the
        running server has the rendered allow-list bind-mounted and reads
        something else there: the mount was detached by a package extract
        (_allow_list_mount_detached). Returns `current` with those users'
        entries replaced by the rendered ones, their names, and when the
        mount was detached (None: unknown).

        Both conditions are needed: a rendered file that was never mounted
        (an earlier failed run rendered the pin, ClickHouse never moved onto
        it) is not what ClickHouse enforced, and its clients are reported."""
        if not current:
            return current, [], None
        rendered_path = self._rendered_networks_path()
        shipped_path = self.install_dir / "clickhouse/users.d/nanosiem-users.xml"
        try:
            rendered = allow_list_networks(rendered_path) if rendered_path.is_file() else {}
            fallback = allow_list_networks(shipped_path) if shipped_path.is_file() else {}
        except (ET.ParseError, OSError):
            return current, [], None
        widened = sorted(
            user for user, networks in current.items()
            if user in rendered and user in fallback
            and _canonical_networks(networks) == _canonical_networks(fallback[user])
            and _canonical_networks(rendered[user]) != _canonical_networks(fallback[user])
        )
        if not widened:
            return current, [], None
        detached, detached_at = self._allow_list_mount_detached(rendered_path)
        if not detached:
            return current, [], None
        return {**current, **{user: rendered[user] for user in widened}}, widened, detached_at

    def _allow_list_mount_detached(self, rendered: pathlib.Path) -> tuple[bool, dt.datetime | None]:
        """NAN-5494: (True, when) when the running ClickHouse bind-mounts
        `rendered` as a single file (a v2.0.27/v2.0.28 Compose file) but reads
        different content at the mount's destination: the extract that
        replaced the shipped placeholder under it detached the mount. `when`
        is the placeholder's change time (the extract), None if unknown.
        Unknown detach state is (False, None)."""
        try:
            container = self._service_container("clickhouse")
            inspected = self.runner.run(
                ["docker", "inspect", "--format", "{{json .Mounts}}", container], timeout=30, check=False,
            )
            mounts = json.loads(inspected.stdout or "[]")
            expected = rendered.read_bytes()
            target = rendered.resolve()
        except Exception:  # UpgradeError, OSError, JSON: cannot prove it
            return False, None
        mounts = [mount for mount in mounts if isinstance(mount, dict)] if isinstance(mounts, list) else []
        for mount in mounts:
            if mount.get("Type") != "bind":
                continue
            destination = str(mount.get("Destination", ""))
            if not destination.endswith("/users.d/zzzz-nano-networks.xml"):
                continue
            try:
                if pathlib.Path(str(mount.get("Source", ""))).resolve() != target:
                    continue
            except OSError:
                continue
            state, content = compose_stale_mounts.read_container_file(container, destination)
            if state == "missing" or (state == "ok" and content != expected):
                when = None
                for parent in mounts:
                    if parent.get("Type") == "bind" and parent.get("Destination") == destination.rsplit("/", 1)[0]:
                        with contextlib.suppress(OSError):
                            placeholder = pathlib.Path(str(parent.get("Source", ""))) / destination.rsplit("/", 1)[1]
                            when = dt.datetime.fromtimestamp(placeholder.stat().st_ctime, dt.timezone.utc)
                return True, when
        return False, None

    def _current_clickhouse_allow_list(self, names: list[str]) -> dict[str, list[Any]] | None:
        """NAN-5474: the allow-list ClickHouse ENFORCES now, read from
        system.users. Not .env or the rendered file: an earlier failed run may
        have rendered and recorded the pinned list before ClickHouse was
        recreated onto it. Any error is "unknown" (None): every client the
        upgraded list refuses is then reported."""
        quoted = ", ".join(f"'{name}'" for name in names)
        try:
            rows = self._ch_query(
                "SELECT name, arrayStringConcat(host_ip, ','), arrayStringConcat(host_names, ','), "
                "length(host_names_regexp) + length(host_names_like) "
                f"FROM system.users WHERE name IN ({quoted})",
                timeout=60,
            )
        except UpgradeError:
            return None
        return enforced_allow_list(rows)

    def network_pin_plan(self) -> dict[str, Any]:
        """NAN-5435: what install.sh does before ClickHouse restarts. Pin nano's
        Compose network (an install from before v2.0.25 runs on Compose's own,
        and keeps its subnet), record NANO_COMPOSE_SUBNET, and narrow the
        ClickHouse allow-list to it. Moving the stack onto the pinned network
        is network_pin_apply, after the rollout."""
        if not self._network_pin_owned():
            return {"action": "skipped"}
        is_nanostore = getattr(self, "storage_engine", "clickhouse") == "nanostore"
        if not self._network_pin_helpers():
            eprint("warning: scripts/lib/network-pin.sh is missing; nano's Compose network is not pinned.")
            if not is_nanostore and self.env.get("NANO_COMPOSE_SUBNET"):
                raise UpgradeError(
                    "NANO_COMPOSE_SUBNET is recorded but scripts/lib/network-pin.sh is missing; "
                    "refusing to widen the ClickHouse allow-list to the Docker pools"
                )
            if is_nanostore:
                return {"action": "skipped", "allow_list": "skipped (nanostore)"}
            return {"action": "skipped", "allow_list": self._render_clickhouse_networks("")}
        plan = self._network_pin("plan")
        failure = self._network_pin_failure(plan)
        if failure:
            raise UpgradeError(failure)
        if plan["subnet"]:
            if self.env.get("NANO_COMPOSE_SUBNET") != plan["subnet"]:
                self.env_file.replace("NANO_COMPOSE_SUBNET", plan["subnet"])
                self.env["NANO_COMPOSE_SUBNET"] = plan["subnet"]
            eprint(f"nano's Compose network {plan['network']} is pinned to {plan['subnet']}")
        else:
            if is_nanostore:
                eprint(f"warning: nano's Compose network is not pinned ({plan['reason'] or 'unknown reason'}).")
            else:
                eprint(
                    f"warning: nano's Compose network is not pinned ({plan['reason'] or 'unknown reason'}); "
                    "ClickHouse keeps admitting Docker's address pools."
                )
        if is_nanostore:
            return {**plan, "allow_list": "skipped (nanostore)"}
        return {**plan, "allow_list": self._render_clickhouse_networks(plan["subnet"])}

    def network_pin_apply(self, timeout: int, resumed: bool = False) -> dict[str, Any]:
        """NAN-5435: move the stack onto (or off) nano's pinned network, as
        install.sh does right before it starts the stack: Vector drained, a
        one-time stop of every service, the network replaced, then the whole
        stack started. `resumed`: an earlier attempt of this step was
        interrupted, possibly after it stopped the stack, so the stack is
        started even when the network needs nothing more, but never unpinned."""
        if not self._network_pin_owned() or not self._network_pin_helpers():
            return {"action": "skipped"}
        plan = self._network_pin("plan")
        failure = self._network_pin_failure(plan)
        if failure:
            raise UpgradeError(failure)
        if plan["action"] not in {"replace", "release"}:
            if resumed:
                if (
                    self.env.get("NANO_COMPOSE_SUBNET")
                    and plan["status"] != "managed"
                    and (not plan["subnet"] or plan["reason"])
                ):
                    raise UpgradeError(
                        "the interrupted network move cannot be finished: "
                        f"{plan['reason'] or 'no pinned subnet was planned'}. The stack was "
                        "not started unpinned; fix the cause and rerun the upgrade with --resume."
                    )
                self.compose(["up", "-d", "--pull", "missing"], timeout=timeout)
            return plan
        is_nanostore = getattr(self, "storage_engine", "clickhouse") == "nanostore"
        if plan["action"] == "replace":
            if is_nanostore:
                eprint(
                    f"Moving every service onto nano's pinned network {plan['network']} "
                    f"({plan['subnet']}): stopping the stack first"
                )
            else:
                eprint(
                    f"Moving every service onto nano's pinned network {plan['network']} "
                    f"({plan['subnet']}): draining Vector and stopping the stack first"
                )
        else:
            if is_nanostore:
                eprint(
                    "Your Compose files manage nano's network now: stopping the stack to "
                    f"retire the pinned {plan['network']}"
                )
            else:
                eprint(
                    "Your Compose files manage nano's network now: draining Vector and stopping "
                    f"the stack to retire the pinned {plan['network']}"
                )
        if is_nanostore:
            running_all = self.compose(
                ["--profile", "*", "ps", "--status", "running", "--services"],
                timeout=30, check=False,
            ).stdout.split()
            if "clickhouse" in running_all:
                eprint(
                    "note: ClickHouse is still running for historical backfill; deferring "
                    "Compose network replacement so backfill is not interrupted."
                )
                return {**plan, "action": "deferred-backfill"}
        else:
            # The same drain the ingest rollout does before it stops Vector: every
            # buffered event is delivered before `down`.
            self._close_single_node_ingest()
            self._drain_vector(min(timeout, 300))
        applied = self._network_pin("apply")
        self.compose(["up", "-d", "--pull", "missing"], timeout=timeout)
        # `down` recreated nginx (its tmpfs marker is gone): ingest is open.
        self._single_ingest_closed = False
        return applied

    def compose_text(self, *arguments: str) -> str:
        """NAN-5966: a `docker compose ...` command an operator can paste: this
        install's own project and files (a bare `docker compose` finds no
        stack in an install folder)."""
        try:
            base = list(self.compose_args)
        except Exception:  # noqa: BLE001 - a hint must never raise
            base = ["docker", "compose"]
        return shlex.join([*base, *arguments])

    def _compose_subprocess_env(self, env: dict[str, str] | None) -> dict[str, str] | None:
        """Keep exported shell vars (e.g. NANO_VERSION after `source .env`) from
        overriding `--env-file <install>/.env` in child `docker compose` calls."""
        if env is not None:
            return env
        never_scrub = {
            "PATH", "HOME", "USER", "TMPDIR", "LANG", "LC_ALL",
            "DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY",
            "DOCKER_CERT_PATH", "COMPOSE_PROFILES",
        }
        scrub_keys = (
            set(getattr(self, "env", None) or ())
            | set(getattr(self, "role_env", None) or ())
            | {
                "NANO_VERSION", "NANO_IMAGE_PREFIX", "NANO_EDITION",
                "NANO_STORAGE_ENGINE", "NANO_STORAGE_INPLACE", "NANO_OCSF_DATA_DIR",
                "NANO_NANOSTORE_TOPOLOGY", "NANO_COMPOSE_OVERLAYS",
                "NANO_NOFILE_LIMIT", "NANO_NOFILE_LIMIT_AUTO",
                "NANO_SCHEMA_PROFILE", "NANO_TIERING", "NANO_COMPOSE_SUBNET",
                "NANO_NGINX_CONF", "IMAGE_TAG",
            }
        ) - never_scrub
        leaked = [key for key in scrub_keys if key in os.environ]
        if not leaked:
            return None
        cleaned = dict(os.environ)
        for key in leaked:
            cleaned.pop(key, None)
        return cleaned

    def compose(
        self, arguments: Sequence[str], *, timeout: int = 120,
        input_text: str | None = None, check: bool = True,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        if arguments and arguments[0] == "up":
            self._ensure_network_pin()
            self._ensure_vector_native_pki()
        return self.runner.run(
            [*self.compose_args, *arguments], timeout=timeout,
            input_text=input_text, check=check, env=self._compose_subprocess_env(env),
        )

    def _safe_service_failure(self, result: subprocess.CompletedProcess[str]) -> str:
        """Return one bounded child diagnostic after removing configured secrets."""
        output = "\n".join((result.stdout or "", result.stderr or ""))
        for key, value in self.env.items():
            if value and re.search(r"PASSWORD|SECRET|TOKEN|KEY|CREDENTIAL", key, re.I):
                output = output.replace(value, "[REDACTED]")
        output = re.sub(r"(://[^:/\s]+:)[^@\s]+(@)", r"\1[REDACTED]\2", output)
        output = re.sub(
            r"(?i)(password|secret|token|credential)(\s*[=:]\s*)[^\s,;]+",
            r"\1\2[REDACTED]",
            output,
        )
        lines = [re.sub(r"\x1b\[[0-9;]*m", "", line).strip()
                 for line in output.splitlines() if line.strip()]
        actionable = [
            line for line in lines
            if "DB::Exception:" in line or re.search(r"\b(error|failed|failure)\b", line, re.I)
        ]
        return (actionable[-1] if actionable else f"process exited {result.returncode}")[:500]

    def _configured_services(self) -> set[str]:
        """Services this host's Compose project actually runs.

        NAN-5213: a multi-app host keeps the `dragonfly` service defined but
        scaled to zero (`deploy.replicas: 0`, the shared Valkey replaces it);
        `config --services` still lists it, which would make preflight probe
        and post-verify wait for a container that never exists.
        """
        result = self.compose(["config", "--format", "json"], timeout=30)
        try:
            services = json.loads(result.stdout).get("services")
        except (ValueError, AttributeError):
            services = None
        if not isinstance(services, dict):
            # Not JSON (an older Compose): treat the output as a name list.
            return set(result.stdout.split())
        active: set[str] = set()
        for name, spec in services.items():
            replicas = None
            if isinstance(spec, dict):
                deploy = spec.get("deploy")
                if isinstance(deploy, dict):
                    replicas = deploy.get("replicas")
                if replicas is None:
                    replicas = spec.get("scale")
            try:
                if replicas is not None and int(replicas) == 0:
                    continue
            except (TypeError, ValueError):
                pass
            active.add(str(name))
        return active

    def _service_exists(self, service: str) -> bool:
        return service in self._configured_services()

    def _running_services(
        self, candidates: Iterable[str], *, include_restarting: bool = False,
    ) -> list[str]:
        allowed = list(dict.fromkeys(candidates))
        args = ["--profile", "*", "ps", "--status", "running"]
        if include_restarting:
            # Lifecycle-selection sites (app rollout, app backup quiesce, jobs drain-stop)
            # include `restarting` so a crash-looping service (for example `nano-jobs` after
            # an interrupted prior upgrade) is still stopped and recreated onto the target
            # release rather than silently left on the old image. Exec/readiness probes keep
            # the default strict `--status running`.
            args.extend(["--status", "restarting"])
        args.append("--services")
        result = self.compose(args, timeout=30)
        running = set(result.stdout.split())
        return [service for service in allowed if service in running]

    @staticmethod
    def _exact_role_services(
        role: str, services: Iterable[str], *, writers_only: bool = False,
    ) -> list[str]:
        return exact_role_services(role, services, writers_only=writers_only)

    def running_writers(self, role: str) -> dict[str, Any]:
        candidates = self._exact_role_services(role, (), writers_only=True)
        # Empty input above validates the role; use the complete allowlist for
        # the profile-inclusive running-state snapshot.
        if role == "app":
            candidates = list(BACKUP_WRITER_SERVICES)
        else:
            candidates = list(INGEST_SERVICES)
        return {
            "role": role,
            "services": self._running_services(candidates, include_restarting=(role == "app")),
        }

    def api_mutation_fence_capable(self) -> bool:
        if "app" not in self.roles:
            return False
        running_api = self._running_services(("nano-api", "nanosiem-api"))
        api_svc = running_api[0] if running_api else next(
            (s for s in ("nano-api", "nanosiem-api") if self._service_exists(s)),
            None,
        )
        if api_svc is None:
            return False
        result = self.compose(
            ["exec", "-T", api_svc, "test", "-f", BACKUP_MUTATION_CAPABILITY],
            timeout=30, check=False,
        )
        return result.returncode == 0

    def set_api_mutation_fence(self, active: bool, owner: str) -> dict[str, Any]:
        safe_name(owner, "backup mutation fence owner")
        if "postgres" not in self.roles:
            raise UpgradeError("API mutation fence must be changed on the PostgreSQL host")
        if active:
            query = (
                "UPDATE backup_mutation_fence SET active=true, "
                f"owner='{owner}', activated_at=clock_timestamp() "
                "WHERE singleton=true RETURNING owner"
            )
        else:
            query = (
                "UPDATE backup_mutation_fence SET active=false, owner=NULL, "
                "activated_at=NULL WHERE singleton=true RETURNING 'cleared'"
            )
        result = self._pg_query(query)
        if not result:
            raise UpgradeError("PostgreSQL backup mutation fence row is missing")
        return {"active": active, "owner": owner if active else None}

    def _monitoring_enabled(self) -> bool:
        """NAN-5250: the inventory has a monitoring host (the renderer's flag)."""
        role_env = getattr(self, "role_env", None) or {}
        return role_env.get("NANO_MONITORING_ENABLED") == "true"

    def _service_expected(self, service: str) -> bool:
        if service == "vector-tap" and not self.env.get("NANO_VECTOR_TAP_TOKEN"):
            return False
        return self._service_exists(service)

    def _service_container(self, service: str) -> str:
        result = self.compose(["ps", "-q", service], timeout=30)
        container = result.stdout.strip().splitlines()
        if len(container) != 1 or not re.fullmatch(r"[0-9a-f]{12,64}", container[0]):
            raise UpgradeError(f"compose service is not uniquely running: {service}")
        return container[0]

    def _wait_container(self, service: str, timeout: int) -> None:
        deadline = time.monotonic() + timeout
        last = "missing"
        while time.monotonic() < deadline:
            with contextlib.suppress(UpgradeError):
                container = self._service_container(service)
                result = self.runner.run(
                    ["docker", "inspect", "--format", "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}", container],
                    timeout=20,
                )
                last = result.stdout.strip()
                if last in {"running", "running healthy"}:
                    return
                if last.startswith("exited") or last.startswith("dead"):
                    break
            time.sleep(2)
        raise UpgradeError(f"service {service} did not become healthy within {timeout}s (state {last})")

    def _wait_services(self, services: Iterable[str], timeout: int) -> list[str]:
        selected = list(dict.fromkeys(services))
        for service in selected:
            self._wait_container(service, timeout)
        return selected

    def _ch_query(
        self, query: str, timeout: int = 60, *, retry_memory_pressure: bool = False,
    ) -> str:
        if not self._service_exists("clickhouse"):
            raise UpgradeError("ClickHouse service is not present")
        port = self.role_env.get("NANO_CLICKHOUSE_NATIVE_PORT", "9000")
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            raise UpgradeError("rendered ClickHouse native port is invalid")
        host = self.role_env.get("NANO_CLICKHOUSE_REMOTE_ADDRESS", "127.0.0.1")
        if not SAFE_HOST_RE.fullmatch(host):
            raise UpgradeError("rendered ClickHouse address is invalid")
        password = self.env.get("CLICKHOUSE_ADMIN_PASSWORD", "")
        if not password:
            raise UpgradeError("ClickHouse admin credential is missing")
        secure = self.role_env.get("NANO_PRIVATE_TLS") == "true"
        server_name = self.role_env.get("NANO_TLS_SERVER_NAME", "")
        if secure and not SAFE_HOST_RE.fullmatch(server_name):
            raise UpgradeError("rendered ClickHouse TLS server name is invalid")
        script = r'''
IFS= read -r nano_clickhouse_password
[ -n "$nano_clickhouse_password" ] || { echo "ClickHouse admin credential is empty" >&2; exit 1; }
escaped=$(printf '%s' "$nano_clickhouse_password" | sed \
  -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g')
umask 077
config=$(mktemp)
trap 'rm -f "$config"' EXIT HUP INT TERM
if [ "$4" = true ]; then
  cat >"$config" <<EOF
<clickhouse>
  <password>$escaped</password>
  <openSSL>
    <client>
      <caConfig>/etc/nano/tls/ca.crt</caConfig>
      <verificationMode>strict</verificationMode>
      <loadDefaultCAFile>false</loadDefaultCAFile>
      <invalidCertificateHandler><name>RejectCertificateHandler</name></invalidCertificateHandler>
    </client>
  </openSSL>
</clickhouse>
EOF
  exec clickhouse-client --config-file "$config" --secure --tls-sni-override "$5" \
    --host "$1" --port "$2" --user nanosiem_admin --format TSVRaw --query "$3"
fi
printf '<clickhouse><password>%s</password></clickhouse>\n' "$escaped" >"$config"
exec clickhouse-client --config-file "$config" --host "$1" --port "$2" \
  --user nanosiem_admin --format TSVRaw --query "$3"
'''
        arguments = [
            "exec", "-T", "clickhouse", "env", "-u", "CLICKHOUSE_ADMIN_PASSWORD",
            "bash", "-ec", script, "nano-upgrade", host, port, query,
            str(secure).lower(), server_name,
        ]
        if not retry_memory_pressure:
            result = self.compose(
                arguments, timeout=timeout, input_text=password + "\n",
            )
            return result.stdout.strip()

        # Immediately after migration/app rollout, the managed legacy memory
        # profile can transiently reject even this tiny ledger SELECT with
        # ClickHouse code 241 while async-insert flushes release their memory.
        # Only the read-only ledger caller enables this bounded retry; no
        # mutation or general ClickHouse command is ever replayed here.
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise UpgradeError(
                    f"read-only ClickHouse ledger remained memory constrained for {timeout}s"
                )
            result = self.compose(
                arguments,
                timeout=max(1, int(remaining)),
                input_text=password + "\n",
                check=False,
            )
            if result.returncode == 0:
                return result.stdout.strip()
            if result.returncode != 241:
                raise UpgradeError(
                    f"command failed (exit {result.returncode}): docker compose exec"
                )
            time.sleep(min(2, max(0, deadline - time.monotonic())))

    def _pg_query(self, query: str, timeout: int = 60) -> str:
        user = self.env.get("POSTGRES_USER", "nanosiem")
        database = self.env.get("POSTGRES_DB", "nanosiem")
        result = self.compose(
            ["exec", "-T", self.pg_service, "psql", "-X", "-v", "ON_ERROR_STOP=1", "-U", user, "-d", database, "-At", "-F", "\t", "-c", query],
            timeout=timeout,
        )
        return result.stdout.strip()

    def pre_upgrade_check(self, *arguments: str) -> dict[str, Any]:
        """NAN-6339: what the new version changes for this installation.

        Read-only and advisory: a check that cannot run is a note, never a
        failure, so it can never stop an upgrade. The script stops itself after
        90 seconds; the limit here is for a script that cannot.
        """
        try:
            return pre_upgrade_result(self.runner.run(
                ["bash", str(SCRIPT_DIR / "lib/pre-upgrade-check.sh"), "--install-dir", str(self.install_dir), *arguments],
                timeout=pre_upgrade_timeout(arguments), check=False,
            ))
        except Exception as error:  # noqa: BLE001 - advisory
            return {"ok": False, "report": f"Pre-upgrade check: not run ({type(error).__name__})."}

    def _selected_image_sizes(self, manifest: dict[str, Any]) -> list[int]:
        images = manifest.get("images", [])
        if not isinstance(images, list):
            raise UpgradeError("manifest images must be an array")
        selected: list[int] = []
        roles = self._resource_roles()
        for image in images:
            entry = json_object(image, "manifest image")
            name = entry.get("name")
            size = entry.get("size")
            if not isinstance(name, str) or not name:
                raise UpgradeError("manifest image name is invalid")
            if not isinstance(size, int) or size < 0:
                raise UpgradeError("manifest image size is invalid")
            image_roles = BUNDLE_IMAGE_ROLES.get(name)
            if image_roles is None or not roles or image_roles & roles:
                if manifest.get("source") == "registry" and self._registry_image_present(entry):
                    # NAN-5251: a pull of an image already here by its signed
                    # digest (unchanged third-party images, a resumed run)
                    # writes nothing; the plan size is only an estimate.
                    size = 0
                selected.append(size)
        return selected

    def _bundle_load(
        self, bundle: pathlib.Path, env: dict[str, str] | None = None, *,
        retag: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        load_environment = dict(env or os.environ)
        # NAN-5524: the loader pulls only nano's private images with the
        # private docker config; every other image keeps the user's own.
        session = getattr(self, "_registry_docker_config", None)
        if session is not None and session.logged_in and session.path is not None:
            load_environment["NANO_REGISTRY_DOCKER_CONFIG"] = str(session.path)
        else:
            load_environment.pop("NANO_REGISTRY_DOCKER_CONFIG", None)
        # The loader selects this host's images from its roles; pass them
        # explicitly instead of relying on the worker's working directory.
        if getattr(self, "role_env", None) and getattr(self, "roles", None):
            load_environment.setdefault("NANO_ROLE_PROFILES", ",".join(sorted(self.roles)))
        return self.runner.run(
            [str(self.nano_cli), "bundle", "load", str(bundle),
             *(load_cli_arguments(bundle, self.env.get("NANO_IMAGE_PREFIX", ""))
               if retag else bundle_cli_arguments(bundle, self.env.get("NANO_IMAGE_PREFIX", "")))],
            timeout=7200,
            env=load_environment,
            check=False,
        )

    def _registry_auth_probe(self, manifest: dict[str, Any]) -> str:
        """Ask the registry itself: a cached image never proves the login works."""
        private = private_registry_images(manifest)
        if not private:
            return ""
        ref, digest = str(private[0]["ref"]), str(private[0]["digest"])
        head, _, last = ref.rpartition("/")
        target = f"{head}/{last.split(':', 1)[0]}@{digest}"
        probe = self.runner.run(
            ["docker", "buildx", "imagetools", "inspect", "--raw", target],
            timeout=60, check=False, env=self._registry_env(),
        )
        if probe.returncode == 0:
            return f"registry accepted this host's credential for {head.split('/', 1)[0]}"
        detail = " ".join((probe.stderr or "").split())
        if buildx_plugin_missing(f"{probe.stderr or ''} {probe.stdout or ''}"):
            # NAN-5975: no buildx is not a refused credential. The digest
            # pulls right after this ask the registry with the same login,
            # so they are the credential test.
            return BUILDX_MISSING_NOTE
        raise UpgradeError(
            f"the registry refused this host's credential for {target.split('@', 1)[0]} "
            f"({detail[-160:] or f'exit {probe.returncode}'}): log in again with a fresh "
            "pull credential from app.nano.rs, then rerun"
        )

    def _license_registry_login(self, manifest: dict[str, Any]) -> str:
        """NAN-5509: before the preflight pull, the license-API registry login."""
        refs = []
        for image in private_registry_images(manifest):
            ref, digest = str(image.get("ref", "")), str(image.get("digest", ""))
            head, _, last = ref.rpartition("/")
            repository = f"{head}/{last.split('@', 1)[0].split(':', 1)[0]}" if head else ref
            refs.append(f"{repository}@{digest}" if re.fullmatch(r"sha256:[0-9a-f]{64}", digest) else ref)
        # NAN-5518: even when this release's images are already local (a
        # --resume after the first run pulled them): the registry-pull check
        # right after still asks the registry, and without this the helper
        # skipped the login and check_registry_login refused.
        return self._registry_login_with_license(refs, even_if_local=True)

    def _registry_license_online(self) -> bool:
        """True when .env holds an online license the helper can fetch a
        registry credential with (registry-login.sh's own rule: not offline
        or airgap, LICENSE_TOKEN (or DEPLOYMENT_TOKEN) and NANO_DEPLOYMENT_ID)."""
        env = getattr(self, "env", None) or {}
        if env.get("NANO_LICENSE_MODE", "").strip() in {"offline", "airgap"}:
            return False
        if env.get("AIRGAP_MODE", "").strip().lower() in {"1", "true", "yes", "on"}:
            return False
        token = env.get("LICENSE_TOKEN", "").strip() or env.get("DEPLOYMENT_TOKEN", "").strip()
        return bool(token and env.get("NANO_DEPLOYMENT_ID", "").strip())

    def _private_lock_refs(self) -> list[str]:
        """This install's private images (repo@digest) from the control tree's
        enterprise locks, for steps that run without the bundle manifest."""
        prefix = (getattr(self, "env", None) or {}).get("NANO_IMAGE_PREFIX", "")
        if not prefix:
            return []
        refs: list[str] = []
        for name in ("images.enterprise.customer.lock", "images.enterprise.lock"):
            path = self.install_dir / name
            try:
                lines = path.read_text(encoding="utf-8").splitlines() if path.is_file() else []
            except OSError:
                continue
            for line in lines:
                fields = line.split()
                if (
                    len(fields) >= 2 and fields[0].startswith(f"{prefix}-")
                    and re.fullmatch(r"sha256:[0-9a-f]{64}", fields[1])
                    and image_needs_registry_login(fields[0])
                ):
                    refs.append(f"{fields[0]}@{fields[1]}")
        return list(dict.fromkeys(refs))

    def _registry_login_with_license(self, refs: list[str], *, even_if_local: bool = False) -> str:
        """NAN-5509: log docker in with a pull credential from the license API.

        Runs scripts/lib/registry-login.sh, the wrapper around install.sh's own
        helper (scripts/lib/image-pull.sh), so install and upgrade share one
        implementation. The wrapper reads the license values from .env itself:
        the token never passes through argv or the environment. Returns a
        detail for the check, "" when nothing was needed (images local, a
        working login, or a license that is not online); raises UpgradeError
        with the helper's own explanation when the credential cannot be had.
        `even_if_local` still checks the login when the images are local (a
        later pull of a present digest still asks the registry).
        """
        helper = SCRIPT_DIR / "lib" / "registry-login.sh"
        if not refs or not helper.is_file():
            return ""
        # NAN-5524: the login goes into a private, temporary docker config,
        # never the user's own (see PrivateDockerConfig).
        session = self._registry_session()
        argv = [
            "bash", str(helper), "--env-file", str(self.install_dir / ".env"),
            "--docker-config", str(session.ensure()),
        ]
        if even_if_local:
            argv.append("--even-if-local")
        result = self.runner.run(argv, input_text="\n".join(refs) + "\n", timeout=300, check=False)
        messages = [line.strip() for line in (result.stderr or "").splitlines() if line.strip()]
        if result.returncode != 0:
            reason = next(
                (line for line in reversed(messages) if not line.startswith(("==>", "ok:"))),
                f"exit {result.returncode}",
            )
            raise UpgradeError(f"could not get a registry pull credential from the license API: {reason[:600]}")
        outcome = ((result.stdout or "").strip().splitlines() or [""])[-1]
        if outcome.startswith("logged-in "):
            registry = outcome.split(" ", 1)[1].strip()
            session.logged_in = True
            return f"logged in to {registry} with a pull credential from the license API"
        return ""

    def _registry_session(self) -> "PrivateDockerConfig":
        session = getattr(self, "_registry_docker_config", None)
        if session is None:
            session = PrivateDockerConfig()
            self._registry_docker_config = session
        return session

    def _registry_env(self, base: dict[str, str] | None = None) -> dict[str, str] | None:
        """NAN-5524: the environment for a docker command that may need the
        license-API credential: DOCKER_CONFIG points at the private config
        while this process's login is in use. None (inherit) otherwise, so a
        host whose own docker login works keeps using it untouched."""
        session = getattr(self, "_registry_docker_config", None)
        if session is None or not session.logged_in or session.path is None:
            return base
        environment = dict(base if base is not None else os.environ)
        environment["DOCKER_CONFIG"] = str(session.path)
        return environment

    def _registry_forget_ours(self) -> None:
        """Drop the credential the license helper fetched: remove the private
        docker config it lives in. No `docker logout` (that would delete a
        customer's own entry for the registry) and the user's docker config is
        never touched. Also removes the marker file older upgraders left."""
        session = getattr(self, "_registry_docker_config", None)
        if session is not None:
            session.close()
        with contextlib.suppress(OSError):
            (self.install_dir / REGISTRY_LOGIN_MARKER).unlink()

    def _pull_registry_images(self, bundle: pathlib.Path, manifest: dict[str, Any] | None = None) -> str:
        auth = self._registry_auth_probe(manifest or {})
        pulled = self._bundle_load(bundle)
        if pulled.returncode != 0:
            reason = (pulled.stderr or "").strip().splitlines()
            raise UpgradeError(
                f"{reason[-1] if reason else f'image pull failed (exit {pulled.returncode})'}"
            )
        summary = (pulled.stdout or "").strip().splitlines()
        result = summary[-1] if summary else "pulled this host's images by signed digest"
        return f"{auth}; {result}" if auth else result

    def _registry_image_present(self, entry: dict[str, Any]) -> bool:
        ref, digest = str(entry.get("ref", "")), str(entry.get("digest", ""))
        if not ref or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            return False
        head, _, last = ref.rpartition("/")
        repository = f"{head}/{last.split(':', 1)[0]}" if head else last.split(":", 1)[0]
        try:
            result = self.runner.run(
                ["docker", "image", "inspect", "--format", "{{.Id}}", f"{repository}@{digest}"],
                timeout=30, check=False,
            )
        except UpgradeError:
            return False
        return result.returncode == 0

    @staticmethod
    def _filesystem_space(
        path: pathlib.Path, *, nearest_existing: bool = False,
    ) -> tuple[str, int]:
        probe = pathlib.Path(os.path.abspath(path))
        while nearest_existing and not probe.exists():
            if probe.parent == probe:
                raise UpgradeError(f"cannot identify filesystem for {path}")
            probe = probe.parent
        status = probe.stat()
        usage = shutil.disk_usage(probe)
        return f"device:{status.st_dev}", usage.free

    @staticmethod
    def _container_path(raw: str, label: str) -> str:
        if not raw or "\n" in raw or "\r" in raw:
            raise UpgradeError(f"cannot resolve {label} path")
        path = pathlib.PurePosixPath(raw)
        if not path.is_absolute() or ".." in path.parts:
            raise UpgradeError(f"cannot resolve {label} path")
        return str(path)

    def _docker_root_dir(self) -> str:
        if hasattr(self, "_docker_root_path"):
            return str(self._docker_root_path)
        root = self.runner.run(
            ["docker", "info", "--format", "{{.DockerRootDir}}"], timeout=30
        ).stdout.strip()
        if root and ("\n" in root or not pathlib.PurePosixPath(root).is_absolute()):
            raise UpgradeError("Docker daemon returned an invalid storage root")
        self._docker_root_path = root
        return root

    def _service_filesystem_space(self, service: str, path: str) -> FilesystemSpace:
        path = self._container_path(path, f"{service} filesystem")
        result = self.compose(["exec", "-T", service, "df", "-Pk", path], timeout=30)
        lines = [line for line in result.stdout.splitlines() if line.strip()]
        fields = lines[-1].split() if lines else []
        if len(fields) < 4 or not fields[3].isdigit():
            raise UpgradeError(f"cannot parse {service} filesystem free space")
        available = int(fields[3]) * 1024
        daemon_identity = f"docker-device:{fields[0]}"

        container = self.compose(["ps", "-q", service], timeout=30).stdout.strip()
        if not container or "\n" in container:
            raise UpgradeError(f"cannot identify running {service} container")
        inspected = self.runner.run(
            ["docker", "inspect", container, "--format", "{{json .Mounts}}"],
            timeout=30,
        )
        try:
            mounts = json.loads(inspected.stdout)
        except json.JSONDecodeError as error:
            raise UpgradeError(f"cannot inspect {service} storage mounts") from error
        if not isinstance(mounts, list):
            raise UpgradeError(f"cannot inspect {service} storage mounts")
        matching: list[tuple[int, str]] = []
        for value in mounts:
            if not isinstance(value, dict):
                continue
            destination = value.get("Destination")
            source = value.get("Source")
            if not isinstance(destination, str) or not isinstance(source, str):
                continue
            destination = destination.rstrip("/") or "/"
            if path == destination or (
                destination != "/" and path.startswith(destination + "/")
            ):
                matching.append((len(destination), source))
        if matching:
            source = max(matching)[1]
            docker_root = self._docker_root_dir()
            if docker_root and (
                source == docker_root
                or source.startswith(docker_root.rstrip("/") + "/")
            ):
                # Docker Desktop and remote daemons expose the volume's real
                # device to the container but hide the daemon host path from
                # the coordinator.  Sources nested below DockerRootDir still
                # share its capacity, so merge their simultaneous allocations.
                return FilesystemSpace(f"docker-root:{docker_root}", available)
        return FilesystemSpace(daemon_identity, available)

    def _docker_filesystem_space(self) -> FilesystemSpace:
        root = self._docker_root_dir()
        services = self._configured_services()
        probe = next((
            service
            for service in (*APP_SERVICES, *INGEST_SERVICES, "postgres", "clickhouse", "keeper")
            if service in services
        ), None)
        if probe is None:
            raise UpgradeError("cannot prove free space in Docker storage")
        space = self._service_filesystem_space(probe, "/")
        if root:
            return FilesystemSpace(f"docker-root:{root}", space.available_bytes)
        return space

    def _database_storage(
        self,
    ) -> tuple[dict[str, DatabaseStorage], FilesystemSpace | None]:
        stores: dict[str, DatabaseStorage] = {}
        clickhouse_backup: FilesystemSpace | None = None
        if "postgres" in self.roles:
            raw = self._pg_query("SELECT pg_database_size(current_database())")
            if not raw.isdigit():
                raise UpgradeError("cannot measure PostgreSQL recovery-set source bytes")
            data_path = self._container_path(
                self._pg_query("SHOW data_directory"), "PostgreSQL data",
            )
            stores["postgres"] = DatabaseStorage(
                "postgres", int(raw),
                self._service_filesystem_space(self.pg_service, data_path),
            )
        if "clickhouse" in self.roles:
            raw = self._ch_query(
                "SELECT coalesce(sum(bytes_on_disk),0) FROM system.parts "
                "WHERE active AND database='nanosiem'"
            )
            if not raw.isdigit():
                raise UpgradeError("cannot measure ClickHouse recovery-set source bytes")
            data_path = self._container_path(
                self._ch_query("SELECT path FROM system.disks WHERE name='default'"),
                "ClickHouse default disk",
            )
            if getattr(self, "legacy_layout", None) is not None:
                # v0.1.703 has no dedicated backups disk. The mandatory
                # native archive is created briefly on the qualified default
                # bind mount before it is copied into the encrypted payload.
                backup_path = data_path
            else:
                backup_path = self._container_path(
                    self._ch_query("SELECT path FROM system.disks WHERE name='backups'"),
                    "ClickHouse backups disk",
                )
            stores["clickhouse"] = DatabaseStorage(
                "clickhouse", int(raw),
                self._service_filesystem_space("clickhouse", data_path),
            )
            clickhouse_backup = self._service_filesystem_space(
                "clickhouse", backup_path,
            )
        return stores, clickhouse_backup

    def _backup_archive_inputs(
        self, stores: dict[str, DatabaseStorage],
    ) -> tuple[BackupArchiveInput, ...]:
        """Describe every item the backup command will place in its payload.

        The legacy-layout transition can append exact-size physical snapshot
        entries here after it inventories qualified persistent bind mounts.
        """
        archives: list[BackupArchiveInput] = []
        postgres = stores.get("postgres")
        if postgres is not None:
            archives.append(BackupArchiveInput(
                "postgres-dump", postgres.source_bytes, "backup_postgres_ratio",
            ))
        clickhouse = stores.get("clickhouse")
        # NAN-5202: the default backup holds no ClickHouse data, so it needs
        # no native-archive space. The legacy transition still captures it.
        if clickhouse is not None and (
            getattr(self, "legacy_layout", None) is not None
            or getattr(self, "include_clickhouse_data", False)
        ):
            destination = (
                "clickhouse-data"
                if getattr(self, "legacy_layout", None) is not None
                else "clickhouse-backups"
            )
            archives.append(BackupArchiveInput(
                "clickhouse-archive", clickhouse.source_bytes,
                "backup_clickhouse_ratio", destination,
            ))
        for index, item in enumerate(self.legacy_physical_archive_inputs()):
            archives.append(BackupArchiveInput(
                f"legacy-physical-{index:03d}", item.archive_bytes_upper_bound,
            ))
        return tuple(archives)

    def _check_disk(
        self, manifest: dict[str, Any], bundle: pathlib.Path, prepared: bool = False,
    ) -> str:
        requires = json_object(manifest.get("requires", {}), "manifest.requires")
        image_sizes = self._selected_image_sizes(manifest)
        stores, clickhouse_backup = self._database_storage()
        try:
            bundle_bytes = bundle.stat().st_size
        except OSError as error:
            raise UpgradeError("cannot measure the verified release bundle") from error
        if bundle_bytes < 0:
            raise UpgradeError("verified release bundle has an invalid size")
        plan = disk_plan(
            requires, bundle_bytes=bundle_bytes, image_sizes=image_sizes,
            backup_archives=self._backup_archive_inputs(stores),
            migration_sources=tuple(
                MigrationSource(role, store.source_bytes)
                for role, store in stores.items()
            ),
            prepared=prepared,
        )
        filesystems: dict[str, dict[str, Any]] = {}

        def add_filesystem(
            label: str, space: FilesystemSpace, needed: int,
            mutation: tuple[str, int] | None = None,
        ) -> None:
            current = filesystems.setdefault(
                space.identity,
                {"labels": [], "available": space.available_bytes, "needed": 0,
                 "mutation_sources": {}},
            )
            current["labels"].append(label)
            current["available"] = min(
                int(current["available"]), space.available_bytes,
            )
            current["needed"] = int(current["needed"]) + needed
            if mutation is not None:
                mutation_label, source_bytes = mutation
                sources = current["mutation_sources"]
                sources[mutation_label] = max(int(sources.get(mutation_label, 0)), source_bytes)

        install_identity, install_free = self._filesystem_space(self.install_dir)
        add_filesystem(
            "install+bundle-scratch", FilesystemSpace(install_identity, install_free),
            plan.bundle_working_bytes,
        )

        if plan.backup_payload_bytes:
            backup_output = pathlib.Path(
                getattr(self, "backup_output", self.install_dir / "backups")
            )
            backup_identity, backup_free = self._filesystem_space(
                backup_output, nearest_existing=True,
            )
            add_filesystem(
                "recovery-set-output", FilesystemSpace(backup_identity, backup_free),
                plan.backup_output_bytes,
            )
            tmp_path = pathlib.Path(os.environ.get("TMPDIR") or "/tmp")
            tmp_identity, tmp_free = self._filesystem_space(tmp_path)
            add_filesystem(
                "backup-payload+tar", FilesystemSpace(tmp_identity, tmp_free),
                plan.backup_tmp_peak_bytes,
            )
        native_clickhouse = (
            plan.native_backup_bytes("clickhouse-backups")
            + plan.native_backup_bytes("clickhouse-data")
        )
        if native_clickhouse:
            if clickhouse_backup is None:
                raise UpgradeError("cannot resolve ClickHouse backups disk")
            clickhouse_source = stores["clickhouse"].source_bytes
            add_filesystem(
                "clickhouse-native-backup", clickhouse_backup, native_clickhouse,
                ("clickhouse", clickhouse_source),
            )

        add_filesystem(
            "docker-image-load", self._docker_filesystem_space(),
            plan.image_load_bytes, ("images", 0),
        )
        for migration in plan.migrations:
            store = stores.get(migration.label)
            if store is None:
                raise UpgradeError(f"cannot resolve {migration.label} data filesystem")
            add_filesystem(
                f"{migration.label}-migration", store.data_filesystem,
                migration.headroom_bytes,
                (migration.label, migration.source_bytes),
            )

        details: list[str] = []
        fs_summary: list[dict[str, Any]] = []
        first_shortfall: str | None = None
        for filesystem in filesystems.values():
            label = "+".join(str(item) for item in filesystem["labels"])
            available = int(filesystem["available"])
            needed = int(filesystem["needed"])
            mutation_sources = filesystem["mutation_sources"]
            safety = plan.safety_margin(sum(int(value) for value in mutation_sources.values())) \
                if mutation_sources else 0
            required = needed + safety
            sufficient = available >= required
            fs_summary.append({
                "label": label,
                "available_bytes": available,
                "needed_bytes": needed,
                "safety_bytes": safety,
                "required_bytes": required,
                "sufficient": sufficient,
            })
            if not sufficient and first_shortfall is None:
                missing = required - available
                first_shortfall = (
                    f"{label} requires {_format_bytes(required)}, has {_format_bytes(available)}; "
                    f"missing {_format_bytes(missing)}; computed {plan.detail()}"
                )
            details.append(
                f"{label}={available}/{required}(working={needed},safety={safety})"
            )
        self.last_disk_plan = {**plan.as_dict(), "filesystems": fs_summary}
        if first_shortfall is not None:
            raise UpgradeError(first_shortfall)
        return "; ".join(details) + f"; computed {plan.detail()}"

    def _ram_capacity_bytes(self) -> tuple[int, str]:
        pages = os.sysconf("SC_PHYS_PAGES")
        size = os.sysconf("SC_PAGE_SIZE")
        physical = int(pages) * int(size)
        candidates = [(physical, "physical")]
        try:
            cgroup_text = pathlib.Path("/proc/self/cgroup").read_text(encoding="ascii")
            mountinfo_text = pathlib.Path("/proc/self/mountinfo").read_text(encoding="ascii")
        except OSError:
            pass
        else:
            candidates.extend(cgroup_memory_limits(
                cgroup_text,
                mountinfo_text,
                lambda path: path.read_text(encoding="ascii"),
            ))
        daemon = self.runner.run(
            ["docker", "info", "--format", "{{.MemTotal}}"],
            timeout=30, check=False,
        )
        daemon_total = daemon.stdout.strip()
        if daemon.returncode != 0 or not daemon_total.isdigit() or int(daemon_total) <= 0:
            raise UpgradeError("cannot determine Docker daemon memory capacity")
        candidates.append((int(daemon_total), "docker-daemon"))
        return min(candidates, key=lambda item: item[0])

    def _check_ram(self, manifest: dict[str, Any]) -> str:
        requires = json_object(manifest.get("requires", {}), "manifest.requires")
        roles = self._resource_roles()
        required, formula = role_ram_requirement(requires, roles)
        total, source = self._ram_capacity_bytes()
        if total < required:
            missing = required - total
            # NAN-5434: a single node's monitoring profile is now charged.
            way_out = (
                "; turn the monitoring profile off (remove it from COMPOSE_PROFILES in .env) "
                "or add RAM"
                if "monitoring" in roles and not getattr(self, "role_env", None) else ""
            )
            raise UpgradeError(
                f"roles {','.join(sorted(roles))} require {_format_bytes(required)} RAM, "
                f"host has {_format_bytes(total)} ({source}); missing {_format_bytes(missing)}; "
                f"computed {formula}{way_out}"
            )
        return (
            f"host has {_format_bytes(total)} RAM ({source}); roles "
            f"{','.join(sorted(roles))} require {_format_bytes(required)}; computed {formula}"
        )

    def _check_cpu(self, manifest: dict[str, Any]) -> str:
        requires = json_object(manifest.get("requires", {}), "manifest.requires")
        by_role = json_object(requires.get("cpu_features_by_role", {}), "manifest CPU requirements")
        needed: set[str] = set()
        for role in self.roles:
            values = by_role.get(role, [])
            if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
                raise UpgradeError(f"invalid CPU feature list for role {role}")
            needed.update(value.lower() for value in values)
        if not needed:
            return "no role-specific CPU features required"
        machine = platform.machine().lower()
        if machine in {"aarch64", "arm64"}:
            # The v1 release policy names AVX2 for ClickHouse/Keeper because
            # that is the x86-64 image floor. Native ARM64 images do not expose
            # or require x86 instruction flags.
            needed.discard("avx2")
            if not needed:
                return "x86-64 AVX2 requirement is not applicable to ARM64"
        flags: set[str] = set()
        cpuinfo = pathlib.Path("/proc/cpuinfo")
        if cpuinfo.is_file():
            for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.lower().startswith(("flags", "features")) and ":" in line:
                    flags.update(line.split(":", 1)[1].lower().split())
        elif sys.platform == "darwin":
            result = self.runner.run(["sysctl", "-n", "machdep.cpu.features", "machdep.cpu.leaf7_features"], timeout=20)
            flags.update(result.stdout.lower().split())
        else:
            raise UpgradeError("cannot inspect CPU features on this host")
        missing = sorted(needed - flags)
        if missing:
            raise UpgradeError(f"missing CPU feature(s): {', '.join(missing)}")
        return self._check_simdjson_cpu(flags) or "required features present"

    def _check_simdjson_cpu(self, flags: set[str]) -> str | None:
        """NAN-6000: refuse before backup/rollout when ClickHouse's JSON parser
        cannot run here (clickhouse-preflight would stop mid-rollout)."""
        if "clickhouse" not in self.roles or "avx2" not in flags:
            return None
        missing = [flag for flag in SIMDJSON_CPU_FLAGS if flag not in flags]
        if not missing:
            return None
        users = getattr(self, "install_dir", pathlib.Path(".")) / "clickhouse" / "users.d"
        if any(
            "<allow_simdjson>0</allow_simdjson>" in path.read_text(encoding="utf-8", errors="replace")
            for path in sorted(users.glob("*.xml"))
        ):
            return f"CPU lacks {' '.join(missing)}; allow_simdjson=0 drop-in present (slower JSON parsing)"
        raise UpgradeError(simdjson_cpu_message(missing))

    def _check_ntp(self) -> str:
        if shutil.which("timedatectl"):
            result = self.runner.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], timeout=20, check=False)
            if result.returncode == 0 and result.stdout.strip().lower() == "yes":
                return "systemd-timesyncd reports synchronized"
        if shutil.which("chronyc"):
            result = self.runner.run(["chronyc", "tracking"], timeout=20, check=False)
            if result.returncode == 0 and "Leap status" in result.stdout and "Not synchronised" not in result.stdout:
                return "chrony reports synchronized"
        if sys.platform == "darwin" and pathlib.Path("/bin/launchctl").is_file():
            result = self.runner.run(
                ["/bin/launchctl", "print", "system/com.apple.timed"], timeout=20, check=False
            )
            if result.returncode == 0 and "state = running" in result.stdout:
                return "macOS timed service reports running"
        raise UpgradeError("NTP synchronization could not be proven")

    def _check_tenzir_pipeline(self) -> str:
        """NAN-5411: compose_stale_mounts.guard_tenzir_pipeline on this host.

        The running Tenzir node is the only copy left of an operator-edited
        pipeline that the extracted release package replaced; once the
        rollout recreates it (a new image) the edit is gone. The guard saves
        it to tenzir/pipeline.tql.bak and this check fails once; a re-run
        with the backup in place passes with a warning."""
        if not self._service_exists("tenzir"):
            return "no bundled Tenzir node"
        containers = self.compose(["ps", "-q", "tenzir"], timeout=30).stdout.split()
        if not containers:
            return "the bundled Tenzir node is not running"
        try:
            return compose_stale_mounts.guard_tenzir_pipeline(self.install_dir, containers[0])
        except compose_stale_mounts.OperatorFileReplaced as error:
            raise UpgradeError(str(error)) from error

    def _check_ports(self) -> str:
        expected = set(self.compose(["ps", "-q"], timeout=30).stdout.split())
        config = json.loads(self.compose(["config", "--format", "json"], timeout=30).stdout)
        services = json_object(config.get("services", {}), "compose services")
        checked = 0
        for service in services.values():
            entry = json_object(service, "compose service")
            for port in entry.get("ports") or []:
                item = json_object(port, "compose port")
                published = item.get("published")
                if published is None:
                    continue
                result = self.runner.run(
                    ["docker", "ps", "--filter", f"publish={published}", "--format", "{{.ID}}"], timeout=20
                )
                owners = set(result.stdout.split())
                unexpected = {owner for owner in owners if not any(container.startswith(owner) for container in expected)}
                if unexpected:
                    raise UpgradeError(f"published port {published} is owned by an unexpected container")
                checked += 1
        return f"{checked} published port binding(s) are free or owned by this install"

    def _record_running_overlays(self) -> str:
        """NAN-5521: a single node started before 2.0.30 with
        NANO_COMPOSE_OVERLAYS (docker-compose.tls.yml) in the environment only
        runs overlays .env does not list; recreating nginx without them turns
        HTTPS off while the probes on :80 still pass. Append them to .env
        (validated: named, regular files in the install directory). Only ever
        adds: the overlays .env records, managed ones included, stay. A dry
        run reports and writes nothing."""
        if not all(hasattr(self, name) for name in ("env", "env_file", "runner", "install_dir")):
            return "not checked (no single-node install context)"
        recorded = self.env.get("NANO_COMPOSE_OVERLAYS", "").split()
        running = running_compose_overlays(
            self.runner, self.install_dir, self.env.get("COMPOSE_PROJECT_NAME", ""),
        )
        if running is None:
            return "running overlays not determinable; using .env as recorded"
        missing = [overlay for overlay in running if overlay not in recorded]
        if not missing:
            return f"overlays in .env match the running stack ({' '.join(recorded) or 'none'})"
        value = " ".join([*recorded, *missing])
        reason = f"the running stack uses {' '.join(missing)}, which .env did not list"
        if getattr(self, "dry_run", False):
            eprint(f"Dry run: the upgrade would record NANO_COMPOSE_OVERLAYS={value} in .env ({reason}).")
            return f"would record NANO_COMPOSE_OVERLAYS={value} in .env ({reason}); dry run, not written"
        self.env_file.replace_many({"NANO_COMPOSE_OVERLAYS": value})
        self.env = self.env_file.values()
        self.compose_args = self._compose_args()
        eprint(f"Recorded NANO_COMPOSE_OVERLAYS={value} in .env ({reason}); this upgrade and later runs keep it.")
        return f"recorded NANO_COMPOSE_OVERLAYS={value} in .env ({reason})"

    def _check_vector_native_port(self) -> str:
        if getattr(self, "legacy_layout", None) is not None or "ingest" not in getattr(self, "roles", ()):
            return "no Vector-native listener on this host"
        if not hasattr(self, "runner") or not hasattr(self, "compose_args"):
            return "not checked (no install context)"
        if os.environ.get("NANO_SKIP_PORT_CHECK") == "1":
            return "skipped (NANO_SKIP_PORT_CHECK=1)"
        role_env = getattr(self, "role_env", None) or {}
        env = getattr(self, "env", None) or {}
        key = "NANO_VECTOR_NATIVE_BIND_ADDRESS"
        bind = role_env.get(key) or env.get(key) or ""
        if not bind and role_env:
            bind = role_env.get("NANO_CLUSTER_BIND_ADDRESS") or env.get("NANO_CLUSTER_BIND_ADDRESS") or ""
        bind = bind or "0.0.0.0"
        port = VECTOR_NATIVE_PORT
        own_result = self.compose(["ps", "--format", "{{.Ports}}"], timeout=30, check=False)
        if own_result.returncode != 0:
            # Without this install's own bindings its docker-proxy would read
            # as a foreign listener: never refuse on a guess.
            return f"port {port} not checked (could not list this install's published ports)"
        own = published_addresses(own_result.stdout or "", port)
        own_wildcard = bool(own & WILDCARD_ADDRESSES)
        listeners = host_tcp_listeners(port, getattr(self, "proc_net", PROC_NET))
        if listeners is None:
            if own:
                return f"port {port} is published by this install"
            probe = socket.socket(socket.AF_INET6 if ":" in bind else socket.AF_INET, socket.SOCK_STREAM)
            # TIME_WAIT leftovers are not a listener.
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind((bind.strip("[]"), port))
                return f"port {port} is free on {bind}"
            except OSError as error:
                if error.errno != errno.EADDRINUSE:
                    return f"port {port} on {bind} not checked ({error.strerror})"
                blocking = [bind]
            finally:
                probe.close()
        else:
            blocking = [
                listener for listener in listeners
                if listener_blocks_bind(listener, bind)
                and not (listener in own or (own_wildcard and listener in WILDCARD_ADDRESSES))
            ]
        if not blocking:
            return f"port {port} is free on {bind} (or held by this install)"
        holder = ""
        with contextlib.suppress(UpgradeError):
            result = self.runner.run(["ss", "-ltnp", f"sport = :{port}"], timeout=10, check=False)
            match = re.search(r'users:\(\("([^"]+)",pid=(\d+)', result.stdout or "")
            if match:
                holder = f"{match.group(1)} (pid {match.group(2)})"
        holder = holder or f"another process (see which: sudo ss -ltnp 'sport = :{port}')"
        raise UpgradeError(
            f"port {port} (Vector native, mutual TLS) is already in use on this host by {holder} "
            f"on {', '.join(blocking)}; this release publishes it on {bind}"
            f"{' (every interface, the new default)' if bind in WILDCARD_ADDRESSES else ''}, so Vector "
            "would fail to start mid-rollout and stop all ingest. Stop that process, or set "
            "NANO_VECTOR_NATIVE_BIND_ADDRESS in .env to a specific free address of this host "
            "(127.0.0.1 if no remote sender uses :6000), then re-run. Nothing was changed"
        )

    def vector_native_cutover_summary(self) -> list[str]:
        """NAN-5521: the :6000 mutual-TLS notice for the final summary when
        this run turned it on, with the last 24 h vector_native event count
        (NAN-5523: from the table the install's schema profile writes)."""
        if not getattr(self, "vector_native_cutover", False):
            return []
        lines = [
            "!! Vector native port 6000 now REQUIRES mutual TLS (NAN-5515).",
            "!! Senders without a client certificate from this install's Vector-native anchors are refused.",
        ]
        count = ""
        with contextlib.suppress(UpgradeError, OSError):
            query = self.runner.run(
                ["bash", str(self.install_dir / "scripts/lib/vector-native-pki.sh"), "events-query",
                 "--profile", getattr(self, "schema_profile", "") or ""],
                timeout=20, check=False,
            )
            if query.returncode == 0 and (query.stdout or "").strip():
                count = self._ch_query(query.stdout.strip(), timeout=30).strip()
        if count.isdigit():
            lines.append(
                f"!! In the last 24 hours this install took {count} event(s) on :6000 (source_type=vector_native);"
            )
            lines.append("!! senders that sent them without a client certificate are refused from now on.")
        lines.append("!! Issue one per sender: scripts/nano vector-client-cert <name>  (prints the Vector sink config)")
        return lines

    def _check_compose(self) -> str:
        # NAN-5470: the v2.0.28 Compose file requires the workload-identity
        # passwords; a single node's upgrade generated them before preflight
        # (backfill_single_node_env), a role-split host without them is
        # refused by its own preflight.
        self.compose(["config", "--quiet"], timeout=60)
        return "rendered compose configuration validates"

    def _check_ingestion_not_paused(self) -> str:
        """NAN-5470 audit: ingestion paused (disk pressure at its pause
        threshold, or an administrator) makes the rollout's ingest smoke
        probe fail after the stack has already been replaced. Refuse up
        front, with the fix. Releases before the pause (no column) pass."""
        has_column = self._pg_query(
            "SELECT count(*) FROM information_schema.columns WHERE table_name = 'system_settings' "
            "AND column_name = 'ingestion_paused'"
        )
        if has_column != "1":
            return "this release has no ingestion pause"
        row = self._pg_query(
            "SELECT ingestion_paused::text || '|' || coalesce(ingestion_pause_source, '') "
            "FROM system_settings WHERE id = 'default'"
        )
        paused, _, source = (row or "false|").partition("|")
        if paused == "true":
            why = "disk pressure (free disk space first)" if source == "disk_pressure" else source or "an administrator"
            raise UpgradeError(
                f"ingestion is paused ({why}); the upgrade's ingest checks cannot pass. Resume it "
                "(Settings > Disk pressure, or free disk space below the pause threshold) and re-run"
            )
        return "ingestion is running"

    def _check_postgres(self) -> str:
        blocked = self._pg_query(
            "SELECT count(*) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND wait_event_type='Lock' "
            "AND clock_timestamp()-query_start > interval '60 seconds'"
        )
        if blocked != "0":
            raise UpgradeError(f"{blocked or 'unknown'} PostgreSQL session(s) have long-running lock waits")
        return "reachable; no lock wait older than 60 seconds"

    def _online_license_tuple(self) -> str:
        """Classify the license tuple nano-api boots with (NAN-5121).

        Mirrors ``ApiConfig::online_license_config``: AIRGAP_MODE, or no URL and no token, is the
        C05 authority (``"none"``); URL, token and deployment id all populated
        is the online authority (``"complete"``); anything else is a partial
        tuple the API refuses (``"partial"``). The values are resolved the way
        Compose hands them to nano-api: ``LICENSE_TOKEN`` falls back to the
        legacy ``DEPLOYMENT_TOKEN``, and on a role-split host the rendered
        license deployment id (NAN-5120) or the inventory deployment id stands
        in for ``NANO_DEPLOYMENT_ID``.
        """
        env = getattr(self, "env", None) or {}
        role_env = getattr(self, "role_env", None) or {}
        # ApiConfig selects C05 under AIRGAP_MODE whatever tuple is left over
        # (nanosiem-api config.rs online_license_config; "true" or "1" only).
        if env.get("AIRGAP_MODE", "") in {"true", "1"}:
            return "none"

        def value(*candidates: str) -> str:
            for candidate in candidates:
                text = candidate.strip()
                if text:
                    return text
            return ""

        url = value(env.get("LICENSE_URL", ""))
        token = value(env.get("LICENSE_TOKEN", ""), env.get("DEPLOYMENT_TOKEN", ""))
        if not url and not token:
            return "none"
        deployment = value(
            role_env.get("NANO_LICENSE_DEPLOYMENT_ID", ""),
            role_env.get("NANO_DEPLOYMENT_ID", ""),
            env.get("NANO_DEPLOYMENT_ID", ""),
        )
        return "complete" if url and token and deployment else "partial"

    def _check_license(self, test_rehearsal: bool = False, target_version: str = "") -> str:
        if self.edition != "enterprise":
            return "open edition does not require a C05 license"
        tuple_state = self._online_license_tuple()
        if tuple_state == "partial":
            raise UpgradeError(
                "online license tuple is incomplete: LICENSE_URL, LICENSE_TOKEN and "
                "NANO_DEPLOYMENT_ID must all be set (or none, for a C05 license)"
            )
        if tuple_state == "complete":
            # Online authority: the API admits on the cached check-in, never on
            # C05 state, which an online install does not have (NAN-5121).
            row = self._pg_query(
                "SELECT status || E'\\t' || valid::text || E'\\t' || "
                "COALESCE((expires_at > clock_timestamp())::text,'true') || E'\\t' || "
                "COALESCE(offline, FALSE)::text || E'\\t' || "
                "COALESCE((last_checked_at > clock_timestamp() - "
                f"interval '{ONLINE_LICENSE_STALE_DAYS} days')::text,'false') || E'\\t' || "
                # 'r:' keeps an empty reason from being trimmed off the row.
                "'r:' || replace(replace(COALESCE(locked_reason,''),E'\\t',' '),E'\\n',' ') "
                "FROM license_status WHERE id=TRUE"
            )
            fields = row.split("\t")
            if len(fields) == 5:
                fields.append("r:")
            upgrade_gate = (
                len(fields) == 6
                and fields[5].startswith("r:")
                and is_selfrun_upgrade_gate(fields[0], fields[1], fields[5][2:], target_version)
            )
            if (
                len(fields) != 6
                or (
                    not upgrade_gate
                    and (
                        fields[0] not in {"active", "grace_period"}
                        or fields[1:3] != ["true", "true"]
                    )
                )
            ):
                raise UpgradeError("online license check-in is not active and unexpired")
            if fields[3] != "false":
                raise UpgradeError(
                    "license cache was written by an offline import, but this install "
                    "is configured for online licensing"
                )
            if fields[4] != "true":
                raise UpgradeError(
                    "online license has not checked in successfully within "
                    f"{ONLINE_LICENSE_STALE_DAYS} days; restore reachability to the "
                    "license server before upgrading"
                )
            if upgrade_gate:
                # NAN-5251: app.nano.rs locks Self-run v2 builds below the
                # licensed minimum until they upgrade; this upgrade is the cure.
                return (
                    f"license locked only by the Self-run upgrade-required gate; "
                    f"upgrading to {target_version} clears it at the next check-in"
                )
            return f"license status {fields[0]}; authority online"
        row = self._pg_query(
            "SELECT status || E'\\t' || valid::text || E'\\t' || "
            "COALESCE((expires_at > clock_timestamp())::text,'true') FROM license_status WHERE id=TRUE"
        )
        fields = row.split("\t")
        if len(fields) != 3 or fields[0] not in {"active", "grace_period"} or fields[1:] != ["true", "true"]:
            raise UpgradeError("C05 cached license is not active and unexpired")
        sovereign = self._pg_query(
            "SELECT (to_regclass('sovereign_license_state') IS NOT NULL)::text"
        )
        c05 = "legacy"
        if sovereign == "true":
            c05 = self._pg_query(
                "SELECT CASE WHEN EXISTS (SELECT 1 FROM sovereign_license_state "
                "WHERE singleton=TRUE AND grace_until > clock_timestamp()) "
                "THEN 'valid' ELSE 'invalid' END"
            )
        elif sovereign == "invalid":
            # Preserve the isolated preflight-test contract from the C05 gate;
            # production's to_regclass probe returns only true/false.
            c05 = "invalid"
        elif sovereign != "false":
            raise UpgradeError("cannot determine C05 license schema state")
        if c05 == "invalid":
            if test_rehearsal:
                key_id = embedded_test_root_key_id(self.install_dir)
                return (
                    f"license status {fields[0]}; authority TEST-only rehearsal "
                    f"root {key_id} (no license state written)"
                )
            raise UpgradeError("C05 license state is missing or expired")
        return f"license status {fields[0]}; authority {c05}"

    def _check_clickhouse(self) -> str:
        cluster = self.role_env.get("CLICKHOUSE_CLUSTER", self.env.get("CLICKHOUSE_CLUSTER", ""))
        if cluster:
            safe_name(cluster, "ClickHouse cluster")
            expected = self._ch_query(f"SELECT count() FROM system.clusters WHERE cluster='{cluster}'")
            answered = self._ch_query(f"SELECT count() FROM clusterAllReplicas('{cluster}', system.one)")
            if expected != answered or expected in {"", "0"}:
                raise UpgradeError(f"ClickHouse cluster answered {answered or '0'}/{expected or '0'} replicas")
        else:
            expected = answered = "1"
        # Every ClickHouse inventory node runs this preflight with its local
        # admin credential. Keep the reachability probe cluster-wide, but read
        # privileged system metadata locally: clusterAllReplicas fans out with
        # the runtime user configured in remote_servers, which intentionally
        # cannot read system.mutations or system.replicas.
        mutations = self._ch_query("SELECT count() FROM system.mutations WHERE NOT is_done")
        ddl = (
            self._ch_query(
                "SELECT count() FROM system.distributed_ddl_queue "
                "WHERE status NOT IN ('Finished','Removing')"
            )
            if cluster
            else "0"
        )
        replicas = self._ch_query(
            "SELECT count() FROM system.replicas "
            "WHERE is_readonly OR is_session_expired OR absolute_delay > 30"
        )
        if any(value not in {"", "0"} for value in (mutations, ddl, replicas)):
            raise UpgradeError(f"ClickHouse pending mutations={mutations}, DDL={ddl}, lagging replicas={replicas}")
        return f"{answered}/{expected} replicas reachable; no mutations, DDL, or lag >30s"

    def _check_keeper(self) -> str:
        if "keeper" not in self.roles:
            return "no Keeper role on this host"
        port = int(self.role_env.get("NANO_KEEPER_CLIENT_PORT", "9181"))
        # NANO_CLUSTER_BIND_ADDRESS is commonly 0.0.0.0. It is a listener
        # wildcard, never a routable peer identity. The renderer pins the
        # host's private inventory address separately.
        address = self.role_env.get("NANO_HOST_ADDRESS", "127.0.0.1")
        if not SAFE_HOST_RE.fullmatch(address) or address in {"0.0.0.0", "::", "*"}:
            raise UpgradeError("rendered Keeper private address is invalid")
        use_tls = self.role_env.get("NANO_PRIVATE_TLS") == "true"

        def four_letter(command: bytes) -> str:
            try:
                raw = socket.create_connection((address, port), timeout=5)
                with contextlib.closing(raw):
                    connection: socket.socket
                    if use_tls:
                        ca_file = self.role_env.get("NANO_TLS_CA", "")
                        cert_file = self.role_env.get("NANO_TLS_CERT", "")
                        key_file = self.role_env.get("NANO_TLS_KEY", "")
                        if not all((ca_file, cert_file, key_file)):
                            raise UpgradeError("Keeper mTLS CA, client certificate, or key is missing")
                        context = ssl.create_default_context(cafile=ca_file)
                        context.load_cert_chain(certfile=cert_file, keyfile=key_file)
                        connection = context.wrap_socket(
                            raw, server_hostname=self.role_env.get("NANO_TLS_SERVER_NAME")
                        )
                    else:
                        connection = raw
                    connection.settimeout(5)
                    connection.sendall(command)
                    chunks: list[bytes] = []
                    while True:
                        block = connection.recv(4096)
                        if not block:
                            break
                        chunks.append(block)
                        if sum(len(chunk) for chunk in chunks) > 64 * 1024:
                            raise UpgradeError("Keeper four-letter response is unexpectedly large")
                    return b"".join(chunks).decode("utf-8", "replace").strip()
            except OSError as error:
                raise UpgradeError(f"Keeper {command.decode('ascii')} probe failed") from error

        if four_letter(b"ruok").lower() != "imok":
            raise UpgradeError("Keeper did not answer imok")
        metrics: dict[str, str] = {}
        for line in four_letter(b"mntr").splitlines():
            fields = line.split(None, 1)
            if len(fields) == 2:
                metrics[fields[0]] = fields[1]
        state = metrics.get("zk_server_state", "")
        if state not in {"leader", "follower", "standalone"}:
            raise UpgradeError(f"Keeper mntr returned an unhealthy server state: {state or 'missing'}")
        generated = self.role_env.get("NANO_GENERATED_DIR", "")
        keeper_config = pathlib.Path(generated) / "keeper/keeper.xml" if generated else None
        members = 1
        if keeper_config and keeper_config.is_file():
            try:
                members = len(ET.parse(keeper_config).findall(".//raft_configuration/server"))
            except (ET.ParseError, OSError) as error:
                raise UpgradeError("cannot validate rendered Keeper quorum configuration") from error
        if members > 1 and state == "leader":
            synced = metrics.get("zk_synced_followers", "")
            if not synced.isdigit() or int(synced) < members // 2:
                raise UpgradeError(f"Keeper leader has {synced or 'unknown'}/{members - 1} synced followers")
        return f"ruok=imok; mntr state={state}; configured members={members}"

    # ---- NAN-5279 F1: per-host rendered configuration -------------------
    #
    # install.sh renders each host's configuration (nginx edges, HAProxy
    # routers, ClickHouse/Keeper XML, Patroni/etcd/Valkey, monitoring) from
    # the inventory with deploy/compose/render-inventory.py into
    # .nano-generated and .nano-role.env. An upgrade used to keep the old
    # render, so a release whose fix lives in a template (v2.0.12's ingest
    # edge 503) never reached an upgraded cluster. The upgrade now re-renders
    # with the same renderer from the unpacked bundle, and recreates every
    # service whose mounted configuration changed.

    def _renderer(self) -> Any:
        path = self.install_dir / "deploy/compose/render-inventory.py"
        if not path.is_file():
            raise UpgradeError("deploy/compose/render-inventory.py is missing from this install")
        spec = importlib.util.spec_from_file_location("nano_render_inventory", path)
        if spec is None or spec.loader is None:
            raise UpgradeError("cannot load the inventory renderer")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    @staticmethod
    def _tree_files(root: pathlib.Path) -> dict[str, bytes]:
        files: dict[str, bytes] = {}
        if not root.is_dir():
            return files
        for path in sorted(root.rglob("*")):
            if path.is_file() and not path.is_symlink():
                files[path.relative_to(root).as_posix()] = path.read_bytes()
        return files

    @staticmethod
    def _render_diff(
        old_files: dict[str, bytes], new_files: dict[str, bytes],
        old_env: dict[str, str], new_env: dict[str, str], limit: int = 400,
    ) -> tuple[list[str], str]:
        import difflib

        changed: list[str] = []
        lines: list[str] = []
        for name in sorted(set(old_files) | set(new_files)):
            before, after = old_files.get(name), new_files.get(name)
            if before == after:
                continue
            changed.append(name)
            if name.startswith("tls/"):
                # Never print key material; say what changed.
                lines.append(f"--- .nano-generated/{name}: {'added' if before is None else 'removed' if after is None else 'changed'} (contents not shown)")
                continue
            try:
                old_text = (before or b"").decode("utf-8").splitlines(keepends=True)
                new_text = (after or b"").decode("utf-8").splitlines(keepends=True)
            except UnicodeDecodeError:
                lines.append(f"--- .nano-generated/{name}: binary file changed")
                continue
            lines.extend(
                line.rstrip("\n") for line in difflib.unified_diff(
                    old_text, new_text,
                    fromfile=f"a/.nano-generated/{name}" if before is not None else "/dev/null",
                    tofile=f"b/.nano-generated/{name}" if after is not None else "/dev/null",
                    n=2,
                )
            )
        for key in sorted(set(old_env) | set(new_env)):
            if old_env.get(key) != new_env.get(key):
                changed.append(f".nano-role.env:{key}")
                lines.append(f".nano-role.env: {key}: {old_env.get(key, '<unset>')!r} -> {new_env.get(key, '<unset>')!r}")
        if len(lines) > limit:
            lines = [*lines[:limit], f"... {len(lines) - limit} more diff lines not shown"]
        return changed, "\n".join(lines)

    def render_config(self, inventory_text: str, apply: bool, run_id: str = "") -> dict[str, Any]:
        """Re-render this host's configuration from the installed bundle.

        apply=False (dry run): render into scratch space and return the diff.
        apply=True: publish the render with the renderer's own transaction.
        The previous tree is kept as .nano-generated.previous (renamed, so the
        running containers keep reading it until their role is recreated, and
        rollback can restore it)."""
        if not getattr(self, "role_env", None):
            return {"host": self.host_name, "role_split": False, "changed": [], "diff": "", "applied": False}
        renderer = self._renderer()
        # NAN-5880 (D1): this host's own addresses are internal to its Agent
        # Lane gate, as install.sh renders them (it exports the same value).
        if "NANO_AGENTLANE_HOST_ADDRESSES" not in os.environ and hasattr(renderer, "_load_agentlane"):
            try:
                os.environ["NANO_AGENTLANE_HOST_ADDRESSES"] = ",".join(
                    renderer._load_agentlane().host_own_networks()
                )
            except Exception as error:  # noqa: BLE001 - the inventory addresses still apply
                eprint(f"warning: could not list this host's addresses for the Agent Lane gate: {error}")
        output = self.install_dir / ".nano-generated"
        env_output = self.install_dir / ".nano-role.env"
        retained = self.install_dir / ".nano-generated.previous"
        retained_env = self.install_dir / ".nano-role.env.previous"
        marker = self.install_dir / ".nano-generated.previous.json"
        marker_value = read_json(marker) if marker.is_file() else {}
        resumed = bool(
            apply and run_id and marker_value.get("run_id") == run_id and retained.is_dir()
        )
        current_tree = output if output.is_dir() else retained if resumed else output
        current_env_path = env_output if env_output.is_file() else retained_env
        roles = self.role_env.get("NANO_ROLE_PROFILES", "")
        if not roles:
            raise UpgradeError("the installed role environment does not record NANO_ROLE_PROFILES")
        scratch = pathlib.Path(tempfile.mkdtemp(prefix=".nano-render-", dir=self.install_dir))
        try:
            inventory = scratch / "inventory.yaml"
            descriptor = os.open(inventory, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(inventory_text)
            staged_output = scratch / "generated"
            staged_output.mkdir(mode=0o755)
            staged_output.chmod(0o755)
            staged_env = scratch / "role.env"
            # NAN-5472: a ClickHouse host switching to cluster secret mode
            # must not leave a peer that would reject its hops.
            if "clickhouse" in roles.split(",") and hasattr(renderer, "check_cluster_auth"):
                try:
                    report = renderer.check_cluster_auth(inventory, roles, self.host_name, self.install_dir / ".env")
                except Exception as error:  # InventoryError
                    raise UpgradeError(f"cluster secret check failed: {error}") from error
                eprint(f"cluster secret check ({self.host_name}): {json.dumps(report, sort_keys=True)}")
            try:
                renderer._render_host(
                    inventory, roles, staged_output, staged_env,
                    self.host_name, self.install_dir / ".env",
                    published_output=output.absolute(),
                )
            except Exception as error:  # InventoryError, OSError, ValueError
                raise UpgradeError(f"re-rendering this host's configuration failed: {error}") from error
            new_env = parse_role_env(staged_env)
            for key in ("NANO_DEPLOYMENT_ID", "NANO_HOST_ID", "NANO_DEPLOYMENT_IDENTITY_SHA256"):
                if self.role_env.get(key) and new_env.get(key) != self.role_env.get(key):
                    raise UpgradeError(
                        f"the inventory no longer matches this host's installed {key} "
                        f"({self.role_env.get(key)} -> {new_env.get(key)}); a topology change "
                        "needs the installer's --accept-topology-migration runbook, not an upgrade"
                    )
            old_env = parse_role_env(current_env_path) if current_env_path.is_file() else {}
            changed, diff = self._render_diff(
                self._tree_files(current_tree), self._tree_files(staged_output), old_env, new_env,
            )
            result = {
                "host": self.host_name, "role_split": True, "changed": changed,
                "diff": diff, "applied": False,
            }
            if not apply or (not changed and output.is_dir()):
                # Nothing to publish (a resumed step whose render already
                # landed ends here too: never republish a tree that recreated
                # containers may already be using).
                return result
            if resumed and output.exists():
                # Resumed with a differing live tree: keep it by rename too.
                superseded = self.install_dir / ".nano-generated.superseded"
                if superseded.exists():
                    shutil.rmtree(superseded)
                os.replace(output, superseded)
            elif not resumed:
                # Retire the previous render by RENAME: a running container's
                # bind mount follows the inode, so it keeps reading a complete
                # tree (ClickHouse would otherwise hot-reload an emptied
                # config.d) until its role is recreated onto the new one.
                if retained.exists() or retained.is_symlink():
                    shutil.rmtree(retained) if retained.is_dir() and not retained.is_symlink() else retained.unlink()
                write_json_atomic(marker, {
                    "run_id": run_id, "retained_at": utc_now(),
                    # Full precision: rollout recreates every container that
                    # started before this swap (_started_before_render_swap).
                    "swapped_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                    "version": getattr(self, "version", ""), "state": "retained",
                })
                if env_output.is_file():
                    shutil.copy2(env_output, retained_env)
                if output.exists():
                    os.replace(output, retained)
            renderer._publish_render(staged_output, output, staged_env, env_output)
            self.role_env = parse_role_env(env_output)
            self.compose_args = self._compose_args()
            result["applied"] = True
            return result
        finally:
            shutil.rmtree(scratch, ignore_errors=True)

    def _restore_previous_inplace_overlay(self) -> bool:
        """Restore docker-compose.inplace-nanostore.yml.previous saved by prepare()."""
        overlay_name = "docker-compose.inplace-nanostore.yml"
        prev = self.install_dir / f"{overlay_name}.previous"
        dst = self.install_dir / overlay_name
        if prev.is_symlink() or not prev.is_file():
            return False
        if dst.is_symlink():
            raise UpgradeError(f"{overlay_name} must not be a symbolic link")
        os.replace(prev, dst)
        self.compose_args = self._compose_args()
        return True

    def restore_previous_render(self, run_id: str) -> bool:
        """Rollback: put back the render the upgrade retired (same rename
        discipline, so the running containers keep their view)."""
        restored_overlay = self._restore_previous_inplace_overlay()
        retained = self.install_dir / ".nano-generated.previous"
        retained_env = self.install_dir / ".nano-role.env.previous"
        marker = self.install_dir / ".nano-generated.previous.json"
        if not getattr(self, "role_env", None) or not marker.is_file() or not retained.is_dir():
            return restored_overlay
        value = read_json(marker)
        if value.get("run_id") != run_id or value.get("state") != "retained":
            return restored_overlay
        output = self.install_dir / ".nano-generated"
        env_output = self.install_dir / ".nano-role.env"
        rolled_back = self.install_dir / ".nano-generated.rolled-back"
        if rolled_back.exists():
            shutil.rmtree(rolled_back)
        if output.exists():
            os.replace(output, rolled_back)
        os.replace(retained, output)
        if retained_env.is_file():
            os.replace(retained_env, env_output)
        write_json_atomic(marker, {**value, "state": "restored", "restored_at": utc_now()})
        self.role_env = parse_role_env(env_output)
        self.compose_args = self._compose_args()
        return True

    def _mounted_digest(
        self, container: str, destination: str, exclude: frozenset[str] = frozenset(),
    ) -> str | None:
        import tarfile

        try:
            # Binary tar on stdout: the text-mode Runner cannot carry it.
            result = subprocess.run(
                ["docker", "cp", f"{container}:{destination}", "-"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if result.returncode != 0 or not result.stdout:
            return None
        digest = hashlib.sha256()
        try:
            with tarfile.open(fileobj=io.BytesIO(result.stdout), mode="r:") as archive:
                members = sorted(
                    (
                        (member.name.split("/", 1)[1] if "/" in member.name else "", member)
                        for member in archive.getmembers() if member.isfile()
                    ),
                    key=lambda item: item[0],
                )
                for relative, member in members:
                    if relative in exclude:
                        continue  # a separate bind mount nested inside this one
                    extracted = archive.extractfile(member)
                    digest.update(relative.encode() + b"\0")
                    digest.update(extracted.read() if extracted is not None else b"")
        except tarfile.TarError:
            return None
        return digest.hexdigest()

    @staticmethod
    def _host_digest(source: pathlib.Path, exclude: frozenset[str] = frozenset()) -> str | None:
        digest = hashlib.sha256()
        if source.is_file():
            digest.update(b"\0")
            digest.update(source.read_bytes())
            return digest.hexdigest()
        if source.is_dir():
            files = sorted(
                (path.relative_to(source).as_posix(), path)
                for path in source.rglob("*") if path.is_file()
                and path.relative_to(source).as_posix() not in exclude
            )
            for relative, path in files:
                digest.update(relative.encode() + b"\0")
                digest.update(path.read_bytes())
            return digest.hexdigest()
        return None

    def _config_mounts_stale(self, service: str) -> bool:
        """True when a running container reads different configuration than
        its bind-mount source now holds on the host.

        Compose recreates a container only when its definition changes; a
        re-rendered file at the same path (or a bundle file replaced by the
        unpack) is not a definition change, and the container keeps the old
        inode. Only small renderer/bundle configuration is compared:
        .nano-generated, config/ and deploy/ under the install directory."""
        try:
            container = self._service_container(service)
        except UpgradeError:
            return False  # not running: `up` creates it from the new files
        inspected = self.runner.run(
            ["docker", "inspect", "--format", "{{json .Mounts}}", container], timeout=30, check=False,
        )
        try:
            mounts = json.loads(inspected.stdout or "[]")
        except json.JSONDecodeError:
            return False
        roots = [
            (self.install_dir / name).resolve()
            for name in (".nano-generated", "config", "deploy")
        ]
        generated_root = roots[0]
        if any(
            isinstance(mount, dict) and mount.get("Type") == "bind"
            and self._under(str(mount.get("Source", "")), generated_root)
            for mount in (mounts if isinstance(mounts, list) else [])
        ) and self._started_before_render_swap(container):
            # A container created before this upgrade published the new render
            # still has its .nano-generated mounts on the RETIRED tree (now
            # .nano-generated.previous), even when the content is identical.
            # The next upgrade deletes that tree, and a running container's
            # mount would empty under it (ClickHouse hot-reloads an empty
            # config.d, NAN-5126). Recreate it onto the published tree now,
            # under this role's rollout, as install.sh does after a render.
            eprint(f"note: {self.host_name}: {service} still mounts the retired configuration tree; recreating it")
            return True
        for mount in mounts if isinstance(mounts, list) else []:
            if not isinstance(mount, dict) or mount.get("Type") != "bind":
                continue
            source = pathlib.Path(str(mount.get("Source", "")))
            destination = str(mount.get("Destination", ""))
            if not source.is_absolute() or not destination.startswith("/"):
                continue
            try:
                resolved = source.resolve()
            except OSError:
                continue
            if not any(resolved == root or root in resolved.parents for root in roots):
                continue
            size = (
                resolved.stat().st_size if resolved.is_file()
                else sum(path.stat().st_size for path in resolved.rglob("*") if path.is_file())
                if resolved.is_dir() else 0
            )
            if size > 4 * 1024 * 1024:
                continue
            nested = frozenset(
                str(other.get("Destination", ""))[len(destination) + 1:]
                for other in mounts
                if isinstance(other, dict)
                and str(other.get("Destination", "")).startswith(destination.rstrip("/") + "/")
            )
            host = self._host_digest(resolved, nested)
            if resolved.is_file():
                # NAN-5397: `docker cp` re-binds the mount's Source path, so it
                # returns the NEW file while the container still reads the old
                # inode. Read a single-file mount from inside the container.
                state, content = compose_stale_mounts.read_container_file(container, destination)
                if state == "missing":
                    eprint(f"note: {self.host_name}: {service} no longer sees {destination}; recreating it")
                    return True
                seen = (
                    hashlib.sha256(b"\0" + content).hexdigest() if state == "ok" else None
                )
            else:
                seen = self._mounted_digest(container, destination, nested)
            if host is not None and seen is not None and host != seen:
                eprint(f"note: {self.host_name}: {service} reads an outdated {destination}; recreating it")
                return True
        return False

    @staticmethod
    def _under(source: str, root: pathlib.Path) -> bool:
        path = pathlib.Path(source)
        if not path.is_absolute():
            return False
        try:
            resolved = path.resolve()
        except OSError:
            return False
        return resolved == root or root in resolved.parents

    def _started_before_render_swap(self, container: str) -> bool:
        """True when `container` started before the render this host's
        upgrade published (the .nano-generated.previous.json marker), i.e.
        its bind mounts still resolve to the retired tree's inodes."""
        marker = self.install_dir / ".nano-generated.previous.json"
        if not marker.is_file():
            return False
        try:
            value = read_json(marker)
        except (OSError, ValueError, UpgradeError):
            return False
        if value.get("state") != "retained":
            return False
        swapped = _parse_report_time(value.get("swapped_at") or value.get("retained_at"))
        if swapped is None:
            return False
        inspected = self.runner.run(
            ["docker", "inspect", "--format", "{{.State.StartedAt}}", container],
            timeout=30, check=False,
        )
        started = _parse_report_time((inspected.stdout or "").strip())
        return started is not None and started < swapped

    def _recreate_args(self, services: Iterable[str]) -> list[str]:
        """`--force-recreate` when any of `services` runs outdated config."""
        if getattr(self, "_legacy_bridge_rollout", False) or getattr(self, "legacy_layout", None) is not None:
            return []
        return ["--force-recreate"] if any(self._config_mounts_stale(s) for s in services) else []

    def _running_vector_allows_env_var_interpolation(self) -> bool:
        containers = self.compose(["ps", "-q", "vector"], timeout=30).stdout.split()
        if len(containers) != 1:
            raise UpgradeError(
                f"expected one running Vector container, found {len(containers)}"
            )
        inspected = self.runner.run(
            ["docker", "inspect", "--format", "{{json .Args}}", containers[0]],
            timeout=30,
        )
        return running_vector_allows_env_var_interpolation(inspected.stdout)

    def _check_runtime_config(self) -> str:
        validated: list[str] = []
        if "ingest" in self.roles and self._service_exists("vector"):
            current_layout = self.compose(
                ["exec", "-T", "vector", "test", "-f", "/etc/vector/runtime/reload.toml"],
                timeout=30,
                check=False,
            )
            # Pre-2.0 used an upstream Vector whose interpolation opt-in flag
            # did not exist. Keep both exact CLI contracts in the standalone
            # helper so a layout adapter cannot accidentally merge them.
            # NAN-5403: outside the role-split runtime layout, validate with
            # exactly the interpolation contract the running container uses
            # (v2 single-host passes the flag; v0.1.703 cannot). Guessing
            # "no flag" from the layout failed every single-host upgrade
            # with exit 78 on the shipped `${VAR:-default}` values.
            is_current = current_layout.returncode == 0
            arguments = vector_validation_arguments(
                is_current,
                managed_legacy_layout=getattr(self, "legacy_layout", None) is not None,
                allow_env_var_interpolation=(
                    not is_current and self._running_vector_allows_env_var_interpolation()
                ),
            )
            result = self.compose(arguments, timeout=120, check=False)
            if result.returncode != 0:
                raise UpgradeError(
                    f"Vector configuration does not validate (exit {result.returncode}): "
                    f"{self._safe_service_failure(result)}"
                )
            validated.append("Vector")
        edge = "nginx" if "app" in self.roles else "ingest-edge" if "ingest" in self.roles else ""
        if edge and self._service_exists(edge):
            self.compose(["exec", "-T", edge, "nginx", "-t"], timeout=30)
            validated.append(edge)
        return ", ".join(validated) + " configuration validates" if validated else "no runtime renderer on this role"

    def _drained_roles(self, require_lb_hooks: bool) -> list[str]:
        """NAN-5279: the roles on this host that the upgrade takes out of the
        load balancer: ingest when the cluster has several ingest hosts, app
        when it has several app hosts (see rollout / _drain_app_host)."""
        roles: list[str] = []
        if "ingest" in self.roles and require_lb_hooks:
            roles.append("ingest")
        role_env = getattr(self, "role_env", None) or {}
        if "app" in self.roles and int(role_env.get("NANO_APP_HOST_COUNT", "1") or "1") >= 2:
            roles.append("app")
        return roles

    def _check_lb_hooks(self, drained: Sequence[str] = ("ingest",), roundtrip: bool = False) -> str:
        """Both hooks are executable and, unless this is a resumed preflight,
        a real drain -> rejoin round trip through them succeeds.

        The round trip is what proves a restricted load-balancer key still
        drains: the example hook fails unless HAProxy confirms each state
        (NAN-5279 F6). It runs one host at a time (preflight is sequential),
        and a rejoin is always attempted after a drain."""
        configured = {
            kind: os.environ.get(f"NANO_UPGRADE_LB_{kind}_COMMAND", "")
            for kind in ("DRAIN", "REJOIN")
        }
        if "ingest" not in drained and not any(configured.values()):
            # An app host drains through its own /readyz (the LB health
            # check); the hooks are optional there.
            return (
                "app host: no drain/rejoin hooks configured; the drain relies on the "
                "load balancer health-checking /readyz"
            )
        for kind, value in configured.items():
            variable = f"NANO_UPGRADE_LB_{kind}_COMMAND"
            path = pathlib.Path(value)
            if not value or not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
                raise UpgradeError(f"{variable} must name an absolute executable")
        roles = "/".join(drained)
        if not roundtrip:
            return f"{roles} host: drain and rejoin hooks are executable"
        try:
            self._run_lb_hook_checked("drain", configured["DRAIN"])
        except UpgradeError as drain_error:
            # Rejoin even when the drain failed part-way (one LB of two).
            try:
                self._run_lb_hook_checked("rejoin", configured["REJOIN"])
            except UpgradeError as rejoin_error:
                raise UpgradeError(
                    f"{drain_error}; the rejoin also failed ({rejoin_error}), so "
                    f"{self.host_name} may be LEFT DRAINED on a load balancer. Run "
                    f"`{configured['REJOIN']} {self.host_name}` by hand before retrying"
                ) from drain_error
            raise
        try:
            self._run_lb_hook_checked("rejoin", configured["REJOIN"])
        except UpgradeError as rejoin_error:
            raise UpgradeError(
                f"{rejoin_error}. {self.host_name} is LEFT DRAINED from the load balancer; "
                f"no other host's hooks were exercised. Run `{configured['REJOIN']} "
                f"{self.host_name}` by hand once the hook works, then retry"
            ) from rejoin_error
        return (
            f"{roles} host: drain and rejoin hooks ran a live round trip "
            f"({pathlib.Path(configured['DRAIN']).name} -> {pathlib.Path(configured['REJOIN']).name})"
        )

    def _run_lb_hook_checked(self, kind: str, command: str) -> None:
        at = utc_now()
        started = time.monotonic()
        result = self.runner.run([command, self.host_name], timeout=120, check=False)
        self._record_lb_hook(kind, result.returncode, started, at)
        if result.returncode != 0:
            lines = [line.strip() for line in (result.stderr or "").splitlines() if line.strip()]
            detail = lines[-1][:300] if lines else f"exit {result.returncode}"
            raise UpgradeError(f"{kind} hook failed for {self.host_name}: {detail}")

    def _backup_key_checks(self) -> list[Check]:
        """NAN-6132: the backup key, checked as `scripts/nano backup` will
        check it on this host. The coordinator names the key only on the
        host(s) that write a backup component in this run. NANO_BACKUP_SIGNING_KEY
        comes from this process's environment, which the backup inherits.
        NAN-6135: a WARN row (never a failure, never a deletion: it may be
        the only copy) while the recovery key sits next to the certificate."""
        checks: list[Check] = []
        backup_key_file = str(getattr(self, "backup_key_file", "") or "")
        if backup_key_file:
            try:
                checks.append(Check("backup-key", True, check_backup_key(
                    pathlib.Path(backup_key_file),
                    os.environ.get("NANO_BACKUP_SIGNING_KEY", ""),
                    self.install_dir,
                ), self.host_name))
            except (UpgradeError, OSError, ValueError) as error:
                checks.append(Check("backup-key", False, str(error), self.host_name))
        for recovery in recovery_keys_left_on_host(
            self.install_dir,
            [pathlib.Path(backup_key_file).parent] if backup_key_file else [],
        ):
            checks.append(Check(
                "recovery-key", True, recovery_key_warning(recovery), self.host_name, warning=True,
                note=recovery_key_steps(recovery, _this_user()),
            ))
        return checks

    def preflight(
        self, manifest: dict[str, Any], bundle: pathlib.Path,
        require_lb_hooks: bool = False, prepared: bool = False,
        test_license_rehearsal: bool = False, lb_roundtrip: bool = True,
    ) -> list[Check]:
        checks: list[Check] = []

        def check(name: str, function: Callable[[], str]) -> None:
            try:
                checks.append(Check(name, True, function(), self.host_name))
            except (UpgradeError, OSError, ValueError, json.JSONDecodeError) as error:
                checks.append(Check(name, False, str(error), self.host_name))

        # NAN-5521: first, so every later check and the rollout compose the
        # graph the stack actually runs (HTTPS stays on).
        if not getattr(self, "role_env", None) and getattr(self, "legacy_layout", None) is None:
            check("compose-overlays", self._record_running_overlays)
        cutover_state_path = self.install_dir / ".cutover-state.json"
        if cutover_state_path.exists() or cutover_state_path.is_symlink():
            def check_cutover_state() -> str:
                refuse_during_cutover(self.install_dir)
                return "storage cutover journal is in a terminal state"
            check("storage-cutover-state", check_cutover_state)
        check("disk", lambda: self._check_disk(manifest, bundle, prepared))
        is_nanostore = getattr(self, "storage_engine", "clickhouse") == "nanostore"
        # NAN-5566: before anything stops Vector (the backup does first).
        if getattr(self, "legacy_layout", None) is None and not is_nanostore:
            check("senders-paused", self._check_senders_paused)
        # NAN-5285 F1: every host that writes a backup component (PostgreSQL
        # on whichever member leads at backup time; ClickHouse only with
        # --include-clickhouse-data, see backup_components_for) needs a
        # writable --backup-output, not only the coordinator. A ClickHouse
        # host writes nothing by default, so it is not asked for the folder.
        if "postgres" in self.roles or (
            "clickhouse" in self.roles
            and getattr(self, "include_clickhouse_data", False)
        ):
            check(
                "backup-output",
                lambda: check_backup_output_writable(pathlib.Path(
                    getattr(self, "backup_output", self.install_dir / "backups")
                )),
            )
        checks.extend(self._backup_key_checks())
        if manifest.get("source") == "registry":
            control_tree_root = (
                self.nano_cli.parent.parent
                if getattr(self, "staged_control_tree", False)
                else self.install_dir
            )
            check(
                "control-tree",
                lambda: check_registry_control_tree(control_tree_root, str(manifest.get("version", ""))),
            )
            if not prepared:
                login: list[str] = []

                def registry_login() -> str:
                    # NAN-5509: the same one-hour license-API credential
                    # install.sh fetches before its pull (install.sh never
                    # leaves one behind, so there is never one left).
                    licensed = self._license_registry_login(manifest)
                    env = self._registry_env()
                    detail = check_registry_login(
                        manifest, online_license=self._registry_license_online(),
                        docker_config=env.get("DOCKER_CONFIG") if env else None,
                    )
                    if licensed:
                        detail = f"{licensed}; {detail}"
                    login.append(detail)
                    return detail

                try:
                    check("registry-login", registry_login)
                    if login:
                        # NAN-5251: pull (and digest-check) this host's images now,
                        # before the backup and before any host restarts, so an
                        # expired or unreachable registry fails while nothing has
                        # changed. Pulling only fills the local image cache.
                        check("registry-pull", lambda: self._pull_registry_images(bundle, manifest))
                finally:
                    # NAN-5524: prepare fetches its own credential.
                    self._registry_forget_ours()
        if (
            manifest.get("source") != "registry"
            and str(manifest.get("version", "")) != nano_legacy_bridge.TARGET_VERSION
        ):
            # NAN-5487: before any host changes, the image bundle's names must
            # map onto this install's NANO_IMAGE_PREFIX (the loader retags).
            def bundle_image_names() -> str:
                transition_record = getattr(self, "transition_record", None)
                if getattr(self, "legacy_layout", None) is not None or (
                    transition_record is not None and transition_record.is_file()
                ):
                    # The legacy transition sets NANO_IMAGE_PREFIX from the
                    # bundle's own authenticated enterprise lock.
                    return "legacy layout: the transition names the bundle's images itself"
                return bundle_image_names_detail(
                    manifest, (getattr(self, "env", None) or {}).get("NANO_IMAGE_PREFIX", ""),
                    getattr(self, "nano_cli", SCRIPT_DIR / "nano"),
                )

            check(BUNDLE_IMAGE_NAMES_CHECK, bundle_image_names)
        check("ram", lambda: self._check_ram(manifest))
        check("cpu", lambda: self._check_cpu(manifest))
        check("ntp", self._check_ntp)
        check("rendered-config", self._check_compose)
        check("runtime-config", self._check_runtime_config)
        check("ports", self._check_ports)
        # NAN-5521: a host process (not a container) on :6000, which this
        # release publishes on every interface by default, fails vector-netns
        # mid-rollout and stops all ingest. Refuse before anything changes.
        if not is_nanostore:
            check("vector-native-port", self._check_vector_native_port)
        # NAN-5411: an extracted release package replaces tenzir/pipeline.tql;
        # refuse before the rollout recreates Tenzir over an edited one.
        check("tenzir-pipeline", self._check_tenzir_pipeline)
        # Role-split only: a single-node stack serves Vector its config from a
        # shared volume (NANO_VECTOR_CONFIG_DELIVERY=off), never over HTTP.
        if not is_nanostore and getattr(self, "role_env", None) and self.roles.intersection({"app", "ingest"}):
            check(
                "vector-config-delivery",
                lambda: check_vector_config_delivery_credential(self.env_file.values()),
            )
        if not is_nanostore and self.roles.intersection({"app", "ingest"}):
            check(
                "vector-install-token",
                lambda: check_vector_install_token(
                    self.env_file.values(), bool(getattr(self, "role_env", None)),
                ),
            )
        # NAN-5880 review P1-2: role-split enterprise only (a single host
        # generates the key in prepare). The hosts that use it: nano-api on
        # app hosts, the gate on ClickHouse hosts.
        if (
            not is_nanostore
            and getattr(self, "role_env", None)
            and (
                getattr(self, "edition", "") or self.env_file.values().get("NANO_EDITION", "")
            ) == "enterprise"
            and self.roles.intersection({"app", "clickhouse"})
        ):
            check(
                "agentlane-gate-token",
                lambda: check_agentlane_gate_token(self.env_file.values()),
            )
        if not is_nanostore:
            check(
                "clickhouse-workload-identities",
                lambda: check_workload_identity_passwords(
                    self.env_file.values(), bool(getattr(self, "role_env", None)),
                ),
            )
        if self.roles.intersection({"app", "ingest"}):
            check(
                "enrichment-control-tree",
                lambda: check_enrichment_control_tree(
                    self.nano_cli.parent.parent
                    if (
                        getattr(self, "legacy_layout", None) is not None
                        or getattr(self, "staged_control_tree", False)
                    )
                    else self.install_dir
                ),
            )
        if "postgres" in self.roles:
            check("postgres", self._check_postgres)
            check("ingestion-not-paused", self._check_ingestion_not_paused)
        if "clickhouse" in self.roles:
            check("clickhouse", self._check_clickhouse)
            # NAN-5435: the upgrade narrows the allow-list on a single node.
            if self._network_pin_owned():
                check("clickhouse-network-clients", self._check_clickhouse_network_clients)
        if "keeper" in self.roles:
            check("keeper", self._check_keeper)
        # The authoritative cached license state lives in PostgreSQL. On a
        # role-split install the app host has no local postgres service, so
        # perform this cluster-wide gate on the database host.
        if "postgres" in self.roles:
            check(
                "license",
                lambda: self._check_license(
                    test_license_rehearsal, str(manifest.get("version", "")),
                ),
            )
        drained = self._drained_roles(require_lb_hooks)
        if drained:
            # NAN-5279 F7: every host the upgrade drains, app hosts included.
            roundtrip = (
                lb_roundtrip and not prepared
                and os.environ.get("NANO_UPGRADE_LB_HOOK_TEST", "1") != "0"
            )
            check("lb-hooks", lambda: self._check_lb_hooks(drained, roundtrip))
        # The round trip's hook calls are reported by the lb-hooks check (in
        # the journaled preflight); never attribute them to a later step.
        self._take_lb_hook_calls()
        # NAN-5610: report (never fail on) root-owned dynamic files the api
        # cannot rewrite; the upgraded Vector's entrypoint re-owns them.
        if getattr(self, "legacy_layout", None) is None and not is_nanostore:
            check("vector-dynamic-ownership", self._check_dynamic_ownership)
        return checks

    def ledger(self) -> dict[str, list[list[str]]]:
        result: dict[str, list[list[str]]] = {"postgres": [], "clickhouse": []}
        if "postgres" in self.roles:
            rows = self._pg_query(
                "SELECT version::text, encode(checksum,'hex') FROM _sqlx_migrations WHERE success ORDER BY version"
            )
            result["postgres"] = [line.split("\t", 1) for line in rows.splitlines() if line]
        if "clickhouse" in self.roles:
            rows = self._ch_query(
                "SELECT version,argMax(checksum,applied_at) FROM nanosiem._migrations GROUP BY version ORDER BY version",
                retry_memory_pressure=True,
            )
            result["clickhouse"] = [line.split("\t", 1) for line in rows.splitlines() if line]
        return result

    def backup_gate(self, run_id: str, action: str) -> dict[str, Any]:
        safe_name(run_id, "backup run id")
        root = self.install_dir / ".nano-backup-gates"
        gate = root / run_id

        def inspect_directory(path: pathlib.Path, label: str) -> None:
            try:
                info = path.lstat()
            except OSError as error:
                raise UpgradeError(f"cannot inspect {label}: {path}") from error
            if path.is_symlink() or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
                raise UpgradeError(f"{label} must be a uid-owned non-symlink directory: {path}")
            if info.st_mode & 0o077:
                raise UpgradeError(f"{label} must have mode 0700: {path}")

        if action == "prepare":
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
            inspect_directory(root, "backup gate root")
            try:
                gate.mkdir(mode=0o700)
            except FileExistsError as error:
                raise UpgradeError(f"backup snapshot gate already exists: {gate}") from error
            inspect_directory(gate, "backup snapshot gate")
            return {"gate": str(gate)}

        inspect_directory(root, "backup gate root")
        inspect_directory(gate, "backup snapshot gate")
        markers: dict[str, bool] = {}
        for marker in ("preflight-ready", "start", "snapshot-ready", "abort"):
            path = gate / marker
            if path.is_symlink():
                raise UpgradeError(f"backup snapshot gate marker is a symlink: {path}")
            markers[marker.replace("-", "_")] = path.is_file()
        if action == "status":
            return {"gate": str(gate), **markers}
        if action in {"release", "abort"}:
            marker = gate / ("start" if action == "release" else "abort")
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            try:
                descriptor = os.open(marker, flags, 0o600)
            except FileExistsError:
                if marker.is_symlink() or not marker.is_file():
                    raise UpgradeError(f"invalid backup snapshot gate marker: {marker}")
            else:
                os.close(descriptor)
            return {"gate": str(gate), "action": action}
        if action == "cleanup":
            allowed = {"preflight-ready", "start", "snapshot-ready", "abort"}
            unexpected = [item.name for item in gate.iterdir() if item.name not in allowed]
            if unexpected:
                raise UpgradeError(
                    "backup snapshot gate contains unexpected entries: "
                    + ", ".join(sorted(unexpected))
                )
            shutil.rmtree(gate)
            with contextlib.suppress(OSError):
                root.rmdir()
            return {"gate": str(gate), "action": action}
        raise UpgradeError(f"unsupported backup gate action: {action}")

    def backup(
        self, key_file: pathlib.Path, output: pathlib.Path, run_id: str,
        epoch: str, role_split: bool, snapshot_gate: pathlib.Path | None = None,
        clickhouse_disk: str = "backups", component: str | None = None,
        include_clickhouse_data: bool = False,
    ) -> str:
        try:
            check_backup_output_writable(output)
        except UpgradeError as error:
            raise UpgradeError(
                f"host {getattr(self, 'host_name', 'single')}: {error}"
            ) from error
        arguments = [str(self.nano_cli), "backup", "--key-file", str(key_file), "--output", str(output), "--install-dir", str(self.install_dir)]
        if include_clickhouse_data:
            arguments.append("--include-clickhouse-data")
        if role_split:
            arguments.extend(["--recovery-set-id", run_id, "--quiesce-epoch", epoch])
        if snapshot_gate is not None:
            arguments.extend(["--snapshot-gate", str(snapshot_gate)])
        if component is not None:
            arguments.extend(["--component", component])
        arguments.extend(["--clickhouse-disk", clickhouse_disk])
        result = self.runner.run(arguments, timeout=7200, check=False)
        if result.returncode != 0:
            # The backup CLI disables xtrace before reading any credentials and
            # writes operator-safe diagnostics to stderr. Preserve only its
            # final bounded line so a remote coordinator can identify the
            # failed safety gate without copying an unbounded child log.
            lines = [line.strip() for line in result.stderr.splitlines() if line.strip()]
            database_errors = [line for line in lines if "DB::Exception:" in line]
            actionable = database_errors or [line for line in lines if line.startswith("nano:")]
            detail = (actionable[-1] if actionable else lines[-1])[:500] \
                if lines else "backup CLI returned no diagnostic"
            raise UpgradeError(f"backup failed (exit {result.returncode}): {detail}")
        return str(output)

    @staticmethod
    def _volume_entries(service: dict[str, Any], label: str) -> list[dict[str, Any]]:
        raw = service.get("volumes") or []
        if not isinstance(raw, list):
            raise UpgradeError(f"{label} volumes are not a list")
        entries: list[dict[str, Any]] = []
        for value in raw:
            if not isinstance(value, dict):
                raise UpgradeError(f"{label} volume is not a rendered long-syntax mount")
            source = value.get("source")
            target = value.get("target")
            mount_type = value.get("type")
            if not isinstance(source, str) or not isinstance(target, str) or not isinstance(mount_type, str):
                raise UpgradeError(f"{label} volume lacks source, target, or type")
            entries.append(value)
        return entries

    @staticmethod
    def _portable_volume(value: dict[str, Any], source: pathlib.Path | None = None) -> dict[str, Any]:
        allowed = {"type", "source", "target", "read_only", "consistency", "bind", "volume", "tmpfs"}
        result = {key: item for key, item in value.items() if key in allowed}
        if source is not None:
            result["source"] = str(source)
        return result

    def _legacy_override_semantics(self) -> list[str]:
        assert self.legacy_layout is not None
        if len(self.legacy_layout.compose_files) == 1:
            return []
        base_services = json_object(
            self.legacy_layout.base_model.get("services"), "base legacy services"
        )
        merged_services = json_object(
            self.legacy_layout.merged_model.get("services"), "merged legacy services"
        )
        if set(base_services) != set(merged_services):
            raise UpgradeError("legacy override adds or removes services; no safe v2 translation exists")
        normalized: list[str] = []
        image_services = {"api", "jobs", "search", "web", "clickhouse-migrate"}
        for service_name in sorted(base_services):
            base = json_object(base_services[service_name], f"base legacy service {service_name}")
            merged = json_object(merged_services[service_name], f"merged legacy service {service_name}")
            changed = sorted(
                key for key in set(base) | set(merged) if base.get(key) != merged.get(key)
            )
            if not changed:
                continue
            if changed != ["image"] or service_name not in image_services:
                raise UpgradeError(
                    f"legacy override changes unsupported {service_name} semantics: {', '.join(changed)}"
                )
            image = str(merged.get("image", ""))
            if "/nano-rs/nanosiem/nanosiem-" not in image:
                raise UpgradeError(
                    f"legacy override image for {service_name} is not the managed enterprise repository"
                )
            normalized.append(f"{service_name}:enterprise-image-selection")
        if not normalized:
            raise UpgradeError("legacy override exists but has no qualified semantic difference")
        return normalized

    def _canonical_image_prefix(self, control_root: pathlib.Path, target: str) -> str:
        lock = control_root / "images.enterprise.lock"
        if lock.is_symlink() or not lock.is_file():
            raise UpgradeError("authenticated enterprise control package lacks images.enterprise.lock")
        release = ""
        prefixes: set[str] = set()
        found: set[str] = set()
        required = {"api", "search", "jobs", "connector-runner", "web"}
        for line in lock.read_text(encoding="utf-8").splitlines():
            if line.startswith("# Release:"):
                release = line.split(":", 1)[1].strip().removeprefix("v")
            fields = line.split()
            if not fields or line.startswith("#"):
                continue
            if len(fields) != 2 or not re.fullmatch(r"sha256:[0-9a-f]{64}", fields[1]):
                raise UpgradeError("authenticated enterprise image lock contains an invalid entry")
            reference = fields[0]
            tail = reference.rsplit("/", 1)[-1]
            repository = reference.rsplit(":", 1)[0] if ":" in tail else reference
            matches = [name for name in required if repository.endswith(f"-{name}")]
            if len(matches) == 1:
                name = matches[0]
                if name in found:
                    raise UpgradeError("authenticated enterprise image lock contains a duplicate app image")
                found.add(name)
                prefixes.add(repository[: -(len(name) + 1)])
        if release != target or found != required or len(prefixes) != 1:
            raise UpgradeError("authenticated enterprise image lock does not match the target release")
        prefix = next(iter(prefixes))
        if prefix == "ghcr.io/nano-rs/nano":
            raise UpgradeError("authenticated enterprise image lock resolves to the open image prefix")
        return prefix

    def _copy_authenticated_control(
        self, control_root: pathlib.Path, destination: pathlib.Path, run_id: str,
        expected_bundle_sha256: str,
    ) -> None:
        marker = destination / ".nano-transition-control.json"
        if destination.exists():
            value = read_json(marker)
            if value != {
                "format": "nano-v2-control-v1", "run_id": run_id,
                "bundle_sha256": expected_bundle_sha256,
            }:
                raise UpgradeError("staged authenticated control tree does not match this transition")
            return
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        stage = destination.parent / f".{destination.name}.{run_id}.tmp"
        if stage.exists():
            intent = read_json(self.transition_record)
            if intent.get("run_id") != run_id or intent.get("bundle_sha256") != expected_bundle_sha256:
                raise UpgradeError("stale control staging directory is not owned by this transition")
            shutil.rmtree(stage)
        for path in control_root.rglob("*"):
            if path.is_symlink():
                raise UpgradeError("authenticated control package contains a symbolic link")
        ignored = shutil.ignore_patterns(".git", "target", ".nano-bundle-scratch", "backups", "upgrade-journal")
        shutil.copytree(control_root, stage, ignore=ignored)
        write_json_atomic(stage / marker.name, {
            "format": "nano-v2-control-v1", "run_id": run_id,
            "bundle_sha256": expected_bundle_sha256,
        })
        os.replace(stage, destination)

    def _build_legacy_transition_overlay(
        self, control_dir: pathlib.Path, transition_env: pathlib.Path,
        semantics: list[str],
    ) -> dict[str, Any]:
        assert self.legacy_layout is not None
        canonical_compose = control_dir / "docker-compose.opensource.yml"
        result = self.runner.run([
            "docker", "compose", "--project-directory", str(control_dir),
            "--env-file", str(transition_env),
            "-f", str(canonical_compose), "config", "--format", "json",
        ], timeout=60)
        try:
            canonical = json_object(json.loads(result.stdout), "canonical Compose render")
        except json.JSONDecodeError as error:
            raise UpgradeError("canonical Compose render did not return JSON") from error
        canonical_services = json_object(canonical.get("services"), "canonical services")
        legacy_services = json_object(
            self.legacy_layout.merged_model.get("services"), "legacy services"
        )
        overlay_services: dict[str, Any] = {}

        # Every bundle-owned bind is made absolute so the root canonical file
        # can be published atomically without replacing the legacy config tree.
        for service_name, raw_service in canonical_services.items():
            service = json_object(raw_service, f"canonical service {service_name}")
            mounts: list[dict[str, Any]] = []
            for volume in self._volume_entries(service, f"canonical service {service_name}"):
                if volume.get("type") != "bind":
                    continue
                source = pathlib.Path(str(volume["source"])).resolve()
                if control_dir == source or control_dir in source.parents:
                    mounts.append(self._portable_volume(volume, source))
            if mounts:
                overlay_services.setdefault(service_name, {})["volumes"] = mounts

        data_targets: dict[tuple[str, str], tuple[str, str]] = {
            ("postgres", "/var/lib/postgresql/data"): ("postgres", "/var/lib/postgresql/data"),
            ("clickhouse", "/var/lib/clickhouse"): ("clickhouse", "/var/lib/clickhouse"),
            ("clickhouse", "/var/log/clickhouse-server"): ("clickhouse", "/var/log/clickhouse-server"),
            ("vector", "/var/lib/vector"): ("vector", "/var/lib/vector"),
            ("vector", "/etc/vector/dynamic"): ("vector", "/etc/vector/dynamic"),
            ("api", "/app/data"): ("nano-api", "/app/data"),
            ("api", "/etc/vector/dynamic"): ("nano-api", "/etc/vector/dynamic"),
            ("api", "/app/config/vector"): ("nano-api", "/app/config/vector"),
            ("jobs", "/app/data"): ("nano-jobs", "/app/data"),
            ("jobs", "/etc/vector/dynamic"): ("nano-jobs", "/etc/vector/dynamic"),
            ("jobs", "/app/config/vector"): ("nano-jobs", "/app/config/vector"),
        }
        required = {
            ("postgres", "/var/lib/postgresql/data"),
            ("clickhouse", "/var/lib/clickhouse"),
            ("vector", "/var/lib/vector"),
            ("api", "/app/data"),
        }
        found: set[tuple[str, str]] = set()
        for legacy_service_name, raw_service in legacy_services.items():
            service = json_object(raw_service, f"legacy service {legacy_service_name}")
            for volume in self._volume_entries(service, f"legacy service {legacy_service_name}"):
                key = (legacy_service_name, str(volume["target"]))
                mapped = data_targets.get(key)
                if mapped is None:
                    continue
                if volume.get("type") != "bind":
                    raise UpgradeError(
                        f"legacy persistent mount is not a bind mount: {legacy_service_name}:{volume['target']}"
                    )
                source = pathlib.Path(str(volume["source"]))
                if not source.is_absolute():
                    raise UpgradeError("legacy rendered data mount is not absolute")
                try:
                    resolved_source = source.resolve(strict=True)
                except OSError as error:
                    raise UpgradeError("legacy persistent data source disappeared before transition") from error
                if (
                    source.is_symlink()
                    or not resolved_source.is_dir()
                    or resolved_source not in self.legacy_layout.data_sources
                ):
                    raise UpgradeError("legacy persistent data source changed before transition")
                target_service, target_path = mapped
                translated = self._portable_volume(volume, resolved_source)
                translated["target"] = target_path
                mounts = overlay_services.setdefault(target_service, {}).setdefault("volumes", [])
                mounts[:] = [item for item in mounts if item.get("target") != target_path]
                mounts.append(translated)
                found.add(key)
        missing = sorted(required - found)
        if missing:
            detail = ", ".join(f"{service}:{target}" for service, target in missing)
            raise UpgradeError(f"legacy layout lacks required persistent bind mounts: {detail}")
        return {
            "x-nano-legacy-transition": {
                "format": "nano-legacy-transition-overlay-v1",
                "override_semantics": semantics,
            },
            "services": overlay_services,
        }

    def _publish_control_entry(self, source: pathlib.Path, destination: pathlib.Path) -> None:
        if not source.exists():
            return
        if source.is_symlink():
            raise UpgradeError(f"authenticated control entry is symbolic: {source}")
        if source.is_dir():
            if destination.exists() and (destination.is_symlink() or not destination.is_dir()):
                raise UpgradeError(f"installed control path conflicts with a directory: {destination}")
            destination.mkdir(mode=0o700, parents=True, exist_ok=True)
            for child in sorted(source.iterdir(), key=lambda path: path.name):
                self._publish_control_entry(child, destination / child.name)
            return
        if destination.exists():
            if destination.is_symlink() or not destination.is_file():
                raise UpgradeError(f"installed control path conflicts with a file: {destination}")
            if sha256_path(source) == sha256_path(destination):
                return
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        temporary = destination.parent / f".{destination.name}.legacy-transition.tmp"
        if temporary.exists():
            if temporary.is_dir():
                shutil.rmtree(temporary)
            else:
                temporary.unlink()
        shutil.copy2(source, temporary)
        os.chmod(temporary, source.stat().st_mode & 0o777)
        os.replace(temporary, destination)

    def _retire_legacy_orphans(self, record: dict[str, Any]) -> None:
        if record.get("legacy_services_retired") is True:
            return
        source = json_object(record.get("source"), "legacy transition source")
        raw_files = source.get("compose_files")
        if raw_files not in (["docker-compose.yml"], ["docker-compose.yml", "docker-compose.override.yml"]):
            raise UpgradeError("legacy transition has an invalid source Compose set")
        arguments = [
            "docker", "compose", "--project-directory", str(self.install_dir),
            "--env-file", str(self.install_dir / ".env"),
        ]
        for name in raw_files:
            path = self.install_dir / name
            if path.is_symlink() or not path.is_file():
                raise UpgradeError("legacy source Compose file disappeared during transition")
            arguments.extend(("-f", str(path)))
        # These legacy-only application/monitoring services would otherwise
        # keep writing beside nano-api/nano-jobs/nano-search after canonical
        # Compose takes ownership of the project.  Same-name infrastructure,
        # Vector, migrator, and nginx are deliberately left for the normal
        # dependency-ordered rollout to recreate in place.
        retired = ["api", "jobs", "search", "web", "node-exporter", "prometheus"]
        for action in (["stop", *retired], ["rm", "-f", "-s", *retired]):
            result = self.runner.run([*arguments, *action], timeout=180, check=False)
            if result.returncode != 0:
                detail = [line.strip() for line in result.stderr.splitlines() if line.strip()]
                suffix = detail[-1][:300] if detail else "Docker Compose failed"
                raise UpgradeError(f"cannot retire legacy-only services: {suffix}")
        record["legacy_services_retired"] = True
        write_json_atomic(self.transition_record, record)

    @staticmethod
    def _image_repository(reference: str) -> str:
        without_digest = reference.split("@", 1)[0]
        tail = without_digest.rsplit("/", 1)[-1]
        return without_digest.rsplit(":", 1)[0] if ":" in tail else without_digest

    def _docker_architecture(self) -> str:
        raw = self.runner.run(
            ["docker", "info", "--format", "{{.Architecture}}"], timeout=30,
        ).stdout.strip()
        aliases = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}
        try:
            return aliases[raw]
        except KeyError as error:
            raise UpgradeError(f"unsupported Docker host architecture: {raw or 'missing'}") from error

    def _legacy_bridge_environment_digest(self) -> str:
        values = self.env_file.values()
        values.pop("IMAGE_TAG", None)
        encoded = json.dumps(values, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def _legacy_bridge_control_hashes(self) -> dict[str, str]:
        if self.legacy_layout is None:
            raise UpgradeError("legacy bridge control hashes require a qualified legacy layout")
        return {
            path.name: sha256_path(path)
            for path in self.legacy_layout.compose_files
        }

    def _render_legacy_image_tag(self, version: str) -> dict[str, Any]:
        if self.legacy_layout is None:
            raise UpgradeError("legacy bridge rendering requires a qualified legacy layout")
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".env.legacy-bridge.", dir=self.install_dir,
        )
        temporary = pathlib.Path(temporary_name)
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as output, self.env_file.path.open("rb") as source:
                shutil.copyfileobj(source, output)
                output.flush()
                os.fsync(output.fileno())
            EnvFile(temporary).replace("IMAGE_TAG", version)
            arguments = [
                "docker", "compose", "--project-directory", str(self.install_dir),
                "--env-file", str(temporary),
            ]
            for compose_file in self.legacy_layout.compose_files:
                arguments.extend(("-f", str(compose_file)))
            result = self.runner.run(
                [*arguments, "config", "--format", "json"], timeout=60,
            )
            try:
                return json_object(json.loads(result.stdout), "legacy bridge Compose render")
            except json.JSONDecodeError as error:
                raise UpgradeError("legacy bridge Compose render did not return JSON") from error
        finally:
            with contextlib.suppress(OSError):
                temporary.unlink()

    def _legacy_bridge_target_lock(
        self, architecture: str, images: dict[str, Any],
    ) -> pathlib.Path:
        if self.legacy_layout is None:
            raise UpgradeError("legacy bridge target lock requires a qualified legacy layout")
        suffix = "open" if self.legacy_layout.edition == "open" else f"enterprise-{architecture}"
        lock = self.nano_cli.parent.parent / "deploy/release/legacy" / f"v0.1.703-{suffix}.lock"
        try:
            nano_legacy_layout._regular_owned(lock, "legacy bridge target lock")
            version, edition, lock_arch, locked = nano_legacy_layout._parse_lock(lock)
        except nano_legacy_layout.LegacyLayoutError as error:
            raise UpgradeError("retained legacy bridge target lock is invalid") from error
        if not (
            version == nano_legacy_bridge.TARGET_VERSION
            and edition == self.legacy_layout.edition
            and lock_arch in {"multiarch", architecture}
        ):
            raise UpgradeError("retained legacy bridge target lock has the wrong identity")
        for service in nano_legacy_bridge.APP_SERVICES:
            image = images[service]
            if (
                locked[service].repository != self._image_repository(image.ref)
                or locked[service].digest != image.digest
            ):
                raise UpgradeError(
                    f"signed bridge image {service} differs from its retained target lock"
                )
        return lock

    def _claim_legacy_bridge(
        self, bundle: pathlib.Path, run_id: str, expected_bundle_sha256: str,
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        if self.legacy_layout is None:
            raise UpgradeError("legacy bridge requires the qualified legacy Compose layout")
        if self.legacy_layout.version not in {
            nano_legacy_bridge.SOURCE_VERSION, nano_legacy_bridge.TARGET_VERSION,
        }:
            raise UpgradeError("legacy bridge resolver selected an unsupported source release")
        manifest = verify_manifest(
            self.nano_cli, bundle, self.runner, self.env.get("NANO_IMAGE_PREFIX", ""),
        )
        architecture = self._docker_architecture()
        try:
            images = nano_legacy_bridge.validate_manifest(
                manifest, edition=self.legacy_layout.edition,
                architecture=architecture,
            )
        except nano_legacy_bridge.LegacyBridgeError as error:
            raise UpgradeError(str(error)) from error
        if self.legacy_layout.architecture not in {"multiarch", architecture}:
            raise UpgradeError("qualified legacy source lock does not match the Docker host architecture")
        source_model = self._render_legacy_image_tag(nano_legacy_bridge.SOURCE_VERSION)
        target_model = self._render_legacy_image_tag(nano_legacy_bridge.TARGET_VERSION)
        try:
            nano_legacy_bridge.validate_rendered_transition(
                source_model, target_model, images,
            )
        except nano_legacy_bridge.LegacyBridgeError as error:
            raise UpgradeError(str(error)) from error

        existing = read_json(self.bridge_record) if self.bridge_record.is_file() else {}
        source_lock_name = (
            str(existing.get("source_lock", ""))
            if existing else self.legacy_layout.lock_file.name
        )
        source_lock = self.nano_cli.parent.parent / "deploy/release/legacy" / source_lock_name
        try:
            nano_legacy_layout._regular_owned(source_lock, "legacy bridge source lock")
            source_version, source_edition, source_arch, _ = nano_legacy_layout._parse_lock(source_lock)
        except nano_legacy_layout.LegacyLayoutError as error:
            raise UpgradeError("retained legacy bridge source lock is invalid") from error
        if not (
            source_version == nano_legacy_bridge.SOURCE_VERSION
            and source_edition == self.legacy_layout.edition
            and source_arch in {"multiarch", architecture}
        ):
            raise UpgradeError("retained legacy bridge source lock has the wrong identity")
        target_lock = self._legacy_bridge_target_lock(architecture, images)
        stable = {
            "format": "nano-legacy-bridge-v1",
            "run_id": run_id,
            "bundle_sha256": expected_bundle_sha256,
            "source_version": nano_legacy_bridge.SOURCE_VERSION,
            "target_version": nano_legacy_bridge.TARGET_VERSION,
            "edition": self.legacy_layout.edition,
            "architecture": architecture,
            "project_name": self.legacy_layout.project_name,
            "compose_files": [path.name for path in self.legacy_layout.compose_files],
            "source_lock": source_lock.name,
            "target_lock": target_lock.name,
            "environment_without_image_tag_sha256": self._legacy_bridge_environment_digest(),
            "control_sha256": self._legacy_bridge_control_hashes(),
            "images": [images[name].safe_record() for name in nano_legacy_bridge.APP_SERVICES],
        }
        if existing:
            if existing.get("state") not in {"started", "image-tag-published", "complete"}:
                raise UpgradeError("legacy bridge intent has an invalid state")
            comparable = {key: value for key, value in existing.items() if key not in {"state", "source"}}
            if comparable != stable:
                raise UpgradeError("legacy bridge intent does not match this signed upgrade")
            record = existing
        else:
            if self.legacy_layout.version != nano_legacy_bridge.SOURCE_VERSION:
                raise UpgradeError("target legacy images exist without a durable bridge intent")
            record = {
                **stable,
                "state": "started",
                "source": self.legacy_layout.safe_record(),
            }
            write_json_atomic(self.bridge_record, record)
        self._legacy_bridge_rollout = True
        return manifest, images, record

    def _bridge_images_from_record(self, record: dict[str, Any]) -> dict[str, Any]:
        manifest = {
            "version": record.get("target_version"),
            "edition": record.get("edition"),
            "architecture": record.get("architecture"),
            "requires": {"mandatory_backup": True},
            "images": record.get("images"),
        }
        try:
            return nano_legacy_bridge.validate_manifest(
                manifest,
                edition=str(record.get("edition", "")),
                architecture=str(record.get("architecture", "")),
            )
        except nano_legacy_bridge.LegacyBridgeError as error:
            raise UpgradeError("legacy bridge audit record is invalid") from error

    def _verify_loaded_bridge_images(self, images: dict[str, Any]) -> None:
        for service in nano_legacy_bridge.APP_SERVICES:
            image = images[service]
            result = self.runner.run([
                "docker", "image", "inspect", "--format",
                "{{.Id}}", image.ref,
            ], timeout=30)
            # The classic Docker image store exposes the archive's signed
            # config digest as .Id.  The containerd image store exposes the
            # signed registry/platform manifest digest for the same loaded
            # archive.  nano_bundle.load_bundle already binds both identities
            # to the SHA-verified archive before it publishes this tag.
            if result.stdout.strip() not in {image.platform_digest, image.digest}:
                raise UpgradeError(
                    f"loaded bridge image {service} does not match its signed platform identity"
                )

    def _publish_legacy_bridge(
        self, images: dict[str, Any], record: dict[str, Any],
    ) -> dict[str, Any]:
        self._verify_loaded_bridge_images(images)
        values = self.env_file.values()
        if values.get("NANO_VERSION") or values.get("NANO_EDITION"):
            raise UpgradeError("legacy bridge refuses canonical identity fields")
        if values.get("IMAGE_TAG") not in {
            nano_legacy_bridge.SOURCE_VERSION, nano_legacy_bridge.TARGET_VERSION,
        }:
            raise UpgradeError("legacy bridge environment has an unexpected IMAGE_TAG")
        if values.get("IMAGE_TAG") != nano_legacy_bridge.TARGET_VERSION:
            self.env_file.replace("IMAGE_TAG", nano_legacy_bridge.TARGET_VERSION)
        if self._legacy_bridge_environment_digest() != record.get(
            "environment_without_image_tag_sha256"
        ):
            raise UpgradeError("legacy bridge changed environment fields other than IMAGE_TAG")
        if self._legacy_bridge_control_hashes() != record.get("control_sha256"):
            raise UpgradeError("legacy bridge changed the legacy Compose control files")
        record["state"] = "image-tag-published"
        write_json_atomic(self.bridge_record, record)
        self.env = self.env_file.values()
        self.version = nano_legacy_bridge.TARGET_VERSION
        self._legacy_bridge_rollout = True
        return record

    def _canonicalize_legacy_layout(
        self, target: str, run_id: str, expected_bundle_sha256: str,
    ) -> dict[str, Any]:
        if self.legacy_layout is None:
            record = read_json(self.transition_record)
            if (
                record.get("format") == "nano-legacy-transition-v1"
                and record.get("run_id") == run_id
                and record.get("bundle_sha256") == expected_bundle_sha256
            ):
                if record.get("state") in {"started", "canonical-published"}:
                    if self.version != target:
                        raise UpgradeError("legacy transition target environment was not atomically published")
                    self.compose(["config", "--quiet"], timeout=60)
                    record["state"] = "canonical-published"
                    write_json_atomic(self.transition_record, record)
                    self._retire_legacy_orphans(record)
                    record["state"] = "complete"
                    write_json_atomic(self.transition_record, record)
                elif record.get("state") != "complete":
                    raise UpgradeError("legacy transition has an invalid journal state")
                staged_environment = (
                    self.install_dir / ".nano-v2-control" / expected_bundle_sha256 / ".env.transition"
                )
                if staged_environment.exists():
                    if staged_environment.is_symlink() or not staged_environment.is_file():
                        raise UpgradeError("legacy transition staged environment is unsafe")
                    staged_environment.unlink()
                self._legacy_transition_rollout = True
                return record
            raise UpgradeError("legacy transition intent is missing while resuming canonical prepare")
        control_root = self.nano_cli.parent.parent
        if (
            control_root == self.install_dir
            or control_root in self.install_dir.parents
            or self.install_dir in control_root.parents
        ):
            raise UpgradeError(
                "authenticated v2 control package must be extracted outside the legacy install tree"
            )
        marker = control_root / ".nano-edition"
        if marker.is_symlink() or not marker.is_file() or marker.read_text(encoding="utf-8").strip() != "enterprise":
            raise UpgradeError("authenticated control package is not the enterprise edition")
        bundle_marker = control_root / ".nano-bundle"
        if bundle_marker.is_symlink() or not bundle_marker.is_file():
            raise UpgradeError("authenticated control package marker is missing")
        prefix = self._canonical_image_prefix(control_root, target)
        semantics = self._legacy_override_semantics()
        record: dict[str, Any] = {
            "format": "nano-legacy-transition-v1",
            "state": "started",
            "run_id": run_id,
            "bundle_sha256": expected_bundle_sha256,
            "source": self.legacy_layout.safe_record(),
            "target_version": target,
            "overlay": "docker-compose.legacy-preserved.yml",
            "override_semantics": semantics,
        }
        if self.transition_record.exists():
            existing = read_json(self.transition_record)
            comparable = json.loads(json.dumps(existing))
            candidate = json.loads(json.dumps(record))
            for value in (comparable, candidate):
                value["state"] = "started"
                source = value.get("source")
                if isinstance(source, dict):
                    archives = source.get("physical_archives")
                    if isinstance(archives, list):
                        source["physical_archives"] = [
                            item.get("path") if isinstance(item, dict) else None
                            for item in archives
                        ]
            if comparable != candidate:
                raise UpgradeError("legacy transition intent does not match this upgrade")
            record = existing
        else:
            write_json_atomic(self.transition_record, record)

        control_dir = self.install_dir / ".nano-v2-control" / expected_bundle_sha256
        self._copy_authenticated_control(
            control_root, control_dir, run_id, expected_bundle_sha256,
        )
        generated = control_dir / "scripts/lib/generated-secrets.sh"
        if not generated.is_file():
            raise UpgradeError("authenticated control package lacks generated-secret backfill")
        transition_env = control_dir / ".env.transition"
        if not transition_env.exists():
            shutil.copy2(self.install_dir / ".env", transition_env)
            os.chmod(transition_env, 0o600)
        self.runner.run([
            "bash", "-c",
            'set -euo pipefail; source "$1"; nano_backfill_generated_secrets "$2" generate',
            "nano-legacy-transition", str(generated), str(transition_env),
        ], timeout=120)
        transition_env_file = EnvFile(transition_env)
        transition_env_file.replace_many({
            "NANO_VERSION": target,
            "NANO_EDITION": "enterprise",
            "NANO_IMAGE_PREFIX": prefix,
            "NANO_SCHEMA_PROFILE": self.legacy_layout.schema_profile,
            "COMPOSE_PROJECT_NAME": self.legacy_layout.project_name,
            "NANO_COMPOSE_OVERLAYS": "docker-compose.legacy-preserved.yml",
        })
        overlay = self._build_legacy_transition_overlay(
            control_dir, transition_env, semantics,
        )
        write_json_atomic(
            self.install_dir / "docker-compose.legacy-preserved.yml", overlay,
        )

        for name in (
            "scripts", "deploy", "migrations", "migrations/postgres-enterprise",
            "clickhouse", "clickhouse-enterprise", "config",
        ):
            source = control_dir / name
            destination = self.install_dir / name
            destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._publish_control_entry(source, destination)
        # Publish the full signed control tree, not just files referenced by
        # Compose.  A resume starts a fresh LocalOps instance and its preflight
        # validates enrichment listeners from install_dir/config before any
        # rollout can continue.
        for name in (".nano-bundle", ".nano-edition", "images.enterprise.lock"):
            self._publish_control_entry(control_dir / name, self.install_dir / name)
        self._publish_control_entry(
            control_dir / "docker-compose.opensource.yml",
            self.install_dir / "docker-compose.opensource.yml",
        )
        canonical = [
            "docker", "compose", "--project-directory", str(self.install_dir),
            "--env-file", str(self.install_dir / ".env"),
            "-f", str(self.install_dir / "docker-compose.opensource.yml"),
            "-f", str(self.install_dir / "docker-compose.legacy-preserved.yml"),
        ]
        canonical_validation = list(canonical)
        canonical_validation[canonical_validation.index(str(self.install_dir / ".env"))] = str(transition_env)
        self.runner.run([*canonical_validation, "config", "--quiet"], timeout=60)
        descriptor, environment_tmp = tempfile.mkstemp(
            prefix=".env.legacy-transition.", dir=self.install_dir,
        )
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as output, transition_env.open("rb") as source:
                shutil.copyfileobj(source, output)
                output.flush()
                os.fsync(output.fileno())
            os.replace(environment_tmp, self.install_dir / ".env")
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(descriptor)
            with contextlib.suppress(OSError):
                os.unlink(environment_tmp)
            raise
        self.runner.run([*canonical, "config", "--quiet"], timeout=60)
        record["state"] = "canonical-published"
        write_json_atomic(self.transition_record, record)
        self._retire_legacy_orphans(record)
        restored_marker = self.install_dir / ".nano-legacy-layout-restored"
        if restored_marker.exists():
            restored_marker.unlink()
        record["state"] = "complete"
        write_json_atomic(self.transition_record, record)
        transition_env.unlink()
        self.env = self.env_file.values()
        self.edition = "enterprise"
        self.version = target
        self.schema_profile = self.env.get("NANO_SCHEMA_PROFILE", "udm")
        self.legacy_layout = None
        self._legacy_transition_rollout = True
        self.compose_args = canonical
        return record

    def prepare(
        self, bundle: pathlib.Path, source: str, target: str, run_id: str,
        expected_bundle_sha256: str,
    ) -> dict[str, Any]:
        if sha256_path(bundle) != expected_bundle_sha256:
            raise UpgradeError("bundle digest changed after coordinator verification")
        legacy_bridge = nano_legacy_bridge.is_legacy_bridge(source, target)
        bridge_images: dict[str, Any] = {}
        bridge_record: dict[str, Any] = {}
        if legacy_bridge:
            # Manifest identity and host architecture are checked before even
            # the retained-image tags are created. A wrong-architecture bridge
            # therefore cannot load, tag, or select an image on this host.
            _, bridge_images, bridge_record = self._claim_legacy_bridge(
                bundle, run_id, expected_bundle_sha256,
            )
        current = getattr(self, "version", None)
        if current is None:
            current = canonical_version(self.env_file.values().get("NANO_VERSION", ""))
        if current not in {source, target}:
            raise UpgradeError(
                f"cannot resume prepare on {self.host_name}: installed {current}, "
                f"expected source {source} or target {target}"
            )
        containers = self.compose(["ps", "-q"], timeout=60).stdout.split()
        if not containers:
            raise UpgradeError("cannot retain previous images because this role has no running containers")
        retained_file = self.install_dir / "upgrade-journal" / f"{run_id}-{self.host_name}-images.json"
        if retained_file.exists():
            retained_value = read_json(retained_file)
            retained_raw = retained_value.get("images")
            if (
                retained_value.get("run_id") != run_id
                or retained_value.get("host") != self.host_name
                or retained_value.get("source_version") != source
                or retained_value.get("target_version") != target
                or retained_value.get("bundle_sha256") != expected_bundle_sha256
                or not isinstance(retained_raw, list)
            ):
                raise UpgradeError("retained-image prepare intent does not match this upgrade")
            retained = [json_object(item, "retained image") for item in retained_raw]
            for item in retained:
                tag = str(item.get("retained_tag", ""))
                expected_id = str(item.get("id", ""))
                if not tag.startswith(f"nano-upgrade-retained:{run_id}-{self.host_name}-"):
                    raise UpgradeError("retained-image prepare intent contains an invalid tag")
                result = self.runner.run(
                    ["docker", "image", "inspect", "--format", "{{.Id}}", tag], timeout=30,
                )
                if result.stdout.strip() != expected_id or not expected_id.startswith("sha256:"):
                    raise UpgradeError("retained-image prepare intent no longer resolves to its image")
        else:
            if current == target:
                raise UpgradeError(
                    "target version is present without the retained-image prepare intent"
                )
            retained = []
            seen: set[str] = set()
            for container in containers:
                result = self.runner.run(
                    ["docker", "inspect", "--format", "{{.Image}}\t{{.Config.Image}}", container],
                    timeout=30,
                )
                fields = result.stdout.strip().split("\t", 1)
                if len(fields) != 2:
                    raise UpgradeError("cannot identify an active image before upgrade")
                image_id, image = fields
                if not image_id.startswith("sha256:"):
                    raise UpgradeError("cannot identify an active image before upgrade")
                if image_id in seen:
                    continue
                seen.add(image_id)
                tag = f"nano-upgrade-retained:{run_id}-{self.host_name}-{len(retained)}"
                # Deterministic tags make a SIGKILL after this mutation safe:
                # rerunning prepare overwrites the same tag with the same ID.
                self.runner.run(["docker", "image", "tag", image_id, tag], timeout=30)
                retained.append({"image": image, "id": image_id, "retained_tag": tag})
            write_json_atomic(retained_file, {
                "run_id": run_id,
                "host": self.host_name,
                "source_version": source,
                "target_version": target,
                "bundle_sha256": expected_bundle_sha256,
                "images": retained,
            })
        # Bundle load and atomic env replacement are both deliberately
        # idempotent. The coordinator journals step_started before invoking
        # this worker, and resume accepts source or target only for that
        # journaled prepare intent.
        load_environment = os.environ.copy()
        # Keep bundle-load scratch on the exact filesystem measured by
        # preflight. The loader streams one image archive at a time and removes
        # it on completion; it must not silently fall back to the SSH user's
        # home directory on remote workers.
        load_environment["NANO_BUNDLE_TMPDIR"] = str(
            self.install_dir / ".nano-bundle-scratch"
        )
        # NAN-5487: an image bundle's first-party images are retagged to this
        # install's NANO_IMAGE_PREFIX. The legacy bridge selects its own names,
        # and so does the legacy transition (NANO_IMAGE_PREFIX from the bundle's
        # own enterprise lock), as preflight's bundle-image-names check assumes.
        if is_compose_package(bundle) and not legacy_bridge:
            # NAN-5509: the preflight's one-hour credential may have expired
            # during the backup; refresh it (or keep a login that still works).
            # Best effort: when it cannot, the pull below names the real error.
            try:
                self._registry_login_with_license(self._private_lock_refs(), even_if_local=True)
            except UpgradeError as error:
                eprint(f"warning: {error}; pulling with this host's current docker login")
        try:
            loaded = self._bundle_load(bundle, load_environment, retag=not (
                legacy_bridge or getattr(self, "legacy_layout", None) is not None
                or getattr(self, "transition_record", self.install_dir / ".nano-legacy-transition.json").is_file()
            ))
        finally:
            # The last pull of the upgrade: drop a login the license helper made.
            self._registry_forget_ours()
        if loaded.returncode != 0:
            # `nano bundle` prints one safe reason line (no credentials).
            reason = (loaded.stderr or "").strip().splitlines()
            action = "pull the release images" if is_compose_package(bundle) else "load the bundle images"
            raise UpgradeError(
                f"could not {action} on {self.host_name}: "
                f"{reason[-1] if reason else f'exit {loaded.returncode}'}"
            )
        if legacy_bridge:
            bridge_record = self._publish_legacy_bridge(
                bridge_images, bridge_record,
            )
            return {
                "retained_images": str(retained_file), "count": len(retained),
                "legacy_bridge": bridge_record,
            }
        transition: dict[str, Any] | None = None
        transition_record = getattr(
            self, "transition_record", self.install_dir / ".nano-legacy-transition.json",
        )
        if getattr(self, "legacy_layout", None) is not None or transition_record.is_file():
            transition = self._canonicalize_legacy_layout(
                target, run_id, expected_bundle_sha256,
            )
            current = self.version
        pruned_control_pins = self._prune_legacy_control_pins()
        # NAN-5013: single-node only (preflight refuses a public token on a
        # role-split host, whose cluster must share one generated value).
        rotated_install_token = False
        pinned_delivery_mode = False
        filled_sizing_keys: list[str] = []
        bumped_api_mem_limit: dict[str, str] | None = None
        inplace_nanostore_overlay: dict[str, Any] | None = None
        nanostore_nofile_limit: dict[str, Any] | None = None
        agentlane_gate: dict[str, Any] | None = None
        if getattr(self, "role_env", None):
            pinned_delivery_mode = pin_compatible_delivery_mode(self.env_file)
            if pinned_delivery_mode:
                self.env["NANO_VECTOR_CONFIG_DELIVERY_STRICT"] = "false"
                eprint(
                    "note: pinned NANO_VECTOR_CONFIG_DELIVERY_STRICT=false in .env (this "
                    "cluster predates strict Vector config delivery). Once every ingest "
                    "host's .env has NANO_VECTOR_CONFIG_DELIVERY_TOKEN, set it to true on "
                    "the app host and restart nano-api; v2.1 enforces it regardless."
                )
        else:
            # NAN-5470: single node only; preflight refuses a role-split host
            # without them (one cluster-wide value, generated on the app host).
            # The coordinator generated any missing password before preflight
            # (backfill_single_node_env); this is a no-op unless prepare runs
            # without it. Skip ClickHouse workload identities & Vector sizing
            # on pure nano/spool hosts.
            if getattr(self, "storage_engine", "clickhouse") != "nanostore":
                for key in backfill_workload_identity_passwords(self.env_file):
                    self.env[key] = self.env_file.values()[key]
                    eprint(f"note: generated {key} in .env (v2.0.28 ClickHouse workload identity).")
                eprint(f"ClickHouse workload identities: {self._render_workload_users(self.env.get('NANO_COMPOSE_SUBNET', ''))}")
            # Refresh the copied in-place nano/spool overlay from the newly extracted bundle
            # before compose rollout so updated service limits and env reach already-cut-over hosts.
            inplace_nanostore_overlay = self._refresh_inplace_nanostore_overlay()
            # NAN-6455: dynamically detect/clamp NANO_NOFILE_LIMIT for nano/spool
            # after bundle images are loaded so bare-metal hosts keep 1048576 and
            # unprivileged LXCs/low-cap hosts clamp cleanly before rollout.
            nanostore_nofile_limit = (
                ensure_nanostore_nofile_limit(self)
                if getattr(self, "storage_engine", "clickhouse") == "nanostore"
                else None
            )
            # NAN-5880: before the ClickHouse rollout, which recreates
            # ClickHouse into the clickhouse-netns anchor and starts the gate.
            agentlane_gate = self._prepare_agentlane_gate()
            # NAN-6292: ensure legacy below-floor NANO_API_MEM_LIMIT values are
            # raised before rollout (covers both ClickHouse and in-place
            # nano/spool single-node hosts; preserves values >= floor).
            bumped_api_mem_limit = self._best_effort_ensure_api_mem_floor()
            # NAN-5669: after the bundle load (the sizer's disk probe runs the
            # release's pinned Vector image), before the ClickHouse rollout.
            if getattr(self, "storage_engine", "clickhouse") != "nanostore":
                filled_sizing_keys = self.fill_missing_sizing_keys(ensure_api_floor=False)
            rotated_install_token = rotate_public_install_token(self.env_file)
            if rotated_install_token:
                self.env["VECTOR_AUTH_TOKEN"] = self.env_file.values()["VECTOR_AUTH_TOKEN"]
                eprint(
                    "warning: VECTOR_AUTH_TOKEN was a publicly known default, which nano now "
                    "refuses; replaced it with a generated value in .env. Senders using named "
                    "ingest tokens keep working; senders still sending the public token get "
                    "HTTP 401 and need a named token (Ingestion > Ingest tokens)."
                )
        # NAN-5271: pin the profile an older ClickHouse install already runs before the
        # new release's OCSF default can apply to it (never pins UDM on nano/spool).
        pinned_schema_profile = pin_legacy_schema_profile(self.env_file)
        if pinned_schema_profile:
            self.env["NANO_SCHEMA_PROFILE"] = "udm"
            self.schema_profile = "udm"
            eprint(
                "note: pinned NANO_SCHEMA_PROFILE=udm in .env (this install predates the "
                "schema choice and holds UDM data). Copy the updated .env to every host."
            )
        if current != target:
            self.env_file.replace("NANO_VERSION", target)
        verified = canonical_version(self.env_file.values().get("NANO_VERSION", ""))
        if verified != target:
            raise UpgradeError("prepare did not persist the verified target version")
        self.env["NANO_VERSION"] = target
        self.version = target
        return {
            "retained_images": str(retained_file), "count": len(retained),
            "legacy_transition": transition,
            "rotated_public_install_token": rotated_install_token,
            "pinned_compatible_delivery_mode": pinned_delivery_mode,
            "pinned_schema_profile": pinned_schema_profile,
            "pruned_control_pins": pruned_control_pins,
            "filled_sizing_keys": filled_sizing_keys,
            "bumped_api_mem_limit": bumped_api_mem_limit,
            "inplace_nanostore_overlay": inplace_nanostore_overlay,
            "nanostore_nofile_limit": nanostore_nofile_limit,
            "agentlane_gate": agentlane_gate,
        }

    def _refresh_inplace_nanostore_overlay(self) -> dict[str, Any]:
        """Refresh the install-root copy of docker-compose.inplace-nanostore.yml
        from the newly extracted release bundle when active in NANO_COMPOSE_OVERLAYS."""
        overlay_name = "docker-compose.inplace-nanostore.yml"
        overlays = self.env.get("NANO_COMPOSE_OVERLAYS", "").split()
        if overlay_name not in overlays:
            return {"action": "skipped (not active)"}
        src = self.install_dir / "deploy/compose" / overlay_name
        dst = self.install_dir / overlay_name
        if src.is_symlink() or not src.is_file():
            return {"action": "skipped (bundle overlay missing)"}
        if dst.is_symlink():
            raise UpgradeError(f"{overlay_name} must not be a symbolic link")
        src_bytes = src.read_bytes()
        if dst.is_file() and dst.read_bytes() == src_bytes:
            return {"action": "unchanged"}
        if getattr(self, "dry_run", False):
            return {"action": f"would refresh {overlay_name} from bundle (dry run)"}
        if dst.is_file():
            prev = self.install_dir / f"{overlay_name}.previous"
            if not prev.is_symlink():
                shutil.copy2(dst, prev)
        tmp = self.install_dir / f".{overlay_name}.upgrade.tmp.{os.getpid()}"
        try:
            with open(tmp, "wb") as handle:
                handle.write(src_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp, 0o644)
            os.replace(tmp, dst)
        finally:
            if tmp.exists():
                tmp.unlink(missing_ok=True)
        self.compose_args = self._compose_args()
        return {"action": "refreshed", "overlay": overlay_name}

    def _prepare_agentlane_gate(self) -> dict[str, Any]:
        """NAN-5880: wire the Agent Lane gate into an ENTERPRISE single host,
        as install.sh does: drop the v2.0.35 listener overlay, copy and record
        the gate overlay (and the imported-certificate one while the old host
        setup is there), generate NANO_AGENTLANE_GATE_TOKEN once, and record
        the gate's internal networks (D1). Nothing here turns Agent Lane on:
        the gate stays closed until Settings > Agent Lane says otherwise."""
        if getattr(self, "role_env", None) or getattr(self, "legacy_layout", None) is not None:
            return {"action": "skipped (role-split hosts are wired by render-inventory.py)"}
        overlays = self.env.get("NANO_COMPOSE_OVERLAYS", "").split()
        storage_engine = self.env.get("NANO_STORAGE_ENGINE", "").strip().lower()
        if storage_engine in ("nanostore", "spool") or "docker-compose.inplace-nanostore.yml" in overlays:
            # In-place nanostore cutover omits ClickHouse-only overlays (agentlane-gate
            # joins service:clickhouse-netns, which is gated behind the clickhouse-engine
            # profile) and saves them in NANO_CUTOVER_SAVED_CH_OVERLAYS for rollback.
            return {"action": "skipped (nanostore engine uses native Agent Lane without clickhouse-netns gate)"}
        if self.env.get("NANO_EDITION") != "enterprise":
            kept = [item for item in overlays if item != AGENTLANE_OLD_OVERLAY and item not in AGENTLANE_GATE_OVERLAYS]
            if kept != overlays and not getattr(self, "dry_run", False):
                self.env_file.replace("NANO_COMPOSE_OVERLAYS", " ".join(kept))
                self.env = self.env_file.values()
                self.compose_args = self._compose_args()
            return {"action": "skipped (open edition)"}
        script = self.install_dir / "deploy/compose/agentlane.py"
        if not script.is_file():
            raise UpgradeError(
                "this enterprise bundle has no deploy/compose/agentlane.py (the Agent Lane gate); "
                "extract the full enterprise bundle and rerun the upgrade with --resume"
            )
        if getattr(self, "dry_run", False):
            return {"action": "would wire the Agent Lane gate (dry run, nothing written)"}
        updates: dict[str, str] = {}
        if len(self.env_file.values().get("NANO_AGENTLANE_GATE_TOKEN", "")) < 32:
            # Generated here, never printed; .env keeps its mode.
            updates["NANO_AGENTLANE_GATE_TOKEN"] = secrets.token_hex(32)
        result = self.runner.run(
            ["python3", "-I", str(script), "prepare-single",
             "--install-dir", str(self.install_dir),
             "--env-file", str(self.install_dir / ".env"),
             "--networks-xml", str(self.install_dir / ".nano-generated/clickhouse/networks.xml")],
            timeout=60, check=False,
        )
        if result.returncode != 0:
            raise UpgradeError(
                f"could not wire the Agent Lane gate: {self._safe_service_failure(result)}. "
                "Nothing was restarted; fix it and rerun the upgrade with --resume."
            )
        try:
            summary = json.loads(result.stdout or "{}")
        except json.JSONDecodeError as error:
            raise UpgradeError(f"could not read the Agent Lane gate summary: {error}") from error
        wanted = [item for item in overlays if item not in summary.get("overlays_remove", [])]
        for item in summary.get("overlays_add", []):
            if item not in wanted:
                wanted.append(item)
        if wanted != overlays:
            updates["NANO_COMPOSE_OVERLAYS"] = " ".join(wanted)
        for key, value in (summary.get("env") or {}).items():
            if self.env.get(key) != value:
                updates[key] = value
        if updates:
            self.env_file.replace_many(updates)
            self.env = self.env_file.values()
            self.compose_args = self._compose_args()
        for line in summary.get("notices", []):
            eprint(f"note: {line}")
        return {
            "action": "wired",
            "overlays": [item for item in wanted if item in AGENTLANE_GATE_OVERLAYS],
            "port": summary.get("port"),
            "changed_keys": sorted(key for key in updates if key != "NANO_AGENTLANE_GATE_TOKEN")
            + (["NANO_AGENTLANE_GATE_TOKEN (generated)"] if "NANO_AGENTLANE_GATE_TOKEN" in updates else []),
        }

    def _agentlane_gate_detached(self) -> bool:
        """NAN-5880: the running single-host gate is not in the CURRENT
        clickhouse-netns namespace (the anchor was recreated): only a gate
        recreate rejoins it (spike F). Best effort: False when unknown."""
        try:
            anchor = self.compose(["ps", "-q", "clickhouse-netns"], timeout=30).stdout.split()
            gates = self.compose(["ps", "-q", "agentlane-gate"], timeout=30).stdout.split()
            if len(anchor) != 1 or not gates:
                return False
            for container in gates:
                mode = self.runner.run(
                    ["docker", "inspect", "--format", "{{.HostConfig.NetworkMode}}", container],
                    timeout=30, check=False,
                ).stdout.strip()
                if not mode.startswith("container:"):
                    continue
                target = mode.split(":", 1)[1]
                if not (target.startswith(anchor[0]) or anchor[0].startswith(target)):
                    return True
            return False
        except Exception:  # noqa: BLE001 - a probe; never fails the rollout
            return False

    def _up_agentlane_gate(self, timeout: int) -> list[str]:
        """NAN-5880: (re)start the Agent Lane gate after ClickHouse. Single
        host: it shares the clickhouse-netns namespace, so a gate left in a
        retired anchor is recreated. Role split: host networking; the replica
        count from the render says whether this host runs one."""
        started: list[str] = []
        for service in ("agentlane-gate-tls", "agentlane-gate"):
            if not self._service_expected(service):
                continue
            recreate = self._recreate_args([service])
            if not recreate and service == "agentlane-gate" and self._agentlane_gate_detached():
                recreate = ["--force-recreate"]
            self.compose(
                ["up", "-d", "--no-deps", "--pull", "never", *recreate, service],
                timeout=timeout,
            )
            started.append(service)
        return started

    def _prune_legacy_control_pins(self) -> list[str]:
        """NAN-5397: a settled legacy transition's overlay pins every canonical
        config bind to .nano-v2-control/<sha>/, so later upgrades never reach
        those services (and an old pinned nginx.conf file mount blocks the
        directory-mounted nginx). Drop the pins; the base file's mounts apply.
        Not on the run that performs the transition (its rollout uses them)."""
        if getattr(self, "role_env", None) or getattr(self, "_legacy_transition_rollout", False):
            return []
        overlay = "docker-compose.legacy-preserved.yml"
        if overlay not in self.env.get("NANO_COMPOSE_OVERLAYS", "").split():
            return []
        dropped = compose_stale_mounts.prune_control_pins(self.install_dir, self.install_dir / overlay)
        for entry in dropped:
            eprint(f"note: {overlay}: dropped the pinned config mount {entry}")
        return dropped

    def _up_existing(
        self, services: Iterable[str], timeout: int, *, exact: bool = False,
    ) -> list[str]:
        selected = list(dict.fromkeys(services)) if exact else [
            service for service in services if self._service_expected(service)
        ]
        if selected:
            self.compose(
                ["up", "-d", "--no-deps", "--pull", "never", *self._recreate_args(selected), *selected],
                timeout=timeout,
            )
        return selected

    def _stop_exact(self, services: Iterable[str], timeout: int) -> list[str]:
        selected = list(dict.fromkeys(services))
        if selected:
            stop_timeout = min(timeout, 60)
            if "nano-jobs" in selected:
                # NAN-6046: never shorter than the jobs drain.
                stop_timeout = max(stop_timeout, JOBS_STOP_TIMEOUT_SECONDS)
            self.compose(["stop", "--timeout", str(stop_timeout), *selected],
                         timeout=max(timeout, stop_timeout + 60))
        return selected

    def _start_exact(self, services: Iterable[str], timeout: int) -> list[str]:
        selected = list(dict.fromkeys(services))
        if selected:
            # A backup fence must resume the exact containers it stopped. An
            # `up` here can recreate them when Compose notices unrelated
            # configuration drift, widening the writer outage and changing
            # runtime state during an otherwise read-only snapshot operation.
            self.compose(["start", *selected], timeout=timeout)
        return selected

    def _drain_vector(self, timeout: int) -> None:
        """Wait until Vector's buffers are empty before Vector is stopped.

        NAN-5488: under live ingest the buffers are never exactly empty, so
        new events must stop first. A role-split ingest host closes its
        ingest-edge before this drain (_close_ingest_edge), so the gate stays
        exactly 0. A single node has no edge in front of Vector (senders post
        to its published ports), so there the drain also completes once every
        event buffered when it started has been sent on: the events received
        since stay in Vector's disk buffer, which survives the restart, and
        the replacement Vector delivers them.
        """
        if not self._service_exists("vector"):
            return
        # A role-split ingest host's push senders are stopped at its closed
        # edge; its other sources (Kafka, S3/SQS, Pub/Sub, Event Hubs, syslog
        # listeners...) are not. The drain-through gate below loses nothing
        # for them: every event already in a disk buffer survives the restart
        # (an exact-zero gate never inspects the transforms either), and a
        # source with acknowledgements enabled (CrowdStrike FDR, Event Hubs)
        # commits its position only once the event is in that buffer.
        direct_senders = not self._service_exists("ingest-edge")
        self._pull_source_types = None
        # NAN-5566: a disk buffer's count falls when the sink READS an event,
        # so the ClickHouse sinks' events taken but not yet sent (or
        # discarded) count too: zero means no batch is in flight either.
        metrics_command = VECTOR_METRICS_FETCH + r"""
printf '%s\n' "$metrics" | awk '$0 !~ /^#/ {
  value = (NF >= 3 ? $(NF-1) : $NF)
  if (($1 ~ /(^|_)vector_buffer_events(\{|$)/ ||
       $1 ~ /(^|_)vector_buffer_size_events(\{|$)/) &&
      $0 !~ /component_id="prometheus_metrics"/) { s += value; count += 1 }
  if (/component_kind="sink"/ && /component_type="clickhouse"/) {
    if ($1 ~ /(^|_)component_received_events_total\{/) taken += value
    if ($1 ~ /(^|_)component_sent_events_total\{/ || $1 ~ /(^|_)component_discarded_events_total\{/) settled += value
  }
} END {if (count == 0) {print "MISSING"; exit 3} print s + (taken > settled ? taken - settled : 0)}'
"""
        deadline = time.monotonic() + timeout
        # NAN-5566: with ingest closed at a single node's nginx, wait for the
        # exact zero (every accepted event delivered, in-flight batches too)
        # before settling for the drain-through gate (direct-port senders).
        through_after = time.monotonic() + (
            min(120 if getattr(self, "_single_vector_ungated", False) else 60, timeout)
            if getattr(self, "_single_ingest_closed", False) else 0
        )
        baseline: dict[str, float] | None = None
        while time.monotonic() < deadline:
            result = self.compose(
                ["exec", "-T", "vector", "sh", "-ec", metrics_command],
                timeout=20,
                check=False,
            )
            if result.returncode == 0 and result.stdout.strip() in {"0", "0.0"}:
                return
            if result.returncode == 0 and time.monotonic() >= through_after and (
                direct_senders or self._vector_pull_sources()
            ):
                counters = self._vector_buffer_counters()
                if counters is not None:
                    received, sent = counters
                    if baseline is None:
                        baseline = received
                    elif baseline and all(
                        sent.get(key, 0.0) >= value for key, value in baseline.items()
                    ):
                        what = (
                            "senders that post to it directly" if direct_senders
                            else "its pull sources (" + ", ".join(sorted(self._vector_pull_sources())) + ")"
                        )
                        eprint(
                            f"Vector is still receiving from {what}; every event buffered when "
                            "the drain started has been sent on. Events received since stay in "
                            "Vector's disk buffer across the restart and are delivered by the "
                            "new Vector."
                        )
                        return
            time.sleep(2)
        raise UpgradeError(f"Vector buffers did not drain within {timeout}s")

    def _vector_pipeline_identities(self) -> tuple[str, str] | None:
        """NAN-5564: (running, target) NANO_PIPELINE_IDENTITY of this host's
        Vector; None when there is no single running Vector or no target."""
        # `ps` lists running containers only.
        ids = str(self.compose(["ps", "-q", "vector"], timeout=30, check=False).stdout or "").split()
        if len(ids) != 1:
            return None
        rendered = self.compose(["config", "--format", "json"], timeout=60, check=False)
        try:
            services = json.loads(rendered.stdout).get("services") or {}
            environment = (services.get("vector") or {}).get("environment") or {}
        except (ValueError, AttributeError):
            return None
        target = str(environment.get("NANO_PIPELINE_IDENTITY") or "") if isinstance(environment, dict) else ""
        if not target:
            return None
        inspected = self.runner.run(
            ["docker", "inspect", "--format", "{{range .Config.Env}}{{println .}}{{end}}", ids[0]],
            timeout=30, check=False,
        )
        running = ""
        for line in str(inspected.stdout or "").splitlines():
            if line.startswith("NANO_PIPELINE_IDENTITY="):
                running = line.split("=", 1)[1]
                break
        return running, target

    def _restart_vector_for_pipeline_change(self, timeout: int) -> bool:
        """NAN-5564: a single host's Vector must not run while the new api
        renders a different pipeline (release / ack durability / fan-in slots).

        The app role rolls before the ingest role, so the old Vector used to
        keep serving while the new api rendered its config, and hot-reloaded
        onto it. A change to a sink's disk buffer (every 0.1.x upgrade) makes
        that reload fail and Vector exit with events in flight. Instead, drain
        it and recreate it now: the new container's entrypoint does not start
        Vector (its ports refuse connections, so nothing is acknowledged and
        senders retry) until the new api has rendered the config for its
        identity. A role-split ingest host installs published generations
        through its consumer and is not handled here.
        """
        if "ingest" not in (getattr(self, "roles", None) or ()):
            return False
        try:
            if self._service_exists("vector-config-consumer") or not self._service_exists("vector"):
                return False
            identities = self._vector_pipeline_identities()
        except Exception as error:  # noqa: BLE001 - a probe; the rollout continues as before
            eprint(f"note: could not compare Vector's pipeline identity ({error}); Vector keeps running")
            return False
        if identities is None or identities[0] == identities[1]:
            return False
        running, target = identities
        eprint(
            f"{getattr(self, 'host_name', 'single')}: Vector runs pipeline "
            f"{running or '(from before NAN-5564)'}; the new api renders {target}. Draining it and "
            "recreating it gated: ingest refuses connections until the new pipeline runs"
        )
        self._close_single_node_ingest()
        self._drain_vector(min(timeout, 300))
        # NAN-5566: a long graceful stop (Vector's own limit is 60 s), then the
        # new, gated container.
        self.compose(["stop", "--timeout", str(VECTOR_STOP_TIMEOUT_SECONDS), "vector"],
                     timeout=VECTOR_STOP_TIMEOUT_SECONDS + 60)
        self.compose(["up", "-d", "--no-deps", "--pull", "never", "vector"], timeout=timeout)
        return True

    def _vector_pull_sources(self) -> set[str]:
        """NAN-5488: source types this Vector runs that the closed edge does not
        stop (everything outside VECTOR_EDGE_FED_SOURCE_TYPES); cached per drain."""
        cached = getattr(self, "_pull_source_types", None)
        if cached is not None:
            return cached
        command = VECTOR_METRICS_FETCH + r"""
printf '%s\n' "$metrics" | awk '$0 !~ /^#/ &&
  $1 ~ /(^|_)component_received_events_total\{/ && $1 ~ /component_kind="source"/ {print $1}'
"""
        result = self.compose(
            ["exec", "-T", "vector", "sh", "-ec", command], timeout=20, check=False,
        )
        found = set()
        if result.returncode == 0:
            for match in re.finditer(r'component_type="([a-z0-9_]+)"', result.stdout):
                if match.group(1) not in VECTOR_EDGE_FED_SOURCE_TYPES:
                    found.add(match.group(1))
        self._pull_source_types = found
        return found

    def _vector_buffer_counters(self) -> tuple[dict[str, float], dict[str, float]] | None:
        """NAN-5488: Vector's per-buffer received and sent event totals."""
        command = VECTOR_METRICS_FETCH + r"""
printf '%s\n' "$metrics" | awk '$0 !~ /^#/ &&
  $1 ~ /(^|_)vector_buffer_(received|sent)_events_total(\{|$)/ &&
  $0 !~ /component_id="prometheus_metrics"/'
"""
        result = self.compose(
            ["exec", "-T", "vector", "sh", "-ec", command], timeout=20, check=False,
        )
        if result.returncode != 0:
            return None
        received: dict[str, float] = {}
        sent: dict[str, float] = {}
        for line in result.stdout.splitlines():
            match = re.match(
                r"^\S*?vector_buffer_(received|sent)_events_total(\{[^}]*\})?\s+(\S+)", line,
            )
            if match is None:
                continue
            try:
                value = float(match.group(3))
            except ValueError:
                return None
            target = received if match.group(1) == "received" else sent
            key = match.group(2) or ""
            target[key] = target.get(key, 0.0) + value
        return (received, sent) if received and sent else None

    def _ingest_edge_reports_closed(self) -> bool:
        """The running edge answers new ingest with its NAN-5488 closed 503."""
        result = self.compose(
            [
                "exec", "-T", "ingest-edge", "sh", "-c",
                # busybox wget prints no headers for an error status: ask raw.
                "printf 'POST /ingest HTTP/1.0\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 0\\r\\n"
                "Connection: close\\r\\n\\r\\n' | nc -w 3 127.0.0.1 80 | tr -d '\\r' "
                "| grep -qi '^x-nano-ingest: *closed'",
            ],
            timeout=30, check=False,
        )
        return result.returncode == 0

    def _closure_path(self) -> pathlib.Path | None:
        install_dir = getattr(self, "install_dir", None)
        return pathlib.Path(install_dir) / INGEST_EDGE_CLOSURE_FILE if install_dir else None

    def _persist_closure(self, closure: dict[str, Any]) -> None:
        path = self._closure_path()
        if path is not None:
            write_json_atomic(path, {k: v for k, v in closure.items() if not k.startswith("_")})

    def _close_ingest_edge(self) -> None:
        """NAN-5488: stop NEW events reaching this host's Vector before its drain.

        Without a load-balancer hook (one ingest host) nothing else stops
        senders, and the exact-zero drain never completes under live ingest.
        While INGEST_EDGE_CLOSED_MARKER exists (a tmpfs, cleared by any restart
        of the container) the edge answers every ingest route (HTTP, HEC
        event/raw incl. /1.0, OTLP, enrichment) with 503 + Retry-After and
        /healthz with 503; HEC ack and health polls stay open. An edge whose
        running config predates the closed state (the upgrade from v2.0.28 and
        earlier), or whose exec fails, is stopped instead. The closure is
        written to INGEST_EDGE_CLOSURE_FILE BEFORE the edge changes, so a
        worker killed mid-window is undone by the next rollout, resume or
        abandon (reconcile_ingest_edge_closure). The window lasts the drain
        (at most 300 s) plus Vector's restart (at most VECTOR_READY_MAX_SECONDS);
        _reopen_ingest_edge ends it as soon as Vector is healthy, on failure too.
        """
        if getattr(self, "_ingest_edge_closure", None) is not None:
            return
        if not self._running_services(("ingest-edge",)):
            return
        started = time.monotonic()
        closed_at = utc_now()
        # Recorded (in memory and on disk) before anything can fail, so a
        # reopen always undoes the marker, and a stop, this call made.
        closure = {
            "host": getattr(self, "host_name", "single"), "mode": "503",
            "closed_at": closed_at, "_started": started,
        }
        self._ingest_edge_closure = closure
        self._persist_closure(closure)
        touched = self.compose(
            ["exec", "-T", "ingest-edge", "touch", INGEST_EDGE_CLOSED_MARKER],
            timeout=60, check=False,
        )
        # A failed exec (the container restarting, or an edge from before the
        # closed state, which has no /run/nano-ingest) falls back to a stop.
        deadline = time.monotonic() + (10 if touched.returncode == 0 else 0)
        while touched.returncode != 0 or not self._ingest_edge_reports_closed():
            if time.monotonic() >= deadline:
                closure["mode"] = "stopped"
                self._persist_closure(closure)
                self.compose(["stop", "--timeout", "10", "ingest-edge"], timeout=90)
                break
            time.sleep(1)
        mode = closure["mode"]
        how = (
            "new ingest gets 503 with Retry-After" if mode == "503"
            else "the running edge could not be closed in place (its config predates the "
            "closed state, or it was restarting), so it was stopped"
        )
        eprint(
            f"{getattr(self, 'host_name', 'single')}: closed the ingest edge to new events at "
            f"{closed_at} ({how}; senders retry) while Vector drains and restarts"
        )

    def _start_ingest_edge(self) -> None:
        """Bring a stopped (or removed) ingest-edge back and prove it runs."""
        if not self._running_services(("ingest-edge",)):
            self.compose(["start", "ingest-edge"], timeout=120, check=False)
        if not self._running_services(("ingest-edge",)):
            self.compose(
                ["up", "-d", "--no-deps", "--pull", "never", "ingest-edge"], timeout=180, check=False,
            )
        if not self._running_services(("ingest-edge",)):
            raise UpgradeError(
                f"ingest-edge on {getattr(self, 'host_name', 'single')} is NOT running: senders "
                f"are refused. Start it: {self.compose_text('up', '-d', '--no-deps', 'ingest-edge')}"
            )

    def _reopen_ingest_edge(self) -> dict[str, Any] | None:
        """NAN-5488: end the closed window (idempotent; also on failure).

        Raises UpgradeError when the edge does not run afterwards; the closure
        file then stays, so the next rollout, resume or abandon retries it.
        """
        closure = getattr(self, "_ingest_edge_closure", None)
        if closure is None:
            return None
        if closure["mode"] == "stopped":
            self._start_ingest_edge()
        self._clear_ingest_edge_marker()
        self._ingest_edge_closure = None
        path = self._closure_path()
        if path is not None:
            path.unlink(missing_ok=True)
        seconds = round(time.monotonic() - closure["_started"], 1)
        record = {key: value for key, value in closure.items() if not key.startswith("_")}
        record.update({"reopened_at": utc_now(), "closed_seconds": seconds})
        eprint(f"{record['host']}: reopened the ingest edge after {seconds}s closed")
        return record

    def reconcile_ingest_edge_closure(self) -> dict[str, Any]:
        """NAN-5488: undo a closure an earlier, killed worker left on disk.

        Called at the start of the ingest rollout and writer resume, and by
        `--abandon-incomplete`. Brings the edge back (a stopped one is
        started) and clears the marker; a no-op without a closure file.
        """
        single = self._single_closure_path()
        if single is not None and (single.is_file() or single.is_symlink()):
            eprint(f"{getattr(self, 'host_name', 'single')}: ingest is still closed from an earlier step or run; reopening it")
            self._reopen_single_node_ingest(force=True)
        path = self._closure_path()
        if path is None or not (path.is_file() or path.is_symlink()):
            return {"reconciled": bool(single is not None and not single.exists() and getattr(self, "_reconciled_single", False))}
        try:
            stale = read_json(path)
        except (UpgradeError, OSError, ValueError):
            stale = {}
        eprint(
            f"{getattr(self, 'host_name', 'single')}: an interrupted upgrade left the ingest edge "
            f"closed (since {stale.get('closed_at', 'unknown')}, mode {stale.get('mode', 'unknown')}); "
            "reopening it"
        )
        if self._service_exists("ingest-edge"):
            self._start_ingest_edge()
            self._clear_ingest_edge_marker(running=True)
        path.unlink(missing_ok=True)
        return {"reconciled": True, "closure": stale}

    def _single_closure_path(self) -> pathlib.Path | None:
        install_dir = getattr(self, "install_dir", None)
        return pathlib.Path(install_dir) / SINGLE_INGEST_CLOSURE_FILE if install_dir else None

    def _close_single_node_ingest(self) -> None:
        """NAN-5566: close a single node's ingest before its Vector drains.

        Vector's directly published listeners (:8080, :8088, OTLP, :6000) move
        to loopback-only ports by a hot reload (config/vector/.nano/
        ingest-gate.sh: direct senders get "connection refused"), and nginx
        answers its ingest routes with 503 + Retry-After while the marker
        exists (a tmpfs: a recreated or restarted nginx is open again). The
        closure is written to SINGLE_INGEST_CLOSURE_FILE BEFORE anything
        changes, so a killed worker's closure is undone by the next rollout,
        resume or abandon (reconcile_ingest_edge_closure)."""
        if getattr(self, "_single_ingest_closed", False):
            return
        if "ingest" not in (getattr(self, "roles", None) or ()):
            return
        try:
            if self._service_exists("ingest-edge"):
                return
            running = self._running_services(("vector", "nginx"))
        except Exception as error:  # noqa: BLE001 - a probe; the drain still runs
            eprint(f"note: could not check nginx and Vector to close ingest ({error})")
            return
        if "vector" not in running and "nginx" not in running:
            return
        path = self._single_closure_path()
        if path is not None:
            write_json_atomic(path, {"host": getattr(self, "host_name", "single"), "closed_at": utc_now()})
        # From here every exit path reopens (the flag, and the file on disk).
        self._single_ingest_closed = True
        if "vector" in running:
            self._close_single_node_vector_ports()
        if "nginx" not in running:
            return
        touch = ["exec", "-T", "nginx", "sh", "-c", f"mkdir -p /run/nano-ingest && touch {INGEST_EDGE_CLOSED_MARKER}"]
        if self.compose(touch, timeout=60, check=False).returncode != 0:
            eprint("WARNING: could not close ingest at nginx; Vector drains under live ingest at nginx")
            return
        # A running config from before NAN-5566 has no marker check: reload.
        self.compose(["exec", "-T", "nginx", "nginx", "-s", "reload"], timeout=60, check=False)
        if not self._nginx_ingest_closed():
            # NAN-5566 (live 2a): a bundle upgrade replaces config/nginx with a
            # new directory, so the running nginx keeps the OLD directory
            # mount and a reload re-reads the old config, which ignores the
            # marker. Recreate nginx onto the current files (this also gives
            # it the marker's tmpfs), then close again.
            eprint(f"note: {getattr(self, 'host_name', 'single')}: nginx did not answer the closed 503 "
                   "(its running config predates the marker); recreating it onto the current config")
            self.compose(["up", "-d", "--no-deps", "--pull", "never", "--force-recreate", "nginx"],
                         timeout=180, check=False)
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                if self.compose(touch, timeout=60, check=False).returncode == 0 and self._nginx_ingest_closed():
                    break
                time.sleep(2)
        if self._nginx_ingest_closed():
            eprint(f"{getattr(self, 'host_name', 'single')}: closed ingest at nginx (503 + Retry-After) "
                   "while Vector drains and restarts")
            return
        # Last resort (the install tree's nginx config predates the marker,
        # e.g. the release package was not extracted over the install): stop
        # nginx for the window, so ingest through it is refused, and record
        # it so every reopen path (and the next run's reconcile) starts it.
        if path is not None:
            write_json_atomic(path, {"host": getattr(self, "host_name", "single"), "closed_at": utc_now(),
                                     "nginx_stopped": True})
        self._single_nginx_stopped = True
        self.compose(["stop", "--timeout", "10", "nginx"], timeout=90, check=False)
        if "nginx" not in self._running_services(("nginx",)):
            eprint(f"WARNING: {getattr(self, 'host_name', 'single')}: nginx's config does not honor the "
                   "ingest-closed marker (was the release package extracted over the install directory?); "
                   "stopped nginx while Vector drains and restarts, so ingest through it is refused")
        else:
            eprint("WARNING: nginx still accepts ingest after the close; the drain runs under live ingest "
                   "and events in flight when Vector stops can be lost. Pause senders for this step.")

    def _nginx_ingest_closed(self) -> bool:
        """NAN-5566: does this host's nginx answer /ingest with the closed
        503 (X-Nano-Ingest: closed)? Asked over the published port, so it
        is what a sender sees; the TLS edge redirects :80 to :443."""
        for url in ("http://127.0.0.1/ingest", "https://127.0.0.1/ingest"):
            request = urllib.request.Request(url, data=b"{}", method="POST",
                                             headers={"Content-Type": "application/json"})
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            opener = urllib.request.build_opener(
                urllib.request.HTTPSHandler(context=context), NoRedirect(),
            )
            try:
                with opener.open(request, timeout=5) as response:
                    status, headers = response.status, response.headers
            except urllib.error.HTTPError as error:
                status, headers = error.code, error.headers
                error.close()
            except (OSError, ValueError):
                continue
            if status == 503 and str(headers.get("X-Nano-Ingest", "")).lower() == "closed":
                return True
            if status in (301, 302, 307, 308):
                continue
            return False
        return False

    def _close_single_node_vector_ports(self) -> None:
        """NAN-5566: see _close_single_node_ingest."""
        result = self.compose(
            ["exec", "-T", "vector", "sh", "/etc/vector/.nano/ingest-gate.sh", "close"],
            timeout=240, check=False,
        )
        if result.returncode == 3:
            eprint("note: Vector is still starting; its ports are not listening yet, nothing to close")
            return
        if result.returncode in (2, 126, 127):
            eprint("note: this Vector was started before the ingest gate (NAN-5566); senders "
                   "posting to its ports directly are closed only by its own shutdown")
            self._single_vector_ungated = True
            self._confirm_senders_paused()
        elif result.returncode == 0:
            eprint(f"{getattr(self, 'host_name', 'single')}: closed Vector's published ingest ports")
        else:
            eprint("note: Vector did not confirm closing its published ingest ports; draining anyway")

    def _clear_pipeline_identity(self) -> bool:
        """NAN-5564: remove the Vector pipeline identity marker through a
        running container that mounts it (Vector, else nano-api)."""
        if getattr(self, "_pipeline_identity_cleared", False):
            return True
        for service, path in (("vector", "/etc/vector/dynamic/.nano-pipeline-identity"),
                              ("nano-api", "/app/config/vector/.nano-pipeline-identity")):
            try:
                if service not in self._running_services((service,)):
                    continue
                if self.compose(["exec", "-T", service, "rm", "-f", path], timeout=60, check=False).returncode == 0:
                    self._pipeline_identity_cleared = True
                    return True
            except Exception as error:  # noqa: BLE001 - best effort; the api's render rewrites it
                eprint(f"note: could not clear the Vector pipeline identity marker via {service}: {error}")
        return False

    def _confirm_senders_paused(self) -> str:
        """NAN-5566: a Vector from 2.0.31 or older has no ingest gate, so
        senders posting to its published ports directly cannot be closed before
        it stops (an event in flight can then be lost, NAN-5567). The operator
        pauses them first: confirmed on a terminal, or
        NANO_CONFIRM_SENDERS_PAUSED=1 for automation. Otherwise this stops the
        upgrade before Vector is touched. A confirmation is passed on to the
        child `scripts/nano backup` through the environment."""
        eprint(
            "WARNING: this host's Vector predates the ingest gate (nano 2.0.31 or older): pause every "
            "sender that posts to its ports directly (:8080, :8088, OTLP, :6000) before upgrading, or "
            "events in flight when it stops can be lost. Senders through nginx (/ingest) are closed "
            "automatically."
        )
        # The installer's and upgrader's existing unattended confirmations
        # count too; the warning above is printed either way.
        for flag in SENDERS_PAUSED_CONFIRMATIONS:
            if os.environ.get(flag) == "1":
                os.environ["NANO_CONFIRM_SENDERS_PAUSED"] = "1"
                return f"{flag}=1"
        answer = ""
        try:
            with open("/dev/tty", "r+", encoding="utf-8") as tty:
                tty.write("Are senders that post to Vector directly paused? [y/N] ")
                tty.flush()
                answer = tty.readline().strip()
        except OSError:
            answer = ""
        if answer.lower() in {"y", "yes"}:
            os.environ["NANO_CONFIRM_SENDERS_PAUSED"] = "1"
            return "confirmed on the terminal"
        raise UpgradeError(
            "pause the senders that post to Vector's ports directly, then re-run the upgrade "
            "(non-interactive: set NANO_CONFIRM_SENDERS_PAUSED=1; NANO_CONFIRM_UPGRADE=1 or "
            "NANO_CONFIRM_LEGACY_UPGRADE=1 confirm it too)"
        )

    def _check_dynamic_ownership(self) -> str:
        """NAN-5610: root-owned files under the Vector dynamic tree (left by an
        older entrypoint's migration as root) that nano-api cannot rewrite in
        place. Informational: the upgraded Vector re-owns them at start."""
        if "ingest" not in (getattr(self, "roles", None) or ()) or getattr(self, "role_env", None):
            return "not a single node"
        try:
            if "vector" not in self._running_services(("vector",)):
                return "Vector is not running"
            found = self.compose(
                ["exec", "-T", "vector", "sh", "-c",
                 "d=/etc/vector/dynamic; o=$(stat -c %u \"$d\" 2>/dev/null) || exit 0; "
                 "[ \"$o\" = 0 ] && exit 0; "
                 "{ find \"$d/sources\" -mindepth 1 -maxdepth 2 -user 0 ! -name .nano-quarantine;"
                 " find \"$d/quarantine\" -maxdepth 1 -user 0; } 2>/dev/null"],
                timeout=60, check=False,
            )
        except Exception as error:  # noqa: BLE001 - informational
            return f"could not inspect the Vector dynamic tree ({error})"
        paths = [line.strip() for line in str(found.stdout or "").splitlines() if line.strip()]
        if not paths:
            return "no root-owned files under /etc/vector/dynamic"
        eprint(
            f"note: {len(paths)} root-owned path(s) under /etc/vector/dynamic, which nano-api cannot rewrite "
            f"(e.g. {paths[0]}); the upgraded Vector re-owns them at start (NAN-5610)"
        )
        return f"{len(paths)} root-owned path(s) (e.g. {paths[0]}); re-owned when the upgraded Vector starts"

    def _check_senders_paused(self) -> str:
        """Preflight (single node): an ungated Vector needs paused senders."""
        if "ingest" not in (getattr(self, "roles", None) or ()) or getattr(self, "role_env", None):
            return "not a single node"
        try:
            if self._service_exists("ingest-edge") or "vector" not in self._running_services(("vector",)):
                return "no single-node Vector running"
            gated = self.compose(
                # The new entrypoint's environment, not its gate files (those
                # appear only once Vector is about to start).
                ["exec", "-T", "vector", "sh", "-c", '[ "${NANO_VECTOR_INGEST_GATE:-}" = on ]'],
                timeout=30, check=False,
            ).returncode == 0
        except UpgradeError:
            raise
        except Exception as error:  # noqa: BLE001 - a probe; the stop asks again
            return f"could not inspect Vector ({error}); the Vector stop asks again"
        if gated:
            return "Vector has the ingest gate"
        return self._confirm_senders_paused()

    def _reopen_single_node_ingest(self, *, force: bool = False) -> None:
        """NAN-5566: end the single-node closed window. Idempotent; with
        `force` (or a closure file on disk) it reopens whatever is closed,
        whoever closed it."""
        path = self._single_closure_path()
        pending = path is not None and (path.is_file() or path.is_symlink())
        if not (force or pending or getattr(self, "_single_ingest_closed", False)):
            return
        nginx_stopped = getattr(self, "_single_nginx_stopped", False)
        if pending and not nginx_stopped:
            try:
                nginx_stopped = bool(read_json(path).get("nginx_stopped"))
            except (UpgradeError, OSError, ValueError):
                nginx_stopped = False
        if nginx_stopped:
            self.compose(["start", "nginx"], timeout=120, check=False)
            if "nginx" not in self._running_services(("nginx",)):
                self.compose(["up", "-d", "--no-deps", "--pull", "never", "nginx"], timeout=180, check=False)
            self._single_nginx_stopped = False
        running = self._running_services(("vector", "nginx"))
        if "vector" in running:
            status = self.compose(
                ["exec", "-T", "vector", "sh", "/etc/vector/.nano/ingest-gate.sh", "status"],
                timeout=60, check=False,
            )
            if str(status.stdout or "").strip() == "closed":
                self.compose(
                    ["exec", "-T", "vector", "sh", "/etc/vector/.nano/ingest-gate.sh", "open"],
                    timeout=240, check=False,
                )
        if "nginx" in running:
            result = self.compose(
                ["exec", "-T", "nginx", "rm", "-f", INGEST_EDGE_CLOSED_MARKER], timeout=60, check=False,
            )
            if result.returncode != 0:
                eprint("WARNING: could not reopen ingest at nginx; run: "
                       f"{self.compose_text('exec', 'nginx', 'rm', '-f', INGEST_EDGE_CLOSED_MARKER)}")
                return
        if getattr(self, "_single_ingest_closed", False) or pending:
            eprint(f"{getattr(self, 'host_name', 'single')}: reopened ingest")
        self._single_ingest_closed = False
        if path is not None:
            path.unlink(missing_ok=True)

    def _reopen_single_node_after_failure(self) -> None:
        """NAN-5566: reopen a single node's ingest after a failed step. If that
        fails too, the closure file stays for the next resume, rollback or
        abandon, and the exact manual commands are printed."""
        try:
            self._reopen_single_node_ingest()
        except Exception as error:  # noqa: BLE001 - never hide the step's own failure
            eprint(f"WARNING: could not reopen ingest: {error}")
        path = self._single_closure_path()
        if path is not None and (path.is_file() or path.is_symlink()):
            eprint(
                "WARNING: ingest is still closed on this host (nginx answers 503, Vector's ports refuse). "
                "`scripts/nano upgrade --resume` (or --abandon-incomplete) reopens it; by hand: "
                f"{self.compose_text('exec', 'nginx', 'rm', '-f', '/run/nano-ingest/closed')}; "
                f"{self.compose_text('start', 'nginx')}; "
                f"{self.compose_text('exec', 'vector', 'sh', '/etc/vector/.nano/ingest-gate.sh', 'open')}"
            )

    def _reopen_after_failure(self) -> None:
        """Reopen a closed edge on a failed step without hiding that failure."""
        self._reopen_single_node_after_failure()
        try:
            self._reopen_ingest_edge()
        except (UpgradeError, OSError) as reopen_error:
            eprint(
                f"WARNING: could not reopen the ingest edge: {reopen_error}. Senders are refused "
                "until it is: rerun `scripts/nano upgrade --resume`, or start it by hand"
            )

    def _clear_ingest_edge_marker(self, *, running: bool = False) -> None:
        if running or self._running_services(("ingest-edge",)):
            self.compose(
                ["exec", "-T", "ingest-edge", "rm", "-f", INGEST_EDGE_CLOSED_MARKER],
                timeout=60, check=False,
            )

    def _stop_legacy_vector_gracefully(self, container: str, timeout: int) -> None:
        """Require Vector to finish its SIGTERM drain instead of being SIGKILLed."""
        if not re.fullmatch(r"[0-9a-f]{12,64}", container):
            raise UpgradeError("journaled legacy Vector container identity is invalid")
        running = self._running_services(("vector",))
        if running:
            if running != ["vector"] or self._service_container("vector") != container:
                raise UpgradeError("legacy Vector container changed during its drain")
            stop_timeout = min(timeout, 300)
            self.compose(
                ["stop", "--timeout", str(stop_timeout), "vector"],
                timeout=stop_timeout + 30,
            )
        result = self.runner.run(
            [
                "docker", "inspect", "--format",
                "{{.State.Status}}\t{{.State.ExitCode}}\t{{.State.OOMKilled}}",
                container,
            ],
            timeout=30,
            check=False,
        )
        if result.returncode != 0 or result.stdout.strip() != "exited\t0\tfalse":
            raise UpgradeError(
                "legacy Vector did not complete a clean acknowledged-event drain"
            )

    def _quiesce_legacy_vector_for_transition(self, timeout: int) -> None:
        """Drain and stop the old same-name Vector exactly once before conversion."""
        record = read_json(self.transition_record)
        if record.get("format") != "nano-legacy-transition-v1":
            raise UpgradeError("legacy transition audit record is invalid")
        phase = record.get("legacy_vector_quiesce")
        if phase == "complete":
            return
        if phase not in (None, "stopping"):
            raise UpgradeError("legacy Vector quiesce journal state is invalid")
        if phase is None:
            container = self._service_container("vector")
            record["legacy_vector_container"] = container
            record["legacy_vector_quiesce"] = "stopping"
            write_json_atomic(self.transition_record, record)
        else:
            container = record.get("legacy_vector_container")
            if not isinstance(container, str):
                raise UpgradeError("legacy Vector quiesce journal lacks its container identity")
        self._stop_legacy_vector_gracefully(container, timeout)
        record["legacy_vector_quiesce"] = "complete"
        write_json_atomic(self.transition_record, record)

    def _retire_legacy_managed_vector_config(self) -> dict[str, Any]:
        """Archive the old managed OTLP fragment before v2 Vector loads the bind."""
        record = read_json(self.transition_record)
        if record.get("format") != "nano-legacy-transition-v1":
            raise UpgradeError("legacy transition audit record is invalid")
        rendered = json_object(
            json.loads(self.compose(["config", "--format", "json"], timeout=60).stdout),
            "canonical Compose render",
        )
        services = json_object(rendered.get("services"), "canonical services")
        vector = json_object(services.get("vector"), "canonical vector service")
        roots = [
            pathlib.Path(str(volume["source"]))
            for volume in self._volume_entries(vector, "canonical vector service")
            if volume.get("type") == "bind" and volume.get("target") == "/etc/vector/dynamic"
        ]
        if len(roots) != 1:
            raise UpgradeError("canonical Vector does not have exactly one dynamic bind root")
        root = roots[0]
        try:
            resolved_root = root.resolve(strict=True)
        except OSError as error:
            raise UpgradeError("legacy Vector dynamic bind root disappeared") from error
        source = json_object(record.get("source"), "legacy transition source")
        qualified_roots = source.get("data_sources")
        if not isinstance(qualified_roots, list) or str(resolved_root) not in qualified_roots:
            raise UpgradeError("canonical Vector dynamic bind is not a qualified legacy data root")
        if root.is_symlink() or not resolved_root.is_dir():
            raise UpgradeError("legacy Vector dynamic bind root is unsafe")

        relative = pathlib.Path("sources/configs/03-otlp-source.toml")
        candidate = resolved_root / relative
        archive_dir = resolved_root / ".nano-v2-transition-managed"
        archived = archive_dir / relative.name
        marker = archive_dir / "manifest.json"
        marker_value = {
            "format": "nano-v2-retired-managed-vector-v1",
            "source": str(relative),
            "archive": str(pathlib.Path(archive_dir.name) / archived.name),
            "sha256": LEGACY_MANAGED_OTLP_CONFIG_SHA256,
        }

        candidate_present = candidate.exists() or candidate.is_symlink()
        if candidate_present:
            if candidate.is_symlink() or not candidate.is_file():
                raise UpgradeError("legacy managed Vector config is not a regular file")
            if sha256_path(candidate) != LEGACY_MANAGED_OTLP_CONFIG_SHA256:
                raise UpgradeError(
                    "legacy 03-otlp-source.toml differs from the qualified managed artifact"
                )
            size = candidate.stat().st_size
        elif not (archive_dir.exists() or archive_dir.is_symlink()):
            result = {"state": "absent", "source": str(relative)}
            record["legacy_managed_vector_config"] = result
            write_json_atomic(self.transition_record, record)
            return result

        if archive_dir.exists() or archive_dir.is_symlink():
            if archive_dir.is_symlink() or not archive_dir.is_dir():
                raise UpgradeError("legacy managed Vector archive path is unsafe")
            if marker.is_file() and not marker.is_symlink():
                if read_json(marker) != marker_value:
                    raise UpgradeError("legacy managed Vector archive marker is invalid")
            elif any(archive_dir.iterdir()) or not candidate_present:
                raise UpgradeError("legacy managed Vector archive directory is not owned by this transition")
            else:
                write_json_atomic(marker, marker_value)
        else:
            archive_dir.mkdir(mode=0o700)
            write_json_atomic(marker, marker_value)

        if candidate_present:
            if archived.exists() or archived.is_symlink():
                raise UpgradeError("legacy managed Vector config exists at both live and archive paths")
            os.replace(candidate, archived)
        elif archived.is_file() and not archived.is_symlink():
            if sha256_path(archived) != LEGACY_MANAGED_OTLP_CONFIG_SHA256:
                raise UpgradeError("archived legacy managed Vector config digest changed")
            size = archived.stat().st_size
        elif archived.exists() or archived.is_symlink():
            raise UpgradeError("archived legacy managed Vector config is unsafe")
        else:
            raise UpgradeError("legacy managed Vector archive marker lacks its artifact")

        result = {
            "state": "archived",
            "source": str(relative),
            "archive": str(pathlib.Path(archive_dir.name) / archived.name),
            "sha256": LEGACY_MANAGED_OTLP_CONFIG_SHA256,
            "bytes": size,
        }
        record["legacy_managed_vector_config"] = result
        write_json_atomic(self.transition_record, record)
        return result

    def _lb_hook(self, kind: str, required: bool) -> None:
        variable = f"NANO_UPGRADE_LB_{kind.upper()}_COMMAND"
        command = os.environ.get(variable, "")
        if not command and required:
            raise UpgradeError(f"{variable} is mandatory when inventory has multiple ingest hosts")
        if not command:
            return
        path = pathlib.Path(command)
        if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
            raise UpgradeError(f"{variable} must name an absolute executable")
        at = utc_now()
        started = time.monotonic()
        result = self.runner.run([str(path), self.host_name], timeout=120, check=False)
        self._record_lb_hook(kind, result.returncode, started, at)
        if result.returncode != 0:
            lines = [line.strip() for line in (result.stderr or "").splitlines() if line.strip()]
            detail = lines[-1][:300] if lines else f"exit {result.returncode}"
            raise UpgradeError(f"{kind} hook failed for {self.host_name}: {detail}")

    def _record_lb_hook(self, kind: str, returncode: int, started: float, at: str) -> None:
        """NAN-5285 (v2.0.13 retest F8): every drain/rejoin hook call goes into
        the upgrade journal (host, kind, exit code, duration; never the hook's
        output). The worker collects them here and returns them with the
        action's result; the coordinator journals one `lb_hook` event each."""
        calls = getattr(self, "_lb_hook_calls", None)
        if calls is None:
            calls = []
            self._lb_hook_calls = calls
        calls.append({
            "host": getattr(self, "host_name", "single"), "kind": kind,
            "rc": int(returncode), "at": at,
            "duration_ms": round((time.monotonic() - started) * 1000),
        })

    def _take_lb_hook_calls(self) -> list[dict[str, Any]]:
        calls = list(getattr(self, "_lb_hook_calls", None) or [])
        self._lb_hook_calls = []
        return calls

    def _with_lb_hooks(self, result: dict[str, Any]) -> dict[str, Any]:
        calls = self._take_lb_hook_calls()
        if calls:
            result["lb_hooks"] = calls
        return result

    def _env_seconds(self, name: str, default: int, maximum: int = 3600) -> int:
        return env_seconds(name, default, maximum)

    def _left_drained(self, error: UpgradeError) -> UpgradeError:
        """NAN-5279: a rollout that drained this host and then failed (its
        services, the probe or the rejoin) stops the upgrade with the host
        still out of the load balancer, and says so. Nothing drains another
        host: the coordinator rolls hosts one at a time and stops here."""
        calls = getattr(self, "_lb_hook_calls", None) or []
        made = "; ".join(
            f"{call['kind']} rc={call['rc']} at {call['at']}" for call in calls
        )
        hooks = f" (load-balancer hook calls on this host: {made})" if made else ""
        return UpgradeError(
            f"{error}{hooks}. {self.host_name} may still be DRAINED from the load balancer: the "
            "upgrade stopped before rejoining it and drained no other host. Fix the cause, "
            "then resume with `scripts/nano upgrade` (it re-runs this host's rollout and "
            "rejoins it), or rejoin it by hand with your rejoin hook"
        )

    def _edge_readyz_status(self) -> str:
        """HTTP status of this app host's own load-balancer health check."""
        result = self.compose(
            [
                "exec", "-T", "nginx", "sh", "-c",
                "wget -S -O /dev/null http://127.0.0.1:80/readyz 2>&1 "
                "| awk '/^ *HTTP\\//{code=$2} END{print code}'",
            ],
            timeout=30, check=False,
        )
        return result.stdout.strip()

    def _edge_client_requests_since(self, since: str) -> int:
        """Client requests the app edge logged since `since` (RFC 3339).

        The LB's /readyz checks are not logged, so any request line here is
        traffic the load balancer (or a direct client) still sends this host.
        """
        result = self.compose(
            ["logs", "--no-color", "--since", since, "nginx"], timeout=60, check=False,
        )
        return sum(
            1 for line in result.stdout.splitlines()
            if re.search(r'"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) /', line)
            and not re.search(r'"[A-Z]+ /(readyz|healthz|api/health)[ ?]', line)
        )

    def _drain_app_host(self, selected: Iterable[str]) -> bool:
        """NAN-5213: take one of several app hosts out of the load balancer.

        The app edge's /readyz (the LB health check) returns 503 while
        /tmp/nano-drain exists in the nginx container. After proving that,
        wait until the edge stops receiving client requests for
        NANO_LB_DRAIN_QUIET_SECONDS (the LB has removed the host), for at most
        NANO_LB_DRAIN_SECONDS, then restart this host's services. A configured
        NANO_UPGRADE_LB_DRAIN_COMMAND runs too.
        """
        role_env = getattr(self, "role_env", None) or {}
        if int(role_env.get("NANO_APP_HOST_COUNT", "1") or "1") < 2:
            return False
        if "nginx" not in selected:
            return False
        self.compose(["exec", "-T", "nginx", "touch", "/tmp/nano-drain"], timeout=60)
        deadline = time.monotonic() + 30
        while self._edge_readyz_status() != "503":
            if time.monotonic() >= deadline:
                raise UpgradeError("the app edge did not report draining (/readyz 503) within 30s")
            time.sleep(1)
        self._lb_hook("drain", False)
        max_wait = self._env_seconds("NANO_LB_DRAIN_SECONDS", 30)
        quiet = self._env_seconds("NANO_LB_DRAIN_QUIET_SECONDS", 5)
        started = last_traffic = time.monotonic()
        since = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        while time.monotonic() - started < max_wait:
            time.sleep(1)
            now_stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if self._edge_client_requests_since(since):
                last_traffic = time.monotonic()
            since = now_stamp
            if time.monotonic() - last_traffic >= quiet:
                break
        return True

    def _rejoin_app_host(self) -> None:
        """Put a drained app host back and let the LB re-admit it.

        /readyz must answer 200 for NANO_LB_REJOIN_CHECKS consecutive checks;
        then hold NANO_LB_REJOIN_SECONDS (default 60, at least your LB's
        check interval x rise count) so the coordinator never drains the next
        app host while this one is still out of the pool.
        """
        # A recreated nginx starts without the marker; an unchanged one keeps
        # it until removed here.
        self.compose(["exec", "-T", "nginx", "rm", "-f", "/tmp/nano-drain"], timeout=60, check=False)
        needed = max(1, self._env_seconds("NANO_LB_REJOIN_CHECKS", 3, 100))
        consecutive = 0
        deadline = time.monotonic() + 300
        while consecutive < needed:
            if time.monotonic() >= deadline:
                raise UpgradeError("the app edge /readyz did not stay 200 after the restart")
            consecutive = consecutive + 1 if self._edge_readyz_status() == "200" else 0
            if consecutive < needed:
                time.sleep(1)
        self._lb_hook("rejoin", False)
        hold = self._env_seconds("NANO_LB_REJOIN_SECONDS", 60)
        if hold:
            time.sleep(hold)

    def _wait_app_readiness(
        self, services: Iterable[str], timeout: int,
    ) -> dict[str, Any]:
        self._wait_services(services, timeout)
        deadline = time.monotonic() + timeout
        last = "routed API probe was not attempted"
        while time.monotonic() < deadline:
            try:
                return self._probe_app_route()
            except (UpgradeError, OSError, ValueError, json.JSONDecodeError) as error:
                last = " ".join(str(error).split())[:300] or "routed API probe failed"
            time.sleep(2)
        raise UpgradeError(
            f"app/API dependency readiness gate did not become healthy within {timeout}s; "
            f"ingest consumers were not started (last probe: {last})"
        )

    def _spool_service_name(self) -> str:
        """Return the active nano/spool Compose service name (`nano-spool`,
        falling back to pre-rc.6 `nano-ocsf-poc` when an older compose file is active)."""
        if self._service_exists("nano-spool"):
            return "nano-spool"
        return "nano-ocsf-poc"

    def _retire_legacy_ocsf_poc_container(self, timeout: int) -> None:
        """Gracefully stop and remove any pre-rename `nano-ocsf-poc` container in
        this Compose project before starting `nano-spool`, so WAL locks on
        `nanostore_data` and the `nano-ocsf-poc` DNS alias hand off cleanly."""
        runner = getattr(self, "runner", None)
        install_dir = getattr(self, "install_dir", None)
        if runner is None or install_dir is None:
            return
        directories = [str(install_dir)]
        with contextlib.suppress(OSError):
            physical = str(install_dir.resolve())
            if physical not in directories:
                directories.append(physical)
        filters = [f"label=com.docker.compose.project.working_dir={directory}" for directory in directories]
        project = (getattr(self, "env", None) or {}).get("COMPOSE_PROJECT_NAME", "").strip()
        if project:
            filters.append(f"label=com.docker.compose.project={project}")
        container_ids: list[str] = []
        for selector in filters:
            result = runner.run(
                [
                    "docker", "ps", "-a",
                    "--filter", selector,
                    "--filter", "label=com.docker.compose.service=nano-ocsf-poc",
                    "--format", "{{.ID}}",
                ],
                timeout=20, check=False,
            )
            if result.returncode != 0:
                continue
            for line in (result.stdout or "").splitlines():
                cid = line.strip()
                if cid and cid not in container_ids:
                    container_ids.append(cid)
        if not container_ids:
            return
        stop_timeout = max(30, min(timeout, 60))
        for cid in container_ids:
            runner.run(["docker", "stop", "--time", "30", cid], timeout=stop_timeout, check=False)
            runner.run(["docker", "rm", "-f", cid], timeout=20, check=False)

    def _up_app_services(
        self, services: Iterable[str], timeout: int, *, exact: bool = False,
    ) -> list[str]:
        selected = list(dict.fromkeys(services)) if exact else [
            service for service in services if self._service_expected(service)
        ]
        core = [service for service in selected if service not in APP_EDGE_SERVICES]
        edges = [service for service in APP_EDGE_SERVICES if service in selected]
        spool_svc = (
            "nano-spool" if "nano-spool" in core
            else ("nano-ocsf-poc" if "nano-ocsf-poc" in core else None)
        )
        if spool_svc is not None:
            # Upgrade and wait for nano/spool storage engine first so API/jobs/search
            # come up against the healthy target storage engine.
            if spool_svc == "nano-spool":
                self._retire_legacy_ocsf_poc_container(timeout)
            self.compose(
                ["up", "-d", "--no-deps", "--pull", "never",
                 *self._recreate_args([spool_svc]), spool_svc],
                timeout=timeout,
            )
            self._wait_services([spool_svc], timeout)
            core = [
                service for service in core
                if service != spool_svc and not (spool_svc == "nano-spool" and service == "nano-ocsf-poc")
            ]
        for jobs_svc in ("nano-jobs", "nanosiem-jobs"):
            if jobs_svc in core:
                self._stop_jobs_before_recreate(jobs_svc)
        if core:
            self.compose(
                ["up", "-d", "--no-deps", "--pull", "never", *self._recreate_args(core), *core],
                timeout=timeout,
            )
            self._wait_services(core, timeout)
        if edges:
            # nginx resolves compose service names when its workers start.
            # Recreate the edges after nano-api is healthy so they cannot keep
            # a dead upstream address across an API container replacement.
            self.compose(
                ["up", "-d", "--no-deps", "--pull", "never", "--force-recreate", *edges],
                timeout=timeout,
            )
            self._wait_services(edges, timeout)
        return selected

    def _probe_ingest_consumer_readiness(self) -> str:
        # The previous-supported image may predate the tap relay's /healthz
        # route even though the current, mounted consumer implements the same
        # readiness contract. Prefer the relay verdict, then reproduce that
        # verdict inside the consumer from its shared runtime volumes. This is
        # a state gate, not a compatibility sleep: the marker is refreshed only
        # after the API's current generation and tokens have both synced and
        # Vector has acknowledged the generation through its metrics.
        probe = r'''
set -eu
if curl -fsS --max-time 3 http://127.0.0.1:8687/healthz >/dev/null 2>&1; then
  printf 'tap relay healthz ready\n'
  exit 0
fi
runtime=/etc/vector/runtime
tokens=/etc/vector/dynamic/ingest-tokens/tokens.json
ready="$runtime/.nano-ready"
installed_file="$runtime/.nano-generation"
[ -s "$ready" ] || { echo "consumer ready marker is missing" >&2; exit 11; }
set -- $(cat "$ready")
[ "$#" -eq 2 ] || { echo "consumer ready marker is malformed" >&2; exit 12; }
generation="$1"
written_at="$2"
case "$generation" in
  00000000000000000000|*[!0-9]*)
    echo "consumer ready generation is invalid" >&2; exit 13 ;;
esac
[ "${#generation}" -eq 20 ] || {
  echo "consumer ready generation is invalid" >&2; exit 13;
}
case "$written_at" in
  ''|*[!0-9]*) echo "consumer ready timestamp is invalid" >&2; exit 14 ;;
esac
now=$(date +%s)
[ "$written_at" -le $((now + 5)) ] && [ $((now - written_at)) -le 20 ] || {
  echo "consumer ready marker is stale" >&2; exit 15;
}
installed=$(tr -cd '0-9' < "$installed_file" 2>/dev/null || true)
[ "$installed" = "$generation" ] || {
  echo "consumer generation does not match the ready marker" >&2; exit 16;
}
[ -d "$runtime/generations/$generation" ] \
  && [ "$(readlink "$runtime/current" 2>/dev/null || true)" = "generations/$generation" ] || {
  echo "consumer current generation is not installed" >&2; exit 17;
}
[ -s "$tokens" ] \
  && grep -q '"version"[[:space:]]*:[[:space:]]*1' "$tokens" \
  && grep -q '"tokens"' "$tokens" || {
  echo "consumer tokens are not installed" >&2; exit 18;
}
curl -fsS --max-time 3 http://127.0.0.1:9598/metrics >/dev/null || {
  echo "Vector metrics are unavailable" >&2; exit 19;
}
curl -fsS --max-time 3 http://127.0.0.1:8686/health >/dev/null || {
  echo "Vector health is unavailable" >&2; exit 20;
}
printf 'consumer generation %s ready\n' "$generation"
'''
        result = self.compose(
            ["exec", "-T", "vector-config-consumer", "sh", "-ec", probe],
            timeout=20,
            check=False,
        )
        if result.returncode != 0:
            lines = [line.strip() for line in result.stderr.splitlines() if line.strip()]
            detail = lines[-1][:300] if lines else f"readiness probe exited {result.returncode}"
            raise UpgradeError(detail)
        return result.stdout.strip() or "consumer readiness confirmed"

    def _wait_ingest_consumer_ready(self, timeout: int) -> str:
        deadline = time.monotonic() + timeout
        last = "consumer readiness probe was not attempted"
        while True:
            try:
                return self._probe_ingest_consumer_readiness()
            except (UpgradeError, OSError, ValueError) as error:
                last = " ".join(str(error).split())[:300] or "consumer readiness probe failed"
            if time.monotonic() >= deadline:
                break
            time.sleep(2)
        raise UpgradeError(
            "ingest consumer readiness gate did not confirm API-backed config and "
            f"token sync within {timeout}s after app/API recovery (last probe: {last})"
        )

    def _probe_ingest_edge_readiness(self) -> dict[str, Any]:
        # Probe the routed HEC health endpoint instead of relying on the
        # container health label. The previous-supported image predates the tap
        # relay /healthz route used by that label, but its HEC route is the real
        # data-plane dependency that must work before load-balancer rejoin.
        result = self.compose(
            ["exec", "-T", "ingest-edge", "sh", "-ec",
             'if command -v curl >/dev/null 2>&1; then '
             'curl -fsS --max-time 3 http://127.0.0.1/services/collector/health; '
             'elif command -v wget >/dev/null 2>&1; then '
             'wget -qO- -T 3 http://127.0.0.1/services/collector/health; '
             'else echo "ingest edge has no HTTP client" >&2; exit 127; fi'],
            timeout=20,
            check=False,
        )
        if result.returncode != 0:
            lines = [line.strip() for line in result.stderr.splitlines() if line.strip()]
            detail = lines[-1][:300] if lines else f"probe exited {result.returncode}"
            raise UpgradeError(f"ingest-edge routed HEC health probe failed: {detail}")
        health = json_object(json.loads(result.stdout), "ingest-edge routed HEC health response")
        if health.get("code") != 17 or health.get("text") != "HEC is healthy":
            raise UpgradeError("ingest-edge routed HEC health response is not healthy")
        return health

    def _wait_ingest_edge_ready(self, timeout: int) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        last = "routed HEC health probe was not attempted"
        while time.monotonic() < deadline:
            try:
                return self._probe_ingest_edge_readiness()
            except (UpgradeError, OSError, ValueError, json.JSONDecodeError) as error:
                last = " ".join(str(error).split())[:300] or "routed HEC health probe failed"
            time.sleep(2)
        raise UpgradeError(
            f"ingest-edge route did not become ready within {timeout}s after consumer "
            f"config/token convergence; load-balancer rejoin was not attempted (last probe: {last})"
        )

    def _vector_ready_budget(self) -> int:
        """NAN-5419: seconds a (re)started Vector may take to report healthy.

        Compile-aware like the reload-ack window: the bytes of config Vector
        loads, at VECTOR_COMPILE_SECONDS_PER_MIB, between the base and the
        ceiling. An unreadable tree gets the ceiling; the wait ends as soon as
        Vector is healthy, so a wide bound only delays the verdict on a
        Vector that never comes up.
        """
        sizer = (
            'total=0\n'
            'for dir in "$@"; do\n'
            '  [ -d "$dir" ] || continue\n'
            '  for file in "$dir"/*.toml "$dir"/*.yaml "$dir"/*.json; do\n'
            '    [ -f "$file" ] || continue\n'
            '    size=$(wc -c <"$file" 2>/dev/null) || continue\n'
            '    total=$((total + size))\n'
            '  done\n'
            'done\n'
            'echo "$total"\n'
        )
        try:
            result = self.compose(
                ["exec", "-T", "vector", "sh", "-c", sizer, "nano-upgrade", *VECTOR_CONFIG_DIRS],
                timeout=20, check=False,
            )
            loaded = int(str(result.stdout).strip().splitlines()[-1]) if result.returncode == 0 else -1
        except (UpgradeError, OSError, ValueError, IndexError, AttributeError, TypeError):
            loaded = -1
        if loaded < 0:
            return VECTOR_READY_MAX_SECONDS
        estimate = (loaded * VECTOR_COMPILE_SECONDS_PER_MIB + (1 << 20) - 1) >> 20
        return min(max(VECTOR_READY_BASE_SECONDS, estimate), VECTOR_READY_MAX_SECONDS)

    def _probe_vector_health(self) -> str:
        """Vector's state through its API: healthy, starting, down or unprobeable.

        "starting" means the probe ran inside a running container and the API
        is not answering 200 yet (Vector is still compiling); "down" means the
        container itself is not running or is restarting.
        """
        result = self.compose(
            ["exec", "-T", "vector", "bash", "-c", VECTOR_HEALTH_PROBE],
            timeout=15, check=False,
        )
        if result.returncode == 0:
            return "healthy"
        detail = f"{result.stdout or ''} {result.stderr or ''}"
        if re.search(r"is not running|is restarting|no such container|not uniquely running", detail, re.I):
            return "down"
        if result.returncode in {126, 127} and re.search(r"not found|no such file", detail, re.I):
            return "unprobeable"
        return "starting"

    def _wait_vector_ready(self, timeout: int) -> None:
        """NAN-5419: wait until a (re)started Vector reports healthy on its API.

        Without this, a single-host rollout's wait ends as soon as the
        container runs, while Vector is still compiling and nginx answers the
        ingest route with 502. The compile-aware estimate bounds a Vector
        whose container is down; one that is visibly alive and compiling gets
        up to the ceiling, as a delivered reload does on the deploy path: a
        late verdict costs seconds, a premature one fails the upgrade.
        """
        ceiling = VECTOR_READY_MAX_SECONDS if timeout <= 0 else min(VECTOR_READY_MAX_SECONDS, timeout)
        estimate = min(self._vector_ready_budget(), ceiling)
        started = time.monotonic()
        last = "probe was not attempted"
        while True:
            try:
                state = self._probe_vector_health()
            except (UpgradeError, OSError) as error:
                state, last = "down", " ".join(str(error).split())[:200]
            else:
                last = {
                    "starting": "running, API not healthy yet",
                    "down": "container is not running",
                }.get(state, state)
            if state == "unprobeable":
                eprint("note: this Vector image has no bash for the health probe; the ingest smoke retries instead")
                return
            if state == "healthy":
                return
            elapsed = time.monotonic() - started
            if elapsed >= ceiling or (state == "down" and elapsed >= estimate):
                break
            time.sleep(2)
        raise UpgradeError(
            f"vector did not report healthy on its API (127.0.0.1:8686/health) within "
            f"{int(time.monotonic() - started)}s (expected about {estimate}s for its config tree, "
            f"limit {ceiling}s; last state: {last}). It compiles every parser before its sources "
            f"listen. Check: {self.compose_text('logs', 'vector')}"
        )

    def _wait_ingest_readiness(
        self, services: Iterable[str], timeout: int,
        on_vector_ready: Callable[[], Any] | None = None,
    ) -> None:
        selected = list(dict.fromkeys(services))
        prerequisites = [
            service for service in selected
            if service not in {"vector-config-consumer", "ingest-edge"}
        ]
        self._wait_services(prerequisites, timeout)
        if "vector" in selected and (
            "vector-config-consumer" not in selected or on_vector_ready is not None
        ):
            # NAN-5419: single host has no consumer (whose probe already
            # checks Vector's :8686/health) and its Vector no healthcheck.
            # NAN-5488: a closed edge reopens as soon as Vector is healthy
            # (it serves the persisted config and tokens), not after the
            # consumer's convergence gate.
            self._wait_vector_ready(timeout)
            if on_vector_ready is not None:
                on_vector_ready()
        if "vector-config-consumer" in selected:
            self._wait_ingest_consumer_ready(timeout)
        if "ingest-edge" in selected:
            self._wait_services(("ingest-edge",), timeout)

    def _netns_detached(self, services: Iterable[str]) -> list[str]:
        """Running (or stopped) vector / vector-tap / nanostore-edge containers not in the
        CURRENT vector-netns namespace (NAN-5525). Best effort: [] when unknown."""
        candidates = [s for s in services if s in ("vector", "vector-tap", "nanostore-edge")]
        if not candidates:
            return []
        try:
            anchor = self.compose(["ps", "-q", "vector-netns"], timeout=30).stdout.split()
            if len(anchor) != 1:
                return []
            detached: list[str] = []
            for service in candidates:
                ids = self.compose(["ps", "-q", service], timeout=30).stdout.split()
                if not ids:
                    ids = self.compose(["ps", "-a", "-q", service], timeout=30).stdout.split()
                for container in ids:
                    mode = self.runner.run(
                        ["docker", "inspect", "--format", "{{.HostConfig.NetworkMode}}", container],
                        timeout=30, check=False,
                    ).stdout.strip()
                    if not mode.startswith("container:"):
                        continue
                    target = mode.split(":", 1)[1]
                    # ps -q and NetworkMode may differ in ID length; an empty target is detached.
                    if not target or not (target.startswith(anchor[0]) or anchor[0].startswith(target)):
                        detached.append(service)
                        break
            return detached
        except Exception:  # noqa: BLE001 - a probe; never fails the rollout
            return []

    def _up_ingest_services(
        self, services: Iterable[str], timeout: int, *, exact: bool = False,
        on_vector_ready: Callable[[], Any] | None = None,
    ) -> list[str]:
        selected = list(dict.fromkeys(services)) if exact else [
            service for service in services if self._service_expected(service)
        ]
        before_edge = [service for service in selected if service != "ingest-edge"]
        if before_edge:
            recreate = self._recreate_args(before_edge)
            if not recreate and (
                getattr(self, "_vector_netns_recreated", False)
                or self._netns_detached(before_edge)
                or "nanostore-edge" in before_edge
            ):
                # NAN-5525: Vector, its tap, and nanostore-edge share vector-netns's network
                # namespace. Also force-recreate nanostore-edge so nginx drops stale keepalive
                # pools and resolves any recreated nano-spool container IP immediately.
                recreate = ["--force-recreate"]
            if recreate and "vector" in before_edge:
                self._stop_vector_before_recreate(timeout)
            self.compose(
                ["up", "-d", "--no-deps", "--pull", "never",
                 *recreate, *before_edge],
                timeout=timeout,
            )
            if on_vector_ready is not None and "vector" in before_edge:
                self._wait_ingest_readiness(before_edge, timeout, on_vector_ready)
            else:
                self._wait_ingest_readiness(before_edge, timeout)
        if "ingest-edge" in selected:
            self.compose(
                ["up", "-d", "--no-deps", "--pull", "never",
                 *self._recreate_args(["ingest-edge"]), "ingest-edge"],
                timeout=timeout,
            )
            self._wait_ingest_edge_ready(timeout)
            if getattr(self, "_ingest_edge_closure", None) is None:
                # NAN-5488: the marker is on a tmpfs, so a restarted edge has
                # none; an edge that kept running through a fence still may.
                self._clear_ingest_edge_marker(running=True)
        # NAN-5566: Vector is ready again (the readiness wait above).
        self._reopen_single_node_ingest()
        return selected

    def _stop_jobs_before_recreate(self, service: str = "nano-jobs") -> None:
        """NAN-6046: stop a running jobs service with JOBS_STOP_TIMEOUT_SECONDS
        before `up` recreates it, so its shutdown drain and claim release
        finish. A recreate would stop it with the old container's own timeout
        (10 s for one created before 2.0.37) and SIGKILL the drain."""
        try:
            running = service in self._running_services((service,), include_restarting=True)
        except Exception as error:  # noqa: BLE001 - a probe; `up` still recreates
            eprint(f"note: could not check {service} before recreating it ({error})")
            return
        if not running:
            return
        self.compose(["stop", "--timeout", str(JOBS_STOP_TIMEOUT_SECONDS), service],
                     timeout=JOBS_STOP_TIMEOUT_SECONDS + 60)

    def _service_config_changed(self, service: str) -> bool:
        """True when a running container's Compose config hash differs from the
        rendered target (for example, a pinned image digest or port change on
        vector-netns). Best effort: False when not running or unknown."""
        try:
            ids = str(self.compose(["ps", "-q", service], timeout=30, check=False).stdout or "").split()
            if len(ids) != 1:
                return False
            rendered = str(self.compose(["config", "--hash", service], timeout=30, check=False).stdout or "").strip()
            target_hash = ""
            for line in rendered.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0] == service:
                    target_hash = parts[1]
                    break
            if not target_hash:
                return False
            running_hash = str(self.runner.run(
                [
                    "docker", "inspect", "--format",
                    '{{index .Config.Labels "com.docker.compose.config-hash"}}',
                    ids[0],
                ],
                timeout=30, check=False,
            ).stdout or "").strip()
            return bool(running_hash) and running_hash != target_hash
        except Exception:  # noqa: BLE001 - best-effort probe; never fails the rollout
            return False

    def _stop_vector_before_recreate(self, timeout: int, *, already_drained: bool = False) -> None:
        """NAN-5566: never let a recreate stop Vector with a short timeout (an
        old service definition has no stop_grace_period: Docker's 10 s, which
        cuts the in-flight batch). Close, drain, then a long graceful stop.

        Never wait on `_drain_vector` when Vector is already detached from a
        recreated `vector-netns` (its network namespace is dead so ClickHouse
        sinks cannot drain until Vector is recreated onto the live anchor) or
        when `rollout(role='ingest')` just drained Vector right before.
        """
        try:
            running = "vector" in self._running_services(("vector",))
        except Exception as error:  # noqa: BLE001 - a probe; `up` still recreates
            eprint(f"note: could not check Vector before recreating it ({error})")
            return
        if not running:
            return
        detached = "vector" in self._netns_detached(["vector"])
        if detached:
            eprint(
                "note: vector is detached from vector-netns; stopping it directly so it "
                "can reattach to the live namespace and flush its disk buffer"
            )
        elif not already_drained and not getattr(self, "_vector_drained_for_rollout", False):
            self._close_single_node_ingest()
            self._drain_vector(min(timeout, 300))
        self.compose(["stop", "--timeout", str(VECTOR_STOP_TIMEOUT_SECONDS), "vector"],
                     timeout=VECTOR_STOP_TIMEOUT_SECONDS + 60)

    def quiesce(
        self, role: str, timeout: int, require_lb_hooks: bool = False,
        services: Iterable[str] | None = None,
    ) -> dict[str, Any]:
        if services is None:
            selected = list(self.running_writers(role)["services"])
        else:
            selected = self._exact_role_services(role, services, writers_only=True)
        if role == "app":
            stopped = self._stop_exact(selected, timeout)
        elif role == "ingest":
            if "ingest-edge" in selected:
                self._lb_hook("drain", require_lb_hooks)
            try:
                if "vector" in selected:
                    if "ingest-edge" in selected:
                        self._close_ingest_edge()
                    else:
                        self._close_single_node_ingest()
                    self._drain_vector(min(timeout, 300))
                stopped = self._stop_exact(selected, timeout)
            except BaseException:
                self._reopen_after_failure()
                raise
            # The edge is stopped with the fence; resume_writers starts it and
            # clears the closed marker (_up_ingest_services).
            closure = getattr(self, "_ingest_edge_closure", None)
            self._ingest_edge_closure = None
            if closure is not None and "ingest-edge" in stopped:
                # The fence owns the stopped edge now; its resume starts it.
                path = self._closure_path()
                if path is not None:
                    path.unlink(missing_ok=True)
            result: dict[str, Any] = {"role": role, "services": stopped}
            if closure is not None:
                result["ingest_edge_closure"] = {
                    key: value for key, value in closure.items() if not key.startswith("_")
                }
            return self._with_lb_hooks(result)
        else:
            raise UpgradeError(f"cannot quiesce non-writer role {role}")
        return self._with_lb_hooks({"role": role, "services": stopped})

    def resume_writers(
        self, role: str, timeout: int, require_lb_hooks: bool = False,
        services: Iterable[str] | None = None,
    ) -> dict[str, Any]:
        if services is None:
            raise UpgradeError("writer resume requires the exact journaled pre-fence service set")
        selected = self._exact_role_services(role, services, writers_only=True)
        if role == "app":
            started = self._start_exact(selected, timeout)
            dependency_probe = self._wait_app_readiness(started, timeout)
        elif role == "ingest":
            self.reconcile_ingest_edge_closure()
            started = self._up_ingest_services(selected, timeout, exact=True)
            if "ingest-edge" in started:
                route_probe = self.smoke_ingest(f"nano-writer-resume-{uuid.uuid4()}")
                self._lb_hook("rejoin", require_lb_hooks)
        else:
            raise UpgradeError(f"cannot resume non-writer role {role}")
        result: dict[str, Any] = {"role": role, "services": started}
        if role == "app":
            result["dependency_probe"] = dependency_probe
        elif "ingest-edge" in started:
            result["route_probe"] = route_probe
        return self._with_lb_hooks(result)

    def migration_lock(self) -> Any:
        return PgMigrationLock(self, "migration")

    def upgrade_lock(self) -> Any:
        return PgMigrationLock(self, "upgrade")

    def backup_mutation_lock(self, timeout: int = 600) -> Any:
        return PgMigrationLock(self, "backup-mutation", acquire_timeout=timeout)

    def _rollout_legacy_bridge(self, role: str, timeout: int) -> dict[str, Any]:
        record = read_json(self.bridge_record)
        if (
            record.get("format") != "nano-legacy-bridge-v1"
            or record.get("state") not in {"image-tag-published", "complete"}
        ):
            raise UpgradeError("legacy bridge rollout has no durable prepared intent")
        if role in {"keeper", "clickhouse", "postgres", "ingest"}:
            preserved = {
                "keeper": (),
                "clickhouse": ("clickhouse",),
                "postgres": ("postgres",),
                "ingest": ("vector",),
            }[role]
            services = [service for service in preserved if self._service_exists(service)]
            self._wait_services(services, timeout)
            return {"services": services, "legacy_bridge_preserved": True}
        if role == "migration":
            migration = self.compose(
                ["run", "--rm", "--no-deps", "--pull", "never", "clickhouse-migrate"],
                timeout=timeout,
                check=False,
            )
            if migration.returncode != 0:
                raise UpgradeError(
                    f"ClickHouse migration failed: {self._safe_service_failure(migration)}"
                )
            return {"services": ["clickhouse-migrate"]}
        if role != "app":
            raise UpgradeError(f"unsupported legacy bridge rollout role: {role}")
        applications = list(nano_legacy_bridge.APP_SERVICES)
        self.compose(
            [
                "up", "-d", "--no-deps", "--pull", "never", "--force-recreate",
                *applications,
            ],
            timeout=timeout,
        )
        self._wait_services(applications, timeout)
        services = list(applications)
        if self._service_exists("nginx"):
            # Compose's legacy nginx resolves application container addresses
            # at startup. Recreate it only after all four signed apps are up.
            self.compose(
                [
                    "up", "-d", "--no-deps", "--pull", "never",
                    "--force-recreate", "nginx",
                ],
                timeout=timeout,
            )
            # A healthy nginx process can briefly reset a request while its
            # newly resolved upstream becomes ready.  Use the existing
            # deadline-bounded dependency readiness gate so a transient reset
            # retries, while a persistently broken route still fails rollout.
            self._wait_app_readiness(["nginx"], timeout)
            services.append("nginx")
        return {"services": services, "legacy_bridge_recreated": applications}

    def _post_verify_legacy_bridge(self, target: str, timeout: int) -> dict[str, Any]:
        record = read_json(self.bridge_record)
        if (
            record.get("format") != "nano-legacy-bridge-v1"
            or record.get("state") not in {"image-tag-published", "complete"}
            or record.get("target_version") != target
        ):
            raise UpgradeError("legacy bridge post-verification intent is invalid")
        values = self.env_file.values()
        if values.get("IMAGE_TAG") != target:
            raise UpgradeError("legacy bridge target IMAGE_TAG is not published")
        if values.get("NANO_VERSION") or values.get("NANO_EDITION"):
            raise UpgradeError("legacy bridge unexpectedly canonicalized the environment")
        if self._legacy_bridge_environment_digest() != record.get(
            "environment_without_image_tag_sha256"
        ):
            raise UpgradeError("legacy bridge changed environment fields other than IMAGE_TAG")
        if self._legacy_bridge_control_hashes() != record.get("control_sha256"):
            raise UpgradeError("legacy bridge changed the legacy Compose control files")
        images = self._bridge_images_from_record(record)
        source_model = self._render_legacy_image_tag(nano_legacy_bridge.SOURCE_VERSION)
        target_model = self._render_legacy_image_tag(nano_legacy_bridge.TARGET_VERSION)
        try:
            nano_legacy_bridge.validate_rendered_transition(
                source_model, target_model, images,
            )
        except nano_legacy_bridge.LegacyBridgeError as error:
            raise UpgradeError(str(error)) from error
        self._verify_loaded_bridge_images(images)
        for service in nano_legacy_bridge.APP_SERVICES:
            container = self._service_container(service)
            running = self.runner.run(
                ["docker", "inspect", "--format", "{{.Image}}", container],
                timeout=30,
            ).stdout.strip()
            if running not in {
                images[service].platform_digest, images[service].digest,
            }:
                raise UpgradeError(
                    f"legacy bridge service {service} is not running its signed platform image"
                )
        expected = [
            service for service in (
                "postgres", "clickhouse", "dragonfly", "vector",
                *nano_legacy_bridge.APP_SERVICES, "nginx",
            )
            if self._service_exists(service)
        ]
        health = self._wait_app_readiness(expected, timeout)
        stability = self._verify_container_stability(expected, timeout)
        record["state"] = "complete"
        write_json_atomic(self.bridge_record, record)
        self.version = target
        return {
            "release": target,
            "service_version": str(health.get("version", "unavailable")),
            "first_party_images": [images[name].ref for name in nano_legacy_bridge.APP_SERVICES],
            "legacy_bridge": True,
            "container_stability": stability,
        }

    # ---- NAN-5214: PostgreSQL / Valkey HA member operations -------------

    def _patroni_members(self) -> list[dict[str, Any]]:
        result = self.compose(
            ["exec", "-T", "postgres-ha", "patronictl", "-c", "/run/patroni/patroni.yml", "list", "-f", "json"],
            timeout=60,
        )
        try:
            members = json.loads(result.stdout or "[]")
        except json.JSONDecodeError as error:
            raise UpgradeError("patronictl returned invalid JSON") from error
        if not isinstance(members, list):
            raise UpgradeError("patronictl returned an invalid member list")
        return [member for member in members if isinstance(member, dict)]

    def pg_ha_status(self) -> dict[str, Any]:
        """This host's Patroni member, the leader, and replica health."""
        if not self.pg_ha:
            return {"ha": False, "leader": "postgres" in self.roles}
        member = self.role_env.get("NANO_HOST_ID", "")
        members = self._patroni_members()
        leader = next((m.get("Member") for m in members if m.get("Role") == "Leader"), None)
        return {
            "ha": True,
            "member": member,
            "leader": leader == member,
            "leader_member": leader,
            "members": [
                {
                    "member": str(m.get("Member", "")), "role": str(m.get("Role", "")),
                    "state": str(m.get("State", "")), "lag": m.get("Replay Lag"),
                }
                for m in members
            ],
        }

    def _wait_patroni_member(self, timeout: int) -> None:
        """Wait until this member is the running leader or a streaming replica
        with no replay lag, and the cluster has exactly one leader."""
        member = self.role_env.get("NANO_HOST_ID", "")
        deadline = time.monotonic() + timeout
        last = "unknown"
        while time.monotonic() < deadline:
            with contextlib.suppress(UpgradeError):
                members = self._patroni_members()
                leaders = [m for m in members if m.get("Role") == "Leader"]
                mine = next((m for m in members if m.get("Member") == member), None)
                if mine is not None:
                    last = f"{mine.get('Role')}/{mine.get('State')} lag={mine.get('Replay Lag')}"
                if len(leaders) == 1 and mine is not None:
                    lag = mine.get("Replay Lag", 0)
                    if mine.get("Role") == "Leader" and mine.get("State") == "running":
                        return
                    if mine.get("State") == "streaming" and lag in (0, "0", None):
                        return
            time.sleep(2)
        raise UpgradeError(f"Patroni member {member} did not rejoin within {timeout}s ({last})")

    def _valkey_cli(self, service: str, args: list[str], timeout: int = 30) -> str:
        return self.compose(
            ["exec", "-T", service, "valkey-cli", "--tls", "--insecure",
             "--cert", "/etc/nano/tls/server.crt", "--key", "/etc/nano/tls/server.key",
             "--raw", *args],
            timeout=timeout,
        ).stdout.strip()

    def _move_valkey_master_away(self, timeout: int) -> None:
        """Before restarting this host's Valkey master, have Sentinel promote
        a replica, so the restart costs one failover instead of an outage."""
        if not self._service_exists("valkey-ha"):
            return
        info = self._valkey_cli("valkey-ha", ["-p", "6379", "info", "replication"], timeout=30)
        if "role:master" not in info:
            return
        announce = self.role_env.get("NANO_VALKEY_HA_ANNOUNCE", "")
        sentinels = [item for item in self.role_env.get("NANO_VALKEY_SENTINELS", "").split(",") if item]
        name = self.role_env.get("NANO_VALKEY_MASTER_NAME", "nano")
        for target in sentinels:
            host, _, port = target.rpartition("@")
            reply = self._valkey_cli(
                "valkey-ha", ["-h", host, "-p", port, "SENTINEL", "failover", name], timeout=30,
            ) if host else ""
            if reply.startswith("OK"):
                break
        deadline = time.monotonic() + min(timeout, 120)
        while time.monotonic() < deadline:
            for target in sentinels:
                host, _, port = target.rpartition("@")
                with contextlib.suppress(UpgradeError):
                    addr = self._valkey_cli(
                        "valkey-ha", ["-h", host, "-p", port, "SENTINEL", "get-master-addr-by-name", name],
                        timeout=15,
                    ).splitlines()
                    if len(addr) == 2 and f"{addr[0]}:{addr[1]}" != announce:
                        return
            time.sleep(2)
        raise UpgradeError("Sentinel did not move the Valkey master off this host")

    def _rollout_postgres_ha_member(self, selected: list[str], timeout: int) -> list[str]:
        """Recreate this host's stateful HA members one at a time.

        The orchestrator calls this for replicas first and switches leadership
        away from a host before rolling it, so PostgreSQL stays writable.
        """
        status = self.pg_ha_status()
        if status["leader"] and len(status["members"]) > 1:
            raise UpgradeError(
                "refusing to recreate the Patroni leader; switch leadership to an upgraded replica first"
            )
        if "postgres-ha" in selected:
            # Before touching anything: a target image of another PostgreSQL
            # major would leave the member refusing to start.
            self.postgres_major_check()
        services: list[str] = []
        if any(name in selected for name in ("etcd", "valkey-sentinel", "valkey-ha")):
            # NAN-5243: move the Valkey master off this host BEFORE touching
            # any of its HA services. Recreating etcd/Sentinel first can leave
            # this host's master unreachable to its peers (but not to the app
            # routers): Sentinel then promotes elsewhere while it keeps taking
            # writes that the resync later discards.
            self._move_valkey_master_away(timeout)
        if "etcd" in selected:
            services += self._up_existing(["etcd"], timeout, exact=True)
            self._wait_container("etcd", timeout)
        if "valkey-sentinel" in selected:
            services += self._up_existing(["valkey-sentinel"], timeout, exact=True)
            self._wait_container("valkey-sentinel", timeout)
        if "valkey-ha" in selected:
            services += self._up_existing(["valkey-ha"], timeout, exact=True)
            self._wait_container("valkey-ha", timeout)
        if "postgres-ha" in selected:
            services += self._up_existing(["postgres-ha"], timeout, exact=True)
            self._wait_container("postgres-ha", timeout)
            self._wait_patroni_member(timeout)
            self._record_pg_ha_system_id()
        return services

    def _record_pg_ha_system_id(self) -> None:
        """Record the cluster's system identifier in the shared .env when
        absent; refuse when .env names a different cluster (NAN-5214)."""
        helper = _load_pg_ha_system_id()
        controldata = self.compose(
            ["exec", "-T", "postgres-ha", "pg_controldata", "-D", "/var/lib/postgresql/data"],
            timeout=60, check=False,
        ).stdout
        observed = helper.parse_system_id(controldata)
        if observed is None:
            return
        existing = self.env_file.values().get(helper.KEY) or None
        try:
            action = helper.decide(existing, observed)
        except helper.SystemIdConflict as error:
            raise UpgradeError(f"PostgreSQL HA identity mismatch: {error}") from error
        if action == "record":
            self.env_file.replace(helper.KEY, observed)
            eprint(
                f"Recorded {helper.KEY}={observed} in .env on {self.host_name}: "
                "copy the updated .env to every host."
            )

    def pg_switchover(self, candidate: str, timeout: int) -> dict[str, Any]:
        """Planned leader change to `candidate` (a streaming, upgraded member)."""
        safe_name(candidate, "switchover candidate")
        status = self.pg_ha_status()
        if not status.get("ha"):
            raise UpgradeError("switchover needs PostgreSQL HA")
        leader = status.get("leader_member")
        if leader == candidate:
            return {"leader": candidate, "switched": False}
        self.compose(
            ["exec", "-T", "postgres-ha", "patronictl", "-c", "/run/patroni/patroni.yml",
             "switchover", "--leader", str(leader), "--candidate", candidate, "--force"],
            timeout=min(timeout, 300),
        )
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with contextlib.suppress(UpgradeError):
                members = self._patroni_members()
                roles = {m.get("Member"): (m.get("Role"), m.get("State")) for m in members}
                if roles.get(candidate) == ("Leader", "running") and sum(
                    1 for role, _ in roles.values() if role == "Leader"
                ) == 1:
                    return {"leader": candidate, "switched": True, "previous": leader}
            time.sleep(2)
        raise UpgradeError(f"switchover to {candidate} did not complete within {timeout}s")

    def postgres_major_check(self) -> str:
        """Refuse a PostgreSQL major-version change on an HA member.

        The data directory's PG_VERSION must match the target image's
        PG_MAJOR; a major upgrade is a documented offline procedure.
        """
        if not self.pg_ha or not self._service_exists("postgres-ha"):
            return "not an HA PostgreSQL member"
        data_major = self.compose(
            ["exec", "-T", "postgres-ha", "cat", "/var/lib/postgresql/data/PG_VERSION"], timeout=30,
        ).stdout.strip()
        image = self.compose(["config", "--images", "postgres-ha"], timeout=60).stdout.strip().splitlines()
        target_major = ""
        if image:
            inspected = self.runner.run(
                ["docker", "image", "inspect", "--format", "{{range .Config.Env}}{{println .}}{{end}}", image[0]],
                timeout=30, check=False,
            )
            for line in inspected.stdout.splitlines():
                if line.startswith("PG_MAJOR="):
                    target_major = line.split("=", 1)[1].strip()
        if target_major and data_major and target_major != data_major:
            raise UpgradeError(
                f"PostgreSQL {data_major} -> {target_major} is a major-version upgrade; "
                "nano-upgrade refuses it on an HA cluster (see the self-run HA guide)"
            )
        return f"PostgreSQL major {data_major or '?'} unchanged"

    def rollout(self, role: str, timeout: int, require_lb_hooks: bool = False) -> dict[str, Any]:
        if getattr(self, "_legacy_bridge_rollout", False):
            return self._rollout_legacy_bridge(role, timeout)
        try:
            candidates = ROLE_SERVICES[role]
        except KeyError as error:
            raise UpgradeError(f"unsupported rollout role: {role}") from error
        ingest_edge_closure: dict[str, Any] | None = None
        ingest_edge_reconciled: dict[str, Any] = {}
        legacy_transition_rollout = getattr(self, "_legacy_transition_rollout", False)
        if legacy_transition_rollout:
            # Legacy application services use different names (api -> nano-api,
            # and so on), and are deliberately retired before dependency-
            # ordered rollout. Select every service rendered by the canonical
            # target for this one transition instead of mistaking the absent
            # target containers for an operator-disabled service.
            selected = [service for service in candidates if self._service_expected(service)]
        else:
            selected = (
                self._running_services(candidates)
                if role == "ingest"
                else self._running_services(candidates, include_restarting=True)
            )
            if (
                role == "ingest" and "ingest-edge" not in selected
                and self._service_expected("ingest-edge")
            ):
                # NAN-5488: an edge an interrupted upgrade stopped is still
                # this host's edge: roll it (and start it) with the rest.
                selected.append("ingest-edge")
            if getattr(self, "storage_engine", "clickhouse") == "nanostore":
                # Ensure core nano/spool services are rolled even if transiently
                # restarting when `_running_services` sampled `compose ps`.
                if role == "app":
                    for svc in (
                        "redis", "nano-spool", "nano-ocsf-poc",
                        "nano-api", "nanosiem-api",
                        "nano-jobs", "nanosiem-jobs",
                        "nano-search", "nanosiem-search",
                        "nano-web", "nanosiem-web",
                        "nginx", "lb",
                    ):
                        if svc in candidates and svc not in selected and self._service_expected(svc):
                            selected.append(svc)
                    if "nano-spool" in selected and "nano-ocsf-poc" in selected:
                        # Legacy pre-rc.6 `nano-ocsf-poc` is retired by `_up_app_services`
                        # before starting `nano-spool`; never pass the removed service to `up`.
                        selected = [svc for svc in selected if svc != "nano-ocsf-poc"]
                elif role == "ingest":
                    if "nanostore-edge" in candidates and "nanostore-edge" not in selected and self._service_expected("nanostore-edge"):
                        selected.append("nanostore-edge")
        selected = self._exact_role_services(role, selected)
        if role == "ingest" and not legacy_transition_rollout:
            ingest_edge_reconciled = self.reconcile_ingest_edge_closure()
        if role == "keeper":
            services = self._up_existing(selected, timeout, exact=True)
            if services:
                self._wait_services(services, timeout)
                time.sleep(2)
                self._check_keeper()
        elif role == "clickhouse":
            services = selected
            if "clickhouse" in services:
                self.compose(
                    ["up", "-d", "--pull", "never", *self._recreate_args(["clickhouse"]), "clickhouse"],
                    timeout=timeout,
                )
                self._wait_container("clickhouse", timeout)
                self._check_clickhouse()
            # NAN-5880: the Agent Lane gate (enterprise), closed until Agent
            # Lane is turned on in Settings; never on the open edition.
            services = list(services) + self._up_agentlane_gate(timeout)
        elif role == "postgres" and self.pg_ha:
            services = self._rollout_postgres_ha_member(selected, timeout)
        elif role == "postgres":
            services = self._up_existing(selected, timeout, exact=True)
            if services:
                self._wait_container("postgres", timeout)
                self._check_postgres()
        elif role == "migration":
            if getattr(self, "storage_engine", "clickhouse") == "nanostore" or not self._service_exists("clickhouse-migrate"):
                if self._service_exists("nanosiem-migrator"):
                    migration = self.compose(
                        ["run", "--rm", "--no-deps", "--pull", "never", "nanosiem-migrator"],
                        timeout=timeout,
                        check=False,
                    )
                    migrator_name = "nanosiem-migrator"
                else:
                    # In-place nano/spool overlay puts clickhouse-migrate behind the
                    # clickhouse-engine profile, while nano-api/nanosiem-api carries
                    # /usr/local/bin/clickhouse_migrator (PG-only mode when NANO_OCSF_DATA_DIR is set).
                    api_svc = (
                        "nanosiem-api"
                        if (self._service_exists("nanosiem-api") and not self._service_exists("nano-api"))
                        else "nano-api"
                    )
                    migration = self.compose(
                        ["run", "--rm", "--no-deps", "--pull", "never",
                         "--entrypoint", "", api_svc, "/usr/local/bin/clickhouse_migrator"],
                        timeout=timeout,
                        check=False,
                    )
                    migrator_name = f"{api_svc}:clickhouse_migrator"
                if migration.returncode != 0:
                    raise UpgradeError(
                        f"PostgreSQL migration failed: {self._safe_service_failure(migration)}"
                    )
                services = [migrator_name]
            else:
                proxies = self._up_existing(selected, timeout, exact=True)
                self._wait_services(proxies, timeout)
                migration = self.compose(
                    ["run", "--rm", "--no-deps", "--pull", "never", "clickhouse-migrate"],
                    timeout=timeout,
                    check=False,
                )
                if migration.returncode != 0:
                    raise UpgradeError(
                        f"ClickHouse migration failed: {self._safe_service_failure(migration)}"
                    )
                services = [*proxies, "clickhouse-migrate"]
        elif role == "ingest":
            if "ingest-edge" in selected:
                self._lb_hook("drain", require_lb_hooks)
            try:
                if "vector" in selected:
                    if legacy_transition_rollout:
                        self._quiesce_legacy_vector_for_transition(min(timeout, 300))
                        self._retire_legacy_managed_vector_config()
                        # The legacy topology has no stable Vector namespace
                        # anchor. Canonical Vector and its tap both use
                        # network_mode: service:vector-netns, while the normal
                        # ingest rollout deliberately uses --no-deps. Create
                        # and gate that new dependency after the old Vector is
                        # drained, before either canonical process can start.
                        if self._service_exists("vector-netns"):
                            self.compose([
                                "up", "-d", "--no-deps", "--pull", "never",
                                "vector-netns",
                            ], timeout=timeout)
                            self._wait_container("vector-netns", timeout)
                    else:
                        if "ingest-edge" in selected:
                            # NAN-5488: no new events while Vector drains.
                            self._close_ingest_edge()
                        else:
                            # NAN-5566: a single node closes at its nginx.
                            self._close_single_node_ingest()
                        if "vector" in self._netns_detached(["vector"]):
                            eprint(
                                "note: vector is already detached from vector-netns; skipping "
                                "drain so it can be recreated onto the live namespace"
                            )
                        else:
                            self._drain_vector(min(timeout, 300))
                        self._vector_drained_for_rollout = True
                        # NAN-5250 / NAN-5525: the namespace anchor publishes
                        # Vector's ports: the monitoring host scrapes :9598
                        # through it, and from 2.0.30 Vector native :6000
                        # moves off loopback to the ingest interface (mTLS,
                        # NAN-5515). Not only with monitoring on: `up -d`
                        # recreates it whenever its definition changed (a
                        # no-op otherwise); stop the already-drained Vector
                        # BEFORE recreating vector-netns so the anchor swap
                        # never severs a running Vector's network namespace.
                        if self._service_expected("vector-netns"):
                            netns_recreate = self._recreate_args(["vector-netns"])
                            will_recreate_netns = bool(netns_recreate) or self._service_config_changed("vector-netns")
                            if will_recreate_netns:
                                self._stop_vector_before_recreate(timeout, already_drained=True)
                            self.compose([
                                "up", "-d", "--no-deps", "--pull", "never",
                                *netns_recreate, "vector-netns",
                            ], timeout=timeout)
                            self._wait_container("vector-netns", timeout)
                            if will_recreate_netns:
                                self._vector_netns_recreated = True
                elif "nanostore-edge" in selected and self._service_expected("vector-netns"):
                    netns_recreate = self._recreate_args(["vector-netns"])
                    will_recreate_netns = bool(netns_recreate) or self._service_config_changed("vector-netns")
                    self.compose([
                        "up", "-d", "--no-deps", "--pull", "never",
                        *netns_recreate, "vector-netns",
                    ], timeout=timeout)
                    self._wait_container("vector-netns", timeout)
                    if will_recreate_netns:
                        self._vector_netns_recreated = True
                reopened: list[dict[str, Any] | None] = []
                services = self._up_ingest_services(
                    selected, timeout, exact=True,
                    on_vector_ready=lambda: reopened.append(self._reopen_ingest_edge()),
                )
                # Also when Vector was not restarted (or a reopen is pending).
                ingest_edge_closure = (reopened[0] if reopened else None) or self._reopen_ingest_edge()
                if "ingest-edge" in services:
                    route_probe = self.smoke_ingest(f"nano-rollout-{uuid.uuid4()}")
                if "ingest-edge" in services:
                    self._lb_hook("rejoin", require_lb_hooks)
            except UpgradeError as error:
                self._reopen_after_failure()
                if "ingest-edge" in selected:
                    raise self._left_drained(error) from error
                raise
            except BaseException:
                self._reopen_after_failure()
                raise
            finally:
                self._vector_drained_for_rollout = False
                self._vector_netns_recreated = False
        elif role == "monitoring":
            # NAN-5250: Prometheus and Grafana carry no nano state; recreate
            # whatever this host runs and wait for it to be up.
            services = self._up_existing(selected, timeout, exact=True)
            # NAN-5434: on a single node the monitoring profile also runs
            # node-exporter (a cluster rolls it with every role, below).
            if not getattr(self, "role_env", None) and not self._monitoring_enabled():
                services += self._up_existing(
                    self._running_services(["node-exporter"]), timeout, exact=True,
                )
            if services:
                self._wait_services(services, timeout)
        elif role == "app":
            drained = False
            if not legacy_transition_rollout and getattr(self, "storage_engine", "clickhouse") != "nanostore":
                # NAN-5564: before the new api renders the Vector config.
                try:
                    self._restart_vector_for_pipeline_change(timeout)
                except BaseException:
                    self._reopen_after_failure()
                    raise
            try:
                drained = self._drain_app_host(selected)
                services = self._up_app_services(selected, timeout, exact=True)
                if any(service in APP_EDGE_SERVICES for service in services):
                    dependency_probe = self._wait_app_readiness(services, timeout)
                else:
                    self._wait_services(services, timeout)
                if drained:
                    self._rejoin_app_host()
            except UpgradeError as error:
                # NAN-5566: the Vector restart above closed this single node's
                # ingest; a failed app rollout must not leave it closed.
                self._reopen_single_node_after_failure()
                if drained or "nginx" in selected and int(
                    (getattr(self, "role_env", None) or {}).get("NANO_APP_HOST_COUNT", "1") or "1"
                ) >= 2:
                    raise self._left_drained(error) from error
                raise
            except BaseException:
                self._reopen_single_node_after_failure()
                raise
        # NAN-5250: node-exporter (with a monitoring host) runs on every host
        # beside whatever role this is; bring it to the target definition too.
        if role != "migration" and self._monitoring_enabled() and self._service_expected("node-exporter"):
            self.compose(
                ["up", "-d", "--no-deps", "--pull", "never",
                 *self._recreate_args(["node-exporter"]), "node-exporter"],
                timeout=timeout,
            )
            services = [*services, "node-exporter"]
        # NAN-5408: a single node's metrics edge (docker-compose.metrics-expose.yml)
        # belongs to no role; bring it, and the node-exporter it runs, to the
        # target definition with the app role, as install.sh would.
        if (
            role == "app"
            and not getattr(self, "role_env", None)
            and METRICS_EXPOSE_OVERLAY in (getattr(self, "env", None) or {}).get("NANO_COMPOSE_OVERLAYS", "").split()
            and self._service_exists("metrics-edge")
        ):
            edge = ["node-exporter", "metrics-edge"]
            self.compose(
                ["up", "-d", "--no-deps", "--pull", "never", *self._recreate_args(edge), *edge],
                timeout=timeout,
            )
            self._wait_services(edge, timeout)
            services = [*services, *[s for s in edge if s not in services]]
        result = {"services": services}
        if role == "app" and any(service in APP_EDGE_SERVICES for service in services):
            result["dependency_probe"] = dependency_probe
        elif role == "ingest" and "ingest-edge" in services:
            result["route_probe"] = route_probe
        if role == "ingest" and ingest_edge_closure is not None:
            result["ingest_edge_closure"] = ingest_edge_closure
        if role == "ingest" and ingest_edge_reconciled.get("reconciled"):
            result["ingest_edge_reconciled"] = ingest_edge_reconciled
        return self._with_lb_hooks(result)

    def _inspect_service_state(
        self, service: str, container: str | None = None,
    ) -> dict[str, Any]:
        """NAN-6292: inspect a service container's running/OOM/restart state
        using `compose ps -a -q` so an exited or restarting container is still
        diagnosed accurately instead of disappearing. Pass `container` during
        settle polls to avoid re-parsing the Compose model on every tick."""
        if container is None:
            ps = self.compose(["ps", "-a", "-q", service], timeout=30)
            containers = [line.strip() for line in (ps.stdout or "").splitlines() if line.strip()]
            if len(containers) != 1 or not re.fullmatch(r"[0-9a-f]{12,64}", containers[0]):
                raise UpgradeError(
                    f"post-verify stability check failed for {service}: container is not uniquely present"
                )
            container = containers[0]
        fmt = (
            "{{.State.Status}}\t{{.State.ExitCode}}\t{{.State.OOMKilled}}\t"
            "{{.RestartCount}}\t{{.State.StartedAt}}\t"
            "{{if .State.Health}}{{.State.Health.Status}}{{end}}\t{{.HostConfig.Memory}}"
        )
        result = self.runner.run(
            ["docker", "inspect", "--format", fmt, container],
            timeout=20,
            check=False,
        )
        if result.returncode != 0:
            raise UpgradeError(
                f"post-verify stability check failed for {service}: "
                f"could not inspect container {container}"
            )
        raw = (result.stdout or "").strip().splitlines()
        fields = (raw[-1] if raw else "").split("\t")
        if len(fields) < 5:
            raise UpgradeError(
                f"post-verify stability check failed for {service}: "
                "unexpected docker inspect output"
            )
        fields += [""] * max(0, 7 - len(fields))
        try:
            exit_code = int(fields[1]) if fields[1] else 0
        except ValueError:
            exit_code = 0
        try:
            restart_count = int(fields[3]) if fields[3] else 0
        except ValueError:
            restart_count = 0
        try:
            mem_bytes = int(fields[6]) if fields[6] else 0
        except ValueError:
            mem_bytes = 0
        return {
            "service": service,
            "container": container,
            "status": fields[0],
            "exit_code": exit_code,
            "oom_killed": fields[2].lower() == "true",
            "restart_count": restart_count,
            "started_at": fields[4],
            "health": fields[5],
            "memory_limit_bytes": mem_bytes,
        }

    def _verify_container_stability(self, services: Sequence[str], timeout: int) -> dict[str, Any]:
        """NAN-6292: verify expected containers remain stable without OOM kills,
        exit-code-137 SIGKILLs, or post-boot restart loops through a short
        settle window after health checks pass."""
        checked = list(dict.fromkeys(services))
        if not checked:
            return {"checked": [], "settle_seconds": 0, "restart_counts": {}}

        def resolve_api_floor() -> int:
            if hasattr(self, "install_dir") and (self.install_dir / RESOURCE_SIZING_SCRIPT).is_file():
                return self._api_mem_floor_mib()
            return API_MEM_FLOOR_MIB

        def fail_if_unstable(
            service: str, state: dict[str, Any], baseline_state: dict[str, Any] | None = None,
            settle: int = 0,
        ) -> None:
            failure = _container_stability_failure(
                service,
                state,
                baseline=baseline_state,
                settle_seconds=settle,
                api_floor_resolver=resolve_api_floor,
            )
            if failure is not None:
                raise UpgradeError(failure)

        baseline: dict[str, dict[str, Any]] = {}
        for service in checked:
            state = self._inspect_service_state(service)
            fail_if_unstable(service, state)
            baseline[service] = state
        settle_seconds = min(
            self._env_seconds("NANO_POST_VERIFY_SETTLE_SECONDS", POST_VERIFY_SETTLE_SECONDS, maximum=300),
            max(0, int(timeout)),
        )
        latest = dict(baseline)
        if settle_seconds > 0:
            deadline = time.monotonic() + settle_seconds
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(POST_VERIFY_POLL_SECONDS, remaining))
                for service in checked:
                    state = self._inspect_service_state(
                        service, container=baseline[service]["container"],
                    )
                    fail_if_unstable(service, state, baseline[service], settle_seconds)
                    latest[service] = state
        return {
            "checked": checked,
            "settle_seconds": settle_seconds,
            "restart_counts": {service: latest[service]["restart_count"] for service in checked},
        }

    def post_verify(self, target: str, timeout: int) -> dict[str, Any]:
        if getattr(self, "_legacy_bridge_rollout", False):
            return self._post_verify_legacy_bridge(target, timeout)
        prefix = self.env.get("NANO_IMAGE_PREFIX", "ghcr.io/nano-rs/nano")
        images = self.compose(["config", "--images"], timeout=60).stdout.split()
        first_party = [image for image in images if image.startswith(f"{prefix}-")]
        wrong = [image for image in first_party if not image.endswith(f":{target}")]
        if wrong or ("app" in self.roles and not first_party):
            raise UpgradeError("rendered first-party image references do not all use the target release")
        expected: list[str] = []
        if "app" in self.roles:
            expected.extend(service for service in APP_SERVICES if self._service_expected(service))
        if "ingest" in self.roles:
            expected.extend(service for service in ROLE_SERVICES["ingest"] if self._service_expected(service))
        if "postgres" in self.roles and self._service_exists(self.pg_service):
            expected.append(self.pg_service)
        if "clickhouse" in self.roles and self._service_exists("clickhouse"):
            expected.append("clickhouse")
        if "keeper" in self.roles and self._service_exists("keeper"):
            expected.append("keeper")
        self._wait_services(expected, timeout)
        service_version = "unavailable"
        if "app" in self.roles:
            health = self._probe_app_route()
            service_version = str(health.get("version", "unavailable"))
        stability = self._verify_container_stability(expected, timeout)
        return {
            "release": target,
            "service_version": service_version,
            "first_party_images": first_party,
            "container_stability": stability,
        }

    def _single_node_tls_edge(self) -> bool:
        """NAN-5511: the single-node nginx serves HTTPS on :443 and only
        301-redirects :80, so loopback probes must use https (the certificate
        names the public host, so they skip verification). Same rule as
        install.sh (NAN-5124): the TLS overlay on a single node; a role-split
        host never composes NANO_COMPOSE_OVERLAYS."""
        if getattr(self, "role_env", None):
            return False
        overlays = (getattr(self, "env", None) or {}).get("NANO_COMPOSE_OVERLAYS", "")
        return TLS_OVERLAY in overlays.split()

    def running_first_party_versions(self) -> list[str]:
        """NAN-5969: one release tag per first-party nano service, read from
        the live containers by SERVICE name (not .env, and not by image
        repository: nano-api, vector-tap and agentlane-gate share one).

        Every long-running first-party service this host is configured to
        run adds the tag of its running container, or "" when it has no
        running container or runs an image outside this install's prefix or
        without a tag. Any other running first-party container (for example
        one left from a disabled profile) adds its tag too, so a stale one
        still refuses. One-shot services (`restart: "no"`, the migrator) and
        services scaled to zero are not expected to run."""
        prefix = self.env.get("NANO_IMAGE_PREFIX") or "ghcr.io/nano-rs/nano"

        def first_party_tag(image: str) -> str:
            if not image.startswith(f"{prefix}-"):
                return ""
            reference = image.split("@", 1)[0]
            _, separator, tag = reference.rpartition(":")
            return tag if separator and "/" not in tag else ""

        config = json.loads(self.compose(["config", "--format", "json"], timeout=60).stdout)
        services = config.get("services") if isinstance(config, dict) else None
        project = str(config.get("name") or "") if isinstance(config, dict) else ""
        if not isinstance(services, dict) or not project:
            raise UpgradeError("could not read the configured Compose project and services")
        expected: list[str] = []
        for name, spec in services.items():
            if not isinstance(spec, dict) or not str(spec.get("image", "")).startswith(f"{prefix}-"):
                continue
            if str(spec.get("restart", "")).strip() == "no":
                continue
            deploy = spec.get("deploy")
            replicas = deploy.get("replicas") if isinstance(deploy, dict) else None
            if replicas is None:
                replicas = spec.get("scale")
            try:
                if replicas is not None and int(replicas) == 0:
                    continue
            except (TypeError, ValueError):
                pass
            if name == "vector-tap" and not self.env.get("NANO_VECTOR_TAP_TOKEN"):
                continue
            expected.append(str(name))
        running: dict[str, list[str]] = {}
        for line in self.compose(
            [
                "--profile", "*", "ps", "--status", "running",
                "--format", "{{.Project}}\t{{.Service}}\t{{.Image}}",
            ],
            timeout=30,
        ).stdout.splitlines():
            # `compose ps` selects by this install's com.docker.compose.project
            # label; the row's project is checked again so a container of any
            # other project never counts as one of this install's services.
            fields = line.strip().split("\t")
            if len(fields) != 3 or not fields[1]:
                continue
            row_project, service, image = (field.strip() for field in fields)
            if row_project != project:
                continue
            running.setdefault(service, []).append(image)
        versions: list[str] = []
        for service in expected:
            images = running.get(service) or [""]
            versions.extend(first_party_tag(image) for image in images)
        for service, images in running.items():
            if service in expected:
                continue
            versions.extend(
                first_party_tag(image) for image in images if image.startswith(f"{prefix}-")
            )
        return versions

    def _probe_app_route(self) -> dict[str, Any]:
        internal_scheme = "https" if self.role_env.get("NANO_PRIVATE_TLS") == "true" else "http"
        legacy_bridge = getattr(self, "_legacy_bridge_rollout", False)
        if legacy_bridge:
            nginx_url = "https://127.0.0.1:443/api/users/me"
        elif self._single_node_tls_edge():
            # NAN-5511: verification is skipped for https URLs below.
            nginx_url = "https://127.0.0.1:443/api/health"
        else:
            nginx_url = "http://127.0.0.1:80/api/health"
        public_edge = (
            "nginx" if self._service_exists("nginx")
            else ("lb" if self._service_exists("lb") else "nginx")
        )
        routes = [
            (public_edge, nginx_url),
            ("app-internal-edge", f"{internal_scheme}://127.0.0.1:3000/health"),
        ]
        routes = [(service, url) for service, url in routes if self._service_exists(service)]
        if not routes:
            raise UpgradeError("app role has no routable application edge")
        results: dict[str, dict[str, Any]] = {}
        for service, url in routes:
            if legacy_bridge and service == "nginx":
                # The preserved legacy nginx has no routed health endpoint.
                # Its authenticated /api/users/me route deterministically
                # returns 401 without a session, proving nginx -> API routing
                # without putting credentials into a process argument.
                probe = (
                    'response="$(wget -S -O /dev/null --no-check-certificate "$1" 2>&1 || true)"; '
                    'if ! printf "%s\\n" "$response" | grep -Eq '
                    "'HTTP/[0-9.]+ 401 Unauthorized'; then "
                    'printf "%s\\n" "$response" >&2; exit 1; fi; '
                    "printf '%s\\n' '{\"status\":\"healthy\",\"route_status\":401}'"
                )
            else:
                probe = (
                    'case "$1" in https://*) insecure=true ;; *) insecure=false ;; esac; '
                    'if command -v wget >/dev/null 2>&1; then '
                    '  if [ "$insecure" = true ]; then wget -qO- --no-check-certificate "$1"; '
                    '  else wget -qO- "$1"; fi; '
                    'elif command -v curl >/dev/null 2>&1; then '
                    '  if [ "$insecure" = true ]; then curl -kfsS "$1"; '
                    '  else curl -fsS "$1"; fi; '
                    'else echo "app edge has no HTTP client" >&2; exit 127; fi'
                )
            result = self.compose(
                ["exec", "-T", service, "sh", "-ec", probe, "nano-upgrade", url],
                timeout=30, check=False,
            )
            if result.returncode != 0:
                lines = [line.strip() for line in result.stderr.splitlines() if line.strip()]
                detail = lines[-1][:300] if lines else f"probe exited {result.returncode}"
                raise UpgradeError(f"{service} routed API probe failed: {detail}")
            health = json_object(
                json.loads(result.stdout), f"{service} routed API health response",
            )
            if health.get("status") not in {"ok", "healthy"}:
                raise UpgradeError(f"{service} routed API health response is not healthy")
            results[service] = health
        primary = results.get("nginx") or results.get("lb") or results["app-internal-edge"]
        return {**primary, "routes": results}

    def smoke_ingest(self, marker: str) -> dict[str, Any]:
        spool_svc = self._spool_service_name()
        is_nanostore = (
            getattr(self, "storage_engine", "clickhouse") == "nanostore"
            and not self._service_exists("vector")
            and self._service_exists(spool_svc)
        )
        if "ingest" not in self.roles or (not self._service_exists("vector") and not is_nanostore):
            raise UpgradeError("smoke ingest must run on an ingest host")
        if is_nanostore:
            # nano-spool authenticates NANO_INGEST_TOKEN and NANO_INGEST_TOKENS (VECTOR_AUTH_TOKEN),
            # never ClickHouse-era NANO_PLATFORM_INGEST_TOKEN (which remains in .env for rollback).
            token = (
                self.env.get("NANO_INGEST_TOKEN", "")
                or self.env.get("VECTOR_AUTH_TOKEN", "")
                or self.env.get("NANO_PLATFORM_INGEST_TOKEN", "")
            )
        else:
            token = self.env.get("NANO_PLATFORM_INGEST_TOKEN", "")
            if not token and self.env.get("NANO_INGEST_STATIC_FALLBACK") == "true":
                token = self.env.get("VECTOR_AUTH_TOKEN", "")
            if not token and getattr(self, "_legacy_bridge_rollout", False):
                # The preserved 0.1.703 layout predates the v2 platform-token
                # fields; its authenticated ingest contract is VECTOR_AUTH_TOKEN.
                token = self.env.get("VECTOR_AUTH_TOKEN", "")
        if not token:
            if is_nanostore:
                raise UpgradeError(
                    "smoke ingest on nano/spool requires NANO_INGEST_TOKEN or VECTOR_AUTH_TOKEN"
                )
            raise UpgradeError(
                "smoke ingest requires NANO_PLATFORM_INGEST_TOKEN, or VECTOR_AUTH_TOKEN "
                "on an explicitly static-fallback deployment"
            )
        edge_service = (
            "ingest-edge" if self._service_exists("ingest-edge")
            else ("nginx" if self._service_exists("nginx")
                  else ("lb" if self._service_exists("lb") else "nginx"))
        )
        if not self._service_exists(edge_service):
            raise UpgradeError("ingest role has no routable ingest edge")
        edge_port = "18080" if edge_service == "lb" else "80"
        payload = json.dumps({"source_type": "nano_upgrade_smoke", "message": marker, "timestamp": utc_now()})
        script = (r'''
IFS= read -r nano_smoke_token
[ -n "$nano_smoke_token" ] || { echo "smoke ingest credential is empty" >&2; exit 1; }
umask 077
auth_file=$(mktemp)
trap 'rm -f "$auth_file"' EXIT HUP INT TERM
printf 'Authorization: Bearer %s\n' "$nano_smoke_token" >"$auth_file"
if command -v curl >/dev/null 2>&1; then
  case "$2" in
    https://*)
      env -u NANO_PLATFORM_INGEST_TOKEN -u VECTOR_AUTH_TOKEN curl -kfsS \
        -H @"$auth_file" -H "Content-Type: application/json" --data "$1" "$2" >/dev/null
      ;;
    *)
      env -u NANO_PLATFORM_INGEST_TOKEN -u VECTOR_AUTH_TOKEN curl -fsS \
        -H @"$auth_file" -H "Content-Type: application/json" --data "$1" "$2" >/dev/null
      ;;
  esac
elif command -v nc >/dev/null 2>&1; then
  case "$2" in https://*) echo "ingest edge has no TLS HTTP client" >&2; exit 127 ;; esac
  response=$(
    printf "POST /ingest HTTP/1.0\r\nHost: 127.0.0.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s" \
      "$nano_smoke_token" "${#1}" "$1" | \
      env -u NANO_PLATFORM_INGEST_TOKEN -u VECTOR_AUTH_TOKEN nc 127.0.0.1 __EDGE_PORT__
  )
  status=$(printf '%s\n' "$response" | sed -n '1p')
  case "$status" in *" 2"??*) ;; *) echo "ingest edge smoke returned: $status" >&2; exit 1 ;; esac
elif command -v bash >/dev/null 2>&1; then
  case "$2" in https://*) echo "ingest edge has no TLS HTTP client" >&2; exit 127 ;; esac
  printf '%s\n%s\n' "$nano_smoke_token" "$1" | \
    env -u NANO_PLATFORM_INGEST_TOKEN -u VECTOR_AUTH_TOKEN bash -ec '
IFS= read -r token
IFS= read -r payload
exec 3<>/dev/tcp/127.0.0.1/__EDGE_PORT__
printf "POST /ingest HTTP/1.0\r\nHost: 127.0.0.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s" \
  "$token" "${#payload}" "$payload" >&3
IFS= read -r status <&3
case "$status" in *" 2"??*) exit 0 ;; *) echo "ingest edge smoke returned: $status" >&2; exit 1 ;; esac
'
else
  echo "no HTTP client is available for the ingest edge smoke" >&2
  exit 127
fi
''').replace("__EDGE_PORT__", edge_port)
        if getattr(self, "_legacy_bridge_rollout", False):
            ingest_url = "https://127.0.0.1:443/ingest/"
        elif edge_service == "lb":
            ingest_url = "http://127.0.0.1:18080/ingest"
        elif self._single_node_tls_edge():
            # NAN-5511: :80 only 301s here; curl -f counts a 301 as success.
            ingest_url = "https://127.0.0.1:443/ingest"
        else:
            ingest_url = "http://127.0.0.1:80/ingest"
        # NAN-5419: a single host has no consumer/edge readiness gate, and a
        # resumed run may get here while a just-recreated Vector is still
        # compiling: wait for it, then retry "not listening yet" answers.
        # Bounded by NodeExecutor.smoke_ingest's remote timeout.
        started = time.monotonic()
        if is_nanostore:
            self._wait_container(spool_svc, min(VECTOR_READY_MAX_SECONDS, 120))
            deadline = time.monotonic() + VECTOR_READY_BASE_SECONDS
        elif self._service_exists("vector-config-consumer"):
            deadline = started + VECTOR_READY_MAX_SECONDS
        else:
            self._wait_vector_ready(VECTOR_READY_MAX_SECONDS)
            # Vector is up: anything still 502 clears within the base window.
            deadline = time.monotonic() + VECTOR_READY_BASE_SECONDS
        attempts = 0
        while True:
            attempts += 1
            result = self.compose(
                ["exec", "-T", edge_service, "sh", "-ec", script, "nano-upgrade", payload,
                 ingest_url],
                timeout=30, input_text=token + "\n", check=False,
            )
            if result.returncode == 0:
                return {"marker": marker, "accepted": True, "attempts": attempts}
            raw = f"{result.stdout or ''}\n{result.stderr or ''}".replace(token, "[REDACTED]")
            lines = [line.strip() for line in raw.splitlines() if line.strip()]
            detail = lines[-1][:300] if lines else f"process exited {result.returncode}"
            retryable = (
                result.returncode in SMOKE_RETRYABLE_CURL_EXITS
                or bool(SMOKE_RETRYABLE_RE.search(raw))
            )
            if not retryable or time.monotonic() >= deadline:
                break
            time.sleep(3)
        waited = int(time.monotonic() - started)
        raise UpgradeError(
            f"ingest smoke through {edge_service} failed after {attempts} attempt(s) "
            f"in {waited}s (exit {result.returncode}): {detail}"
        )

    def smoke_search(self, marker: str, timeout: int) -> dict[str, Any]:
        if getattr(self, "storage_engine", "clickhouse") == "nanostore" and "clickhouse" not in self.roles:
            spool_svc = self._spool_service_name()
            search_svc = (
                "nanosiem-search"
                if (self._service_exists("nanosiem-search") and not self._service_exists("nano-search"))
                else "nano-search"
            )
            deadline = time.monotonic() + min(timeout, 120)
            last_err = "nano/spool readiness check not run"
            while time.monotonic() < deadline:
                ocsf_res = self.compose(
                    ["exec", "-T", spool_svc, "curl", "-fsS", "http://127.0.0.1:18080/readyz"],
                    timeout=15, check=False,
                )
                search_res = self.compose(
                    ["exec", "-T", search_svc, "curl", "-fsS", "http://127.0.0.1:3002/health"],
                    timeout=15, check=False,
                )
                if ocsf_res.returncode == 0 and search_res.returncode == 0:
                    return {"marker": marker, "engine": "nanostore", "ready": True}
                last_err = (ocsf_res.stderr or search_res.stderr or "service not ready").strip()[:200]
                time.sleep(2)
            raise UpgradeError(f"nano/spool smoke readiness failed: {last_err}")
        if "clickhouse" not in self.roles:
            raise UpgradeError("smoke search must run on a ClickHouse host")
        profile = self.env.get("NANO_SCHEMA_PROFILE", "udm")
        table = "ocsf_logs" if profile == "ocsf" else "logs"
        cluster = self.role_env.get("CLICKHOUSE_CLUSTER", self.env.get("CLICKHOUSE_CLUSTER", ""))
        source = f"nanosiem.{table}"
        if cluster:
            safe_name(cluster, "ClickHouse cluster")
            source = f"clusterAllReplicas('{cluster}', nanosiem.{table})"
        deadline = time.monotonic() + min(timeout, 120)
        while time.monotonic() < deadline:
            count = self._ch_query(
                f"SELECT count() FROM {source} WHERE timestamp > now()-INTERVAL 10 MINUTE "
                f"AND position(message,'{marker}') > 0"
            )
            if count not in {"", "0"}:
                return {"marker": marker, "rows": int(count)}
            time.sleep(2)
        raise UpgradeError("smoke marker did not become searchable after ingest")

    def siem_health(self) -> dict[str, Any]:
        if "postgres" not in self.roles:
            raise UpgradeError("SIEM Health verification must run on the PostgreSQL host")
        present = self._pg_query(
            "SELECT CASE WHEN to_regclass('siem_health_reports') IS NULL "
            "THEN 'false' ELSE 'true' END"
        )
        if present != "true":
            return {"status": "not-present", "findings": []}
        encoded = self._pg_query(
            "SELECT COALESCE((SELECT json_build_object("
            "'id',id::text,'status',overall_status,'score',overall_score,"
            "'created_at',created_at,'findings',recommendations,"
            # NAN-5958: the failing rules behind the recovered-rules finding.
            "'rule_failures',(metrics::jsonb)->'detection'->'failing_rules',"
            "'rule_failures_total',(metrics::jsonb)->'detection'->'failing_rules_total',"
            # NAN-6012: dimension scores and which dimensions had no data.
            "'dimensions',json_build_object('ingestion',ingestion_score,'parsing',parsing_score,"
            "'enrichment',enrichment_score,'detection',detection_score,'alerting',alerting_score),"
            "'no_data_marker',(metrics::jsonb)->'no_data_dimensions',"
            "'no_data_legacy',json_build_object("
            "'parsing_field_coverage',CASE WHEN jsonb_typeof((metrics::jsonb)->'parsing'->'field_coverage')='array' "
            "THEN jsonb_array_length((metrics::jsonb)->'parsing'->'field_coverage') END,"
            "'parsing_invariant_violations',CASE WHEN jsonb_typeof((metrics::jsonb)->'parsing'->'lowercase_invariant_violations')='array' "
            "THEN jsonb_array_length((metrics::jsonb)->'parsing'->'lowercase_invariant_violations') "
            # Written before NAN-1643: no list, which the product reads as empty.
            "WHEN jsonb_typeof((metrics::jsonb)->'parsing')='object' "
            "AND NOT ((metrics::jsonb)->'parsing' ? 'lowercase_invariant_violations') THEN 0 END,"
            "'enrichment_events_24h',(metrics::jsonb)->'enrichment'->'total_events_24h'))::text "
            "FROM siem_health_reports ORDER BY created_at DESC LIMIT 1),"
            "'{\"status\":\"no-report-yet\",\"findings\":[]}')"
        )
        try:
            snapshot = json_object(json.loads(encoded), "latest SIEM Health report")
        except json.JSONDecodeError as error:
            raise UpgradeError("latest SIEM Health report is invalid JSON") from error
        # Validate before the snapshot is admitted to the append-only journal.
        siem_health_finding_signatures(snapshot)
        return normalize_dimension_evidence(trim_rule_failures(snapshot))

    def clickhouse_error_counters(self) -> dict[str, Any]:
        """NAN-5528: this ClickHouse's `system.errors` totals for the error
        classes behind SIEM Health's error-counter findings. The age is
        computed by ClickHouse, so coordinator clock skew cannot move an
        occurrence in or out of the rollout window."""
        if "clickhouse" not in self.roles:
            raise UpgradeError("ClickHouse error counters must be read on a ClickHouse host")
        names = ", ".join(f"'{name}'" for name in TRANSIENT_ERROR_NAMES)
        output = self._ch_query(
            "SELECT name, sum(value), "
            "toUInt64(greatest(0, dateDiff('second', max(last_error_time), now()))) "
            f"FROM system.errors WHERE name IN ({names}) GROUP BY name",
            timeout=60,
        )
        counters: dict[str, dict[str, int]] = {}
        for line in output.splitlines():
            parts = line.split("\t")
            if (
                len(parts) != 3 or parts[0] not in TRANSIENT_ERROR_NAMES
                or not parts[1].isdigit() or not parts[2].isdigit()
            ):
                raise UpgradeError("ClickHouse system.errors returned an unexpected row")
            counters[parts[0]] = {"value": int(parts[1]), "age_seconds": int(parts[2])}
        # A dictionary that still cannot load (or whose last reload hit the
        # memory limit) means the errors have not really stopped: a reload
        # LIFETIME can be longer than the quiet period.
        failed = self._ch_query(
            "SELECT count() FROM system.dictionaries WHERE "
            "status IN ('FAILED', 'FAILED_AND_RELOADING') OR "
            "(status != 'NOT_LOADED' AND position(last_exception, 'MEMORY_LIMIT_EXCEEDED') > 0)",
            timeout=60,
        )
        if not failed.isdigit():
            raise UpgradeError("ClickHouse system.dictionaries returned an unexpected count")
        counters[FAILED_DICTIONARIES_KEY] = int(failed)
        return counters

    def postgres_now(self) -> dt.datetime:
        """NAN-6046: PostgreSQL's own clock (rule errors are stamped on it)."""
        if "postgres" not in self.roles:
            raise UpgradeError("PostgreSQL's clock must be read on the PostgreSQL host")
        moment = _parse_report_time(self._pg_query("SELECT to_json(now())#>>'{}'", timeout=30))
        if moment is None:
            raise UpgradeError("PostgreSQL returned an invalid time")
        return moment

    def clickhouse_now(self) -> dt.datetime:
        """NAN-5976: ClickHouse's own clock, to record rollout windows on it."""
        if "clickhouse" not in self.roles:
            raise UpgradeError("ClickHouse's clock must be read on a ClickHouse host")
        value = self._ch_query("SELECT toUnixTimestamp(now())", timeout=30).strip()
        if not value.isdigit() or int(value) <= 0:
            raise UpgradeError("ClickHouse returned an invalid time")
        return dt.datetime.fromtimestamp(int(value), tz=dt.timezone.utc)

    def record_upgrade_rollout_windows(self, run_id: str, record: dict[str, Any]) -> dict[str, Any]:
        """NAN-5976: store this run's rollout windows for SIEM Health."""
        if "postgres" not in self.roles:
            raise UpgradeError("upgrade rollout windows must be recorded on the PostgreSQL host")
        statement = rollout_windows_sql(run_id, record)
        present = self._pg_query(
            "SELECT CASE WHEN to_regclass('upgrade_rollout_windows') IS NULL "
            "THEN 'false' ELSE 'true' END"
        )
        if present != "true":
            return {"recorded": 0, "reason": "this release has no upgrade_rollout_windows table"}
        self._pg_query(statement)
        # What is stored for the run (a frozen or already-scored run gets no
        # new rows; the statement itself never fails for that).
        stored = self._pg_query(
            f"SELECT count(*) FROM upgrade_rollout_windows WHERE run_id = '{run_id}'"
        )
        if not stored.isdigit():
            raise UpgradeError("PostgreSQL returned an invalid window count")
        return {"recorded": int(stored)}

    def request_siem_health_report(self) -> dict[str, Any]:
        """NAN-5497: ask for a fresh SIEM Health report. The report needs an
        admin session over the API, which the upgrade does not hold; the
        leader jobs scheduler runs one 5 minutes after it starts, so a
        restart of this host's jobs service is the credential-free trigger."""
        if "app" not in self.roles:
            return {"host": self.host_name, "restarted": False}
        jobs_svc = next((s for s in ("nano-jobs", "nanosiem-jobs") if self._service_exists(s)), None)
        if jobs_svc is None:
            return {"host": self.host_name, "restarted": False}
        # NAN-6046: the explicit timeout lets the jobs drain release its claims.
        result = self.compose(
            ["restart", "--timeout", str(JOBS_STOP_TIMEOUT_SECONDS), jobs_svc], timeout=180, check=False,
        )
        if result.returncode != 0:
            detail = [line.strip() for line in (result.stderr or "").splitlines() if line.strip()]
            raise UpgradeError(
                f"cannot restart {jobs_svc} to request a SIEM Health report: "
                + (detail[-1][:300] if detail else f"exit {result.returncode}")
            )
        return {"host": self.host_name, "restarted": True}

    def audit(self, run_id: str, action: str, success: bool, details: dict[str, Any]) -> None:
        journal = Journal(self.install_dir)
        journal.ensure_directory()
        audit_path = journal.directory / "audit.jsonl"
        record = {
            "at": utc_now(), "action": action, "run_id": run_id, "success": success,
            "details": details,
        }
        encoded = json.dumps(record, sort_keys=True, separators=(",", ":"))
        secure_append_line(audit_path, encoded, "upgrade audit log")

    def rollback_preflight(self, previous: str, target: str) -> list[Check]:
        checks: list[Check] = []
        current = canonical_version(self.env_file.values().get("NANO_VERSION", ""))
        checks.append(Check(
            "rollback-version", current in {previous, target},
            f"current {current}; expected {target} or idempotent {previous}", self.host_name,
        ))
        render_env = dict(self._compose_subprocess_env(None) or os.environ)
        render_env["NANO_VERSION"] = previous
        try:
            images = self.compose(["config", "--images"], timeout=60, env=render_env).stdout.split()
            missing: list[str] = []
            for image in images:
                result = self.runner.run(
                    ["docker", "image", "inspect", image], timeout=30, check=False,
                )
                if result.returncode != 0:
                    missing.append(image)
            checks.append(Check(
                "rollback-images", not missing,
                "all previous-version images are locally available"
                if not missing else f"missing previous images: {', '.join(sorted(set(missing)))}",
                self.host_name,
            ))
        except UpgradeError as error:
            checks.append(Check("rollback-images", False, str(error), self.host_name))
        secret_check = self._rollback_cluster_secret_check()
        if secret_check is not None:
            checks.append(secret_check)
        return checks

    def _rollback_cluster_secret_check(self) -> Check | None:
        """NAN-5472: a release before v2.0.28 renders remote_servers without
        the cluster secret, and a server without it refuses the secret hops of
        every server that still has it. Rolling a cluster in secret mode back
        host by host therefore recreates exactly that mixed state. Refused on
        every ClickHouse host whose shared .env or rendered config is in
        secret mode (the coordinator runs this on every host, so one is enough).
        """
        role_env = getattr(self, "role_env", None)
        if not role_env or "clickhouse" not in role_env.get("NANO_ROLE_PROFILES", "").split(","):
            return None
        env_mode = self.env_file.values().get("NANO_CLICKHOUSE_CLUSTER_AUTH", "").strip().lower()
        rendered = self.install_dir / ".nano-generated/clickhouse/config.d/zz-sovereign-cluster.xml"
        rendered_mode = ""
        if rendered.is_file():
            match = re.search(r"<nano_cluster_auth>([a-z]+)</nano_cluster_auth>", rendered.read_text(errors="replace"))
            rendered_mode = match.group(1) if match else ""
        in_secret = "secret" in (env_mode, rendered_mode)
        return Check(
            "rollback-cluster-secret", not in_secret,
            "ClickHouse cluster hops use the cluster secret, which a release before v2.0.28 "
            "cannot accept: set NANO_CLICKHOUSE_CLUSTER_AUTH=staged and re-run all ClickHouse "
            "hosts first (copy the .env to every host, re-run them back to back), then roll back"
            if in_secret else f"cluster secret mode: {rendered_mode or env_mode or 'password'}",
            self.host_name,
        )

    def rollback_role(
        self, role: str, previous: str, target: str, timeout: int,
        require_lb_hooks: bool = False, run_id: str = "",
    ) -> dict[str, Any]:
        current = canonical_version(self.env_file.values().get("NANO_VERSION", ""))
        if current not in {target, previous}:
            raise UpgradeError(
                f"cannot resume rollback on {self.host_name}: installed {current}, expected {target} or {previous}"
            )
        if current != previous:
            self.env_file.replace("NANO_VERSION", previous)
        self.env["NANO_VERSION"] = previous
        self.version = previous
        # NAN-5279: the previous release's rendered configuration goes back
        # with its images (once per host; later roles find it restored).
        restored = (bool(run_id) and self.restore_previous_render(run_id)) or self._restore_previous_inplace_overlay()
        # NAN-5564: the identity marker names the release being rolled back;
        # the previous release's api never rewrites it, so a later re-upgrade
        # would start its Vector on the previous release's tree without
        # waiting. Forget it (once, on the first role that can).
        if getattr(self, "storage_engine", "clickhouse") != "nanostore":
            self._clear_pipeline_identity()
        result = self.rollout(role, timeout, require_lb_hooks)
        return {"version": previous, "role": role, "restored_config": restored, **result}


class PgMigrationLock:
    """A live PostgreSQL advisory lock released with this psql process."""

    LOCK_IDS = {
        "upgrade": 5_000_001,
        "migration": 5_000_002,
        "backup-mutation": 5_000_003,
    }

    def __init__(
        self, ops: LocalOps, kind: str, *, acquire_timeout: float = 30,
    ):
        if kind not in self.LOCK_IDS:
            raise UpgradeError("invalid PostgreSQL advisory lock kind")
        self.ops = ops
        self.kind = kind
        self.acquire_timeout = acquire_timeout
        self.process: subprocess.Popen[str] | None = None

    def __enter__(self) -> "PgMigrationLock":
        user = self.ops.env.get("POSTGRES_USER", "nanosiem")
        database = self.ops.env.get("POSTGRES_DB", "nanosiem")
        argv = [
            *self.ops.compose_args, "exec", "-T", getattr(self.ops, "pg_service", "postgres"), "psql", "-X", "-qAt",
            "-v", "ON_ERROR_STOP=1", "-U", user, "-d", database,
        ]
        try:
            self.process = subprocess.Popen(
                argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, bufsize=1,
            )
        except OSError as error:
            raise UpgradeError("cannot start PostgreSQL migration lock session") from error
        assert self.process.stdin is not None and self.process.stdout is not None
        marker_kind = self.kind.replace("-", "_").upper()
        locked = f"__NANO_{marker_kind}_LOCKED__"
        busy = f"__NANO_{marker_kind}_BUSY__"
        if self.kind == "backup-mutation":
            # The cluster flag has already rejected new unsafe requests. Wait
            # here until every shared API transaction lock drains.
            statement = (
                f"SELECT pg_advisory_lock({self.LOCK_IDS[self.kind]}), "
                f"'{locked}';\n"
            )
        else:
            statement = (
                f"SELECT CASE WHEN pg_try_advisory_lock({self.LOCK_IDS[self.kind]}) "
                f"THEN '{locked}' ELSE '{busy}' END;\n"
            )
        self.process.stdin.write(statement)
        self.process.stdin.flush()
        selector = selectors.DefaultSelector()
        selector.register(self.process.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + self.acquire_timeout
        while self.process.poll() is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                break
            line = self.process.stdout.readline()
            if locked in line:
                selector.close()
                return self
            if busy in line:
                break
        selector.close()
        self.__exit__(None, None, None)
        raise UpgradeError(f"could not acquire the live PostgreSQL {self.kind} lock")

    def __exit__(self, *_: Any) -> None:
        if self.process is None:
            return
        process = self.process
        self.process = None
        if process.stdin and not process.stdin.closed:
            with contextlib.suppress(OSError, ValueError):
                process.stdin.write("SELECT pg_advisory_unlock_all();\\q\n")
                process.stdin.flush()
                process.stdin.close()
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=5)
        if process.poll() is None:
            process.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=5)
        if process.poll() is None:
            process.kill()
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=5)
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                with contextlib.suppress(OSError, ValueError):
                    stream.close()


def load_inventory(path: pathlib.Path) -> tuple[list[Node], dict[str, Any]]:
    renderer = DEFAULT_INSTALL_DIR / "deploy/compose/render-inventory.py"
    if not renderer.is_file():
        raise UpgradeError("inventory parser is missing from this install")
    spec = importlib.util.spec_from_file_location("nano_inventory", renderer)
    if spec is None or spec.loader is None:
        raise UpgradeError("cannot load the inventory parser")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    try:
        raw = json_object(module._parse_yaml_subset(path.read_text(encoding="utf-8")), "inventory")
    except (OSError, ValueError) as error:
        raise UpgradeError(f"inventory validation failed: {error}") from error
    if raw.get("version") != 1:
        raise UpgradeError("inventory version must be 1")
    cluster = json_object(raw.get("cluster"), "inventory.cluster")
    cluster_user = cluster.get("ssh_user")
    if cluster_user is not None:
        safe_name(cluster_user, "cluster ssh_user")
    raw_hosts = raw.get("hosts")
    if not isinstance(raw_hosts, list) or not raw_hosts:
        raise UpgradeError("inventory hosts must be a non-empty array")
    nodes: list[Node] = []
    names: set[str] = set()
    host_ids: set[str] = set()
    for raw_host in raw_hosts:
        host = json_object(raw_host, "inventory host")
        name = safe_name(host.get("name"), "inventory host name")
        if name in names:
            raise UpgradeError(f"duplicate inventory host {name}")
        names.add(name)
        host_id = safe_name(host.get("id"), f"host {name} id")
        if host_id in host_ids:
            raise UpgradeError(f"duplicate inventory host id {host_id}")
        host_ids.add(host_id)
        address = host.get("address")
        if not isinstance(address, str) or not SAFE_HOST_RE.fullmatch(address):
            raise UpgradeError(f"host {name} has an invalid address")
        roles_raw = host.get("roles")
        if not isinstance(roles_raw, list) or not roles_raw or not all(isinstance(role, str) for role in roles_raw):
            raise UpgradeError(f"host {name} roles are invalid")
        roles = frozenset(roles_raw)
        if roles - ROLES:
            raise UpgradeError(f"host {name} has unknown roles: {', '.join(sorted(roles - ROLES))}")
        ch = host.get("clickhouse") or {}
        keeper = host.get("keeper") or {}
        ssh_user = host.get("ssh_user", cluster_user)
        if ssh_user is not None:
            safe_name(ssh_user, f"host {name} ssh_user")
        ssh_port = host.get("ssh_port", cluster.get("ssh_port", 22))
        if not isinstance(ssh_port, int) or isinstance(ssh_port, bool) or not 1 <= ssh_port <= 65535:
            raise UpgradeError(f"host {name} ssh_port is invalid")
        identity = host.get("ssh_identity", cluster.get("ssh_identity"))
        if identity is not None and (not isinstance(identity, str) or not pathlib.Path(identity).is_absolute()):
            raise UpgradeError(f"host {name} ssh_identity must be an absolute path")
        shard = ch.get("shard")
        replica = ch.get("replica")
        keeper_id = keeper.get("id")
        if "clickhouse" in roles:
            if not isinstance(shard, int) or isinstance(shard, bool) or shard < 1:
                raise UpgradeError(f"ClickHouse host {name} has an invalid shard")
            if not isinstance(replica, int) or isinstance(replica, bool) or replica < 1:
                raise UpgradeError(f"ClickHouse host {name} has an invalid replica")
        elif shard is not None or replica is not None:
            raise UpgradeError(f"non-ClickHouse host {name} cannot define ClickHouse coordinates")
        if "keeper" in roles:
            if not isinstance(keeper_id, int) or isinstance(keeper_id, bool) or keeper_id < 1:
                raise UpgradeError(f"Keeper host {name} has an invalid id")
        elif keeper_id is not None:
            raise UpgradeError(f"non-Keeper host {name} cannot define a Keeper id")
        nodes.append(Node(
            name=name, address=address, roles=roles,
            clickhouse_shard=shard, clickhouse_replica=replica,
            keeper_id=keeper_id, ssh_user=ssh_user, ssh_port=ssh_port,
            ssh_identity=identity, host_id=host_id,
        ))
    # NAN-5213: any number of stateless app hosts; still one PostgreSQL host.
    if not any("app" in node.roles for node in nodes):
        raise UpgradeError("inventory must contain at least one app host")
    # NAN-5214: two or three postgres hosts are a Patroni cluster.
    if sum("postgres" in node.roles for node in nodes) not in (1, 2, 3):
        raise UpgradeError("inventory must contain one, two or three postgres hosts")
    if not any("ingest" in node.roles for node in nodes) or not any("clickhouse" in node.roles for node in nodes):
        raise UpgradeError("inventory requires ingest and ClickHouse hosts")
    clickhouse_nodes = [node for node in nodes if "clickhouse" in node.roles]
    coordinates = [(node.clickhouse_shard, node.clickhouse_replica) for node in clickhouse_nodes]
    if len(coordinates) != len(set(coordinates)):
        raise UpgradeError("ClickHouse shard/replica coordinates must be unique")
    shards = sorted({int(node.clickhouse_shard) for node in clickhouse_nodes if node.clickhouse_shard is not None})
    if shards != list(range(1, len(shards) + 1)):
        raise UpgradeError("ClickHouse shard ids must be contiguous from 1")
    replica_sets = {
        shard: sorted(int(node.clickhouse_replica) for node in clickhouse_nodes if node.clickhouse_shard == shard and node.clickhouse_replica is not None)
        for shard in shards
    }
    expected_replicas = list(range(1, len(next(iter(replica_sets.values()))) + 1))
    if any(replicas != expected_replicas for replicas in replica_sets.values()):
        raise UpgradeError("every ClickHouse shard must have the same replicas, contiguous from 1")
    keeper_ids = sorted(int(node.keeper_id) for node in nodes if "keeper" in node.roles and node.keeper_id is not None)
    if keeper_ids != list(range(1, len(keeper_ids) + 1)):
        raise UpgradeError("Keeper ids must be unique and contiguous from 1")
    distributed_clickhouse = len(shards) > 1 or len(expected_replicas) > 1
    allowed_keeper_counts = {3} if distributed_clickhouse else {1, 3}
    if len(keeper_ids) not in allowed_keeper_counts:
        expected = "3" if distributed_clickhouse else "1 or 3"
        raise UpgradeError(f"inventory requires {expected} Keeper hosts for this ClickHouse topology")
    return nodes, cluster


def lb_hook_arguments(require_lb_hooks: bool) -> list[str]:
    """Worker arguments for the load-balancer hooks.

    NAN-5279: the configured hooks travel to every remote worker, not only
    when several ingest hosts make them mandatory: app hosts of a multi-app
    cluster drain through them too."""
    arguments = ["--require-lb-hooks"] if require_lb_hooks else []
    for kind in ("DRAIN", "REJOIN"):
        value = os.environ.get(f"NANO_UPGRADE_LB_{kind}_COMMAND", "")
        if value or require_lb_hooks:
            arguments.extend([f"--lb-{kind.lower()}-command", value])
    return arguments


class NodeExecutor:
    def __init__(
        self,
        node: Node,
        local_ops: LocalOps,
        runner: Runner,
        remote_install_dir: pathlib.Path,
        local_name: str,
    ):
        self.node = node
        self.local_ops = local_ops
        self.runner = runner
        self.remote_install_dir = remote_install_dir
        self.local = node.name == local_name or node.name == "single"
        self.backup_output = remote_install_dir / "backups"
        self.include_clickhouse_data = False
        # NAN-6132: set by the coordinator on the hosts that write a backup.
        self.backup_key_file = ""

    def _remote(
        self, action: str, arguments: Sequence[str], timeout: int,
        input_text: str | None = None,
    ) -> Any:
        ssh, target, command = self._remote_command(action, arguments)
        result = self.runner.run(
            [*ssh, target, shlex.join(command)], timeout=timeout, check=False,
            **({"input_text": input_text} if input_text is not None else {}),
        )
        if result.returncode != 0:
            # Workers emit operator-safe errors on stderr. Keep only the final
            # bounded line so a coordinator can identify the failed host and
            # gate without copying an unbounded remote log.
            lines = [line.strip() for line in result.stderr.splitlines() if line.strip()]
            detail = lines[-1][:500] if lines else "worker returned no diagnostic"
            raise UpgradeError(
                f"host {self.node.name} {action} failed (exit {result.returncode}): {detail}"
            )
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError as error:
            raise UpgradeError(f"host {self.node.name} returned an invalid worker response") from error

    def _remote_command(self, action: str, arguments: Sequence[str]) -> tuple[list[str], str, list[str]]:
        target = f"{self.node.ssh_user}@{self.node.address}" if self.node.ssh_user else self.node.address
        ssh = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-p", str(self.node.ssh_port)]
        if self.node.ssh_identity:
            ssh.extend(["-i", self.node.ssh_identity])
        command = [str(self.remote_install_dir / "scripts/nano"), "_upgrade-worker", action, "--install-dir", str(self.remote_install_dir), *arguments]
        return ssh, target, command

    def collect_backup(
        self, remote_output: pathlib.Path, local_output: pathlib.Path,
    ) -> pathlib.Path:
        if self.local:
            return remote_output
        if not remote_output.is_absolute() or any(
            ord(character) < 0x20 for character in str(remote_output)
        ):
            raise UpgradeError(
                f"host {self.node.name} returned an unsafe backup output path"
            )
        if local_output.is_dir() and all(
            (local_output / item).is_file()
            for item in ("manifest.json", "manifest.sig", "payload.cms")
        ):
            return local_output
        if local_output.exists() or local_output.is_symlink():
            raise UpgradeError(f"local backup collection target exists: {local_output}")
        local_output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        target = (
            f"{self.node.ssh_user}@{self.node.address}"
            if self.node.ssh_user else self.node.address
        )
        command = [
            "sftp", "-b", "-", "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=10", "-P", str(self.node.ssh_port),
        ]
        if self.node.ssh_identity:
            command.extend(["-i", self.node.ssh_identity])
        command.append(target)

        def quote(value: pathlib.Path) -> str:
            return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'

        result = self.runner.run(
            command, timeout=7200, check=False,
            input_text=f"get -R {quote(remote_output)} {quote(local_output)}\n",
        )
        if result.returncode != 0:
            lines = [line.strip() for line in result.stderr.splitlines() if line.strip()]
            detail = lines[-1][:500] if lines else "sftp returned no diagnostic"
            raise UpgradeError(
                f"host {self.node.name} backup collection failed "
                f"(exit {result.returncode}): {detail}"
            )
        if not local_output.is_dir() or not all(
            (local_output / item).is_file()
            for item in ("manifest.json", "manifest.sig", "payload.cms")
        ):
            raise UpgradeError(
                f"host {self.node.name} backup collection is incomplete"
            )
        return local_output

    def migration_lock(self) -> Any:
        if self.local:
            return self.local_ops.migration_lock()
        return RemoteMigrationLock(self, "migration")

    def upgrade_lock(self) -> Any:
        if self.local:
            return self.local_ops.upgrade_lock()
        return RemoteMigrationLock(self, "upgrade")

    def backup_mutation_lock(self, timeout: int = 600) -> Any:
        if self.local:
            return self.local_ops.backup_mutation_lock(timeout)
        return RemoteMigrationLock(
            self, "backup-mutation", acquire_timeout=timeout,
        )

    def api_mutation_fence_capable(self) -> bool:
        if self.local:
            return self.local_ops.api_mutation_fence_capable()
        value = self._remote("api-mutation-capability", [], 60)
        if not isinstance(value, bool):
            raise UpgradeError(
                f"host {self.node.name} returned an invalid API mutation capability"
            )
        return value

    def set_api_mutation_fence(self, active: bool, owner: str) -> dict[str, Any]:
        if self.local:
            return self.local_ops.set_api_mutation_fence(active, owner)
        return json_object(
            self._remote(
                "api-mutation-fence",
                ["--run-id", owner, "--fence-action", "activate" if active else "clear"],
                120,
            ),
            "remote API mutation fence",
        )

    def runtime_identity(self) -> dict[str, Any]:
        if self.local:
            return self.local_ops.runtime_identity()
        return json_object(self._remote("identity", [], 60), "remote runtime identity")

    def preflight(
        self, manifest: dict[str, Any], bundle: pathlib.Path, remote_bundle: pathlib.Path,
        require_lb_hooks: bool, expected_bundle_sha256: str, prepared: bool = False,
        test_license_rehearsal: bool = False, lb_roundtrip: bool = True,
    ) -> list[Check]:
        if self.local:
            if sha256_path(bundle) != expected_bundle_sha256:
                raise UpgradeError("local bundle digest differs from the coordinator-verified bundle")
            self.local_ops.backup_output = self.backup_output
            self.local_ops.include_clickhouse_data = self.include_clickhouse_data
            self.local_ops.backup_key_file = getattr(self, "backup_key_file", "")
            return self.local_ops.preflight(
                manifest, bundle, require_lb_hooks, prepared,
                test_license_rehearsal, lb_roundtrip,
            )
        arguments = [
            "--bundle", str(remote_bundle),
            "--expected-bundle-sha256", expected_bundle_sha256,
            "--backup-output", str(self.backup_output),
        ]
        if prepared:
            arguments.append("--prepared")
        if self.include_clickhouse_data:
            arguments.append("--include-clickhouse-data")
        backup_key_file = str(getattr(self, "backup_key_file", "") or "")
        if backup_key_file:
            # Every worker since the backup action accepts this flag.
            arguments.extend(["--backup-key-file", backup_key_file])
        arguments.extend(lb_hook_arguments(require_lb_hooks))
        if test_license_rehearsal:
            arguments.append("--test-license-rehearsal")
        if not lb_roundtrip:
            arguments.append("--no-lb-roundtrip")
        value = self._remote("preflight", arguments, 600)
        if not isinstance(value, list):
            raise UpgradeError(f"host {self.node.name} returned invalid preflight results")
        return [
            Check(
                str(item["name"]), bool(item["passed"]), str(item["detail"]), self.node.name,
                warning=bool(item.get("warning", False)), note=str(item.get("note", "") or ""),
            )
            for item in value
        ]

    def ledger(self) -> dict[str, list[list[str]]]:
        if self.local:
            return self.local_ops.ledger()
        return json_object(self._remote("ledger", [], 120), "remote ledger")  # type: ignore[return-value]

    def pg_ha_status(self) -> dict[str, Any]:
        if self.local:
            return self.local_ops.pg_ha_status()
        return json_object(self._remote("pg-ha-status", [], 120), "remote PostgreSQL HA status")

    def pg_switchover(self, candidate: str, timeout: int) -> dict[str, Any]:
        if self.local:
            return self.local_ops.pg_switchover(candidate, timeout)
        return json_object(
            self._remote("pg-switchover", ["--candidate", candidate, "--timeout", str(timeout)], timeout + 120),
            "remote PostgreSQL switchover",
        )

    def backup_gate(self, run_id: str, action: str) -> dict[str, Any]:
        if self.local:
            return self.local_ops.backup_gate(run_id, action)
        return json_object(
            self._remote(
                "backup-gate",
                ["--run-id", run_id, "--gate-action", action],
                120,
            ),
            "remote backup gate",
        )

    def backup(
        self, key: pathlib.Path, output: pathlib.Path, run_id: str, epoch: str,
        role_split: bool, snapshot_gate: pathlib.Path | None = None,
        clickhouse_disk: str = "backups", component: str | None = None,
        include_clickhouse_data: bool = False,
    ) -> str:
        if self.local:
            return self.local_ops.backup(
                key, output, run_id, epoch, role_split, snapshot_gate,
                clickhouse_disk, component, include_clickhouse_data,
            )
        arguments = [
            "--backup-key-file", str(key), "--backup-output", str(output),
            "--run-id", run_id, "--quiesce-epoch", epoch,
        ]
        if include_clickhouse_data:
            arguments.append("--include-clickhouse-data")
        if snapshot_gate is not None:
            arguments.extend(["--snapshot-gate", str(snapshot_gate)])
        if component is not None:
            arguments.extend(["--component", component])
        arguments.extend(["--clickhouse-disk", clickhouse_disk])
        value = self._remote(
            "backup",
            arguments,
            7200,
        )
        return str(json_object(value, "remote backup")["backup"])

    def running_writers(self, role: str) -> dict[str, Any]:
        if self.local:
            return self.local_ops.running_writers(role)
        return json_object(
            self._remote("running-writers", ["--role", role], 60),
            "remote running writers",
        )

    def quiesce(
        self, role: str, timeout: int, require_lb_hooks: bool,
        services: Iterable[str],
    ) -> dict[str, Any]:
        if self.local:
            return self.local_ops.quiesce(
                role, timeout, require_lb_hooks, services=services,
            )
        arguments = ["--role", role, "--timeout", str(timeout)]
        for service in services:
            arguments.extend(["--service", service])
        arguments.extend(lb_hook_arguments(require_lb_hooks))
        return json_object(self._remote("quiesce", arguments, timeout + 60), "remote quiesce")

    def resume_writers(
        self, role: str, timeout: int, require_lb_hooks: bool,
        services: Iterable[str],
    ) -> dict[str, Any]:
        if self.local:
            return self.local_ops.resume_writers(
                role, timeout, require_lb_hooks, services=services,
            )
        arguments = ["--role", role, "--timeout", str(timeout)]
        for service in services:
            arguments.extend(["--service", service])
        arguments.extend(lb_hook_arguments(require_lb_hooks))
        return json_object(self._remote("resume-writers", arguments, timeout + 60), "remote writer resume")

    def prepare(
        self, bundle: pathlib.Path, remote_bundle: pathlib.Path, source: str,
        target: str, run_id: str, expected_bundle_sha256: str,
    ) -> dict[str, Any]:
        if self.local:
            return self.local_ops.prepare(
                bundle, source, target, run_id, expected_bundle_sha256,
            )
        return json_object(self._remote(
            "prepare",
            ["--bundle", str(remote_bundle), "--source", source, "--target", target,
             "--run-id", run_id,
             "--expected-bundle-sha256", expected_bundle_sha256],
            7200,
        ), "remote prepare")

    def render_config(self, inventory_text: str, apply: bool, run_id: str = "") -> dict[str, Any]:
        """NAN-5279 F1: re-render this host's configuration (see LocalOps)."""
        if self.local:
            return self.local_ops.render_config(inventory_text, apply, run_id)
        arguments = ["--run-id", run_id] if run_id else []
        if apply:
            arguments.append("--apply")
        # The inventory travels on stdin: hosts may keep their copy anywhere,
        # and every host must render from the coordinator's one inventory.
        return json_object(
            self._remote("render-config", arguments, 300, input_text=inventory_text),
            "remote render-config",
        )

    def network_pin_plan(self) -> dict[str, Any]:
        """NAN-5435: single node only (role-split hosts never pin)."""
        if not self.local:
            raise UpgradeError("the Compose network pin is a single-node step")
        return self.local_ops.network_pin_plan()

    def network_pin_apply(self, timeout: int, resumed: bool = False) -> dict[str, Any]:
        if not self.local:
            raise UpgradeError("the Compose network pin is a single-node step")
        return self.local_ops.network_pin_apply(timeout, resumed)

    def rollout(self, role: str, timeout: int, require_lb_hooks: bool = False) -> dict[str, Any]:
        if self.local:
            return self.local_ops.rollout(role, timeout, require_lb_hooks)
        arguments = ["--role", role, "--timeout", str(timeout)]
        arguments.extend(lb_hook_arguments(require_lb_hooks))
        return json_object(self._remote("rollout", arguments, timeout + 60), "remote rollout")

    def post_verify(self, target: str, timeout: int) -> dict[str, Any]:
        if self.local:
            return self.local_ops.post_verify(target, timeout)
        return json_object(self._remote("post-verify", ["--target", target, "--timeout", str(timeout)], timeout + 60), "remote post-verify")

    def reconcile_ingest_edge_closure(self) -> dict[str, Any]:
        if self.local:
            return self.local_ops.reconcile_ingest_edge_closure()
        return json_object(self._remote("reopen-ingest-edge", [], 300), "remote reopen-ingest-edge")

    def smoke_ingest(self, marker: str) -> dict[str, Any]:
        if self.local:
            return self.local_ops.smoke_ingest(marker)
        # NAN-5419: the worker may wait up to VECTOR_READY_MAX_SECONDS for
        # Vector, then retry for VECTOR_READY_BASE_SECONDS; leave room for
        # the last probe and the last 30 s attempt.
        return json_object(
            self._remote(
                "smoke-ingest", ["--marker", marker],
                VECTOR_READY_MAX_SECONDS + VECTOR_READY_BASE_SECONDS + 75,
            ),
            "remote smoke ingest",
        )

    def smoke_search(self, marker: str, timeout: int) -> dict[str, Any]:
        if self.local:
            return self.local_ops.smoke_search(marker, timeout)
        return json_object(self._remote("smoke-search", ["--marker", marker, "--timeout", str(timeout)], timeout + 60), "remote smoke search")

    def pre_upgrade_check(self, *arguments: str) -> dict[str, Any]:
        """The other hosts still have the old version, which does not know this
        check. So the script and the SQL of this package go over SSH, on stdin."""
        if self.local:
            return self.local_ops.pre_upgrade_check(*arguments)
        ssh, target, _ = self._remote_command("", [])
        program = "".join(
            f"{name}={shlex.quote(path.read_text(encoding='utf-8'))}\n" if path.is_file() else ""
            for name, path in (
                ("NANO_PRE_CHECK_SQL", SCRIPT_DIR / "lib/pre-upgrade-check.sql"),
                ("NANO_PRE_CHECK_PUBLIC", SCRIPT_DIR.parent / "config/known-public-secrets.txt"),
            )
        ) + "".join((SCRIPT_DIR / "lib" / name).read_text(encoding="utf-8") for name in ("allowlist-switch.sh", "pre-upgrade-check.sh"))
        command = shlex.join(["bash", "-s", "--", "--install-dir", str(self.remote_install_dir), *arguments])
        return pre_upgrade_result(
            self.runner.run([*ssh, target, command], timeout=pre_upgrade_timeout(arguments), check=False, input_text=program),
            self.node.name,
        )

    def siem_health(self) -> dict[str, Any]:
        if self.local:
            return self.local_ops.siem_health()
        return json_object(self._remote("siem-health", [], 120), "remote SIEM Health")

    def clickhouse_error_counters(self) -> dict[str, Any]:
        if self.local:
            return self.local_ops.clickhouse_error_counters()
        return json_object(
            self._remote("clickhouse-errors", [], 120), "remote ClickHouse error counters",
        )

    def clickhouse_now(self) -> dt.datetime:
        if self.local:
            return self.local_ops.clickhouse_now()
        value = json_object(self._remote("clickhouse-now", [], 60), "remote ClickHouse time")
        moment = _parse_report_time(value.get("now"))
        if moment is None:
            raise UpgradeError(f"host {self.node.name} returned an invalid ClickHouse time")
        return moment

    def postgres_now(self) -> dt.datetime:
        if self.local:
            return self.local_ops.postgres_now()
        value = json_object(self._remote("postgres-now", [], 60), "remote PostgreSQL time")
        moment = _parse_report_time(value.get("now"))
        if moment is None:
            raise UpgradeError(f"host {self.node.name} returned an invalid PostgreSQL time")
        return moment

    def record_upgrade_rollout_windows(self, run_id: str, record: dict[str, Any]) -> dict[str, Any]:
        if self.local:
            return self.local_ops.record_upgrade_rollout_windows(run_id, record)
        return json_object(
            self._remote(
                "record-rollout-windows", ["--run-id", run_id], 120,
                input_text=json.dumps(record, sort_keys=True, separators=(",", ":")),
            ),
            "remote upgrade rollout windows",
        )

    def request_siem_health_report(self) -> dict[str, Any]:
        if self.local:
            return self.local_ops.request_siem_health_report()
        return json_object(
            self._remote("siem-health-refresh", [], 240), "remote SIEM Health request",
        )

    def rollback_preflight(self, previous: str, target: str) -> list[Check]:
        if self.local:
            return self.local_ops.rollback_preflight(previous, target)
        value = self._remote(
            "rollback-preflight", ["--previous", previous, "--target", target], 120,
        )
        if not isinstance(value, list):
            raise UpgradeError(f"host {self.node.name} returned invalid rollback preflight results")
        return [
            Check(str(item["name"]), bool(item["passed"]), str(item["detail"]), self.node.name)
            for item in value
        ]

    def rollback(
        self, role: str, previous: str, target: str, timeout: int,
        require_lb_hooks: bool = False, run_id: str = "",
    ) -> dict[str, Any]:
        if self.local:
            return self.local_ops.rollback_role(
                role, previous, target, timeout, require_lb_hooks, run_id,
            )
        arguments = [
            "--role", role, "--previous", previous, "--target", target,
            "--timeout", str(timeout),
        ]
        if run_id:
            arguments.extend(["--run-id", run_id])
        arguments.extend(lb_hook_arguments(require_lb_hooks))
        return json_object(
            self._remote("rollback", arguments, timeout + 60), "remote rollback",
        )


class RemoteMigrationLock:
    """Hold a PostgreSQL host advisory-lock worker over SSH."""

    def __init__(
        self, executor: NodeExecutor, kind: str, *, acquire_timeout: float = 45,
    ):
        if kind not in PgMigrationLock.LOCK_IDS:
            raise UpgradeError("invalid remote PostgreSQL advisory lock kind")
        self.executor = executor
        self.kind = kind
        self.acquire_timeout = acquire_timeout
        self.marker = f"__NANO_REMOTE_{kind.replace('-', '_').upper()}_LOCKED__"
        self.process: subprocess.Popen[str] | None = None

    def __enter__(self) -> "RemoteMigrationLock":
        ssh, target, command = self.executor._remote_command(
            "hold-advisory-lock", [
                "--lock-kind", self.kind,
                "--timeout", str(self.acquire_timeout),
            ]
        )
        try:
            self.process = subprocess.Popen(
                [*ssh, target, shlex.join(command)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, bufsize=1,
            )
        except OSError as error:
            raise UpgradeError(f"cannot start migration lock worker on {self.executor.node.name}") from error
        assert self.process.stdout is not None
        selector = selectors.DefaultSelector()
        selector.register(self.process.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + self.acquire_timeout + 15
        while self.process.poll() is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                break
            line = self.process.stdout.readline()
            if self.marker in line:
                selector.close()
                return self
        selector.close()
        self.__exit__(None, None, None)
        raise UpgradeError(f"could not acquire migration lock on PostgreSQL host {self.executor.node.name}")

    def __exit__(self, *_: Any) -> None:
        if self.process is None:
            return
        process = self.process
        self.process = None
        if process.stdin and not process.stdin.closed:
            with contextlib.suppress(OSError, ValueError):
                process.stdin.close()
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=10)
        if process.poll() is None:
            process.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=5)
        if process.poll() is None:
            process.kill()
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=5)
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                with contextlib.suppress(OSError, ValueError):
                    stream.close()


# NAN-5251 / NAN-5249: app.nano.rs answers a Self-run v2 build below the
# licensed minimum with this exact lock reason. It is the only lock the upgrade
# preflight accepts, and only for a target at or above that minimum.
SELFRUN_UPGRADE_GATE_REASON = (
    "Upgrade required: this release can't be licensed for Self-run. Install v"
)
SELFRUN_LICENSED_MINIMUM = (2, 0, 10, 1, 0)


def is_selfrun_upgrade_gate(status: str, valid: str, reason: str, target: str) -> bool:
    if status != "locked" or valid != "false":
        return False
    match = re.fullmatch(
        re.escape(SELFRUN_UPGRADE_GATE_REASON)
        + r"([0-9]+)\.([0-9]+)\.([0-9]+) or later\.",
        reason.strip(),
    )
    if match is None:
        return False
    minimum = (int(match.group(1)), int(match.group(2)), int(match.group(3)), 1, 0)
    try:
        target_key = semver(target)
    except (UpgradeError, ValueError):
        return False
    return target_key >= max(minimum, SELFRUN_LICENSED_MINIMUM)


def upgrader_release(script_dir: pathlib.Path = SCRIPT_DIR) -> str | None:
    """NAN-5489: the release this upgrader belongs to, from the `.nano-bundle`
    marker of the tree it runs from. None on a git checkout (no marker)."""
    try:
        value = (script_dir.parent / ".nano-bundle").read_text(encoding="utf-8").strip()
    except OSError:
        return None
    match = re.fullmatch(r"nano compose release v(\d+\.\d+\.\d+(?:-rc\.[1-9]\d*)?)", value)
    return match.group(1) if match else None


def older_upgrader_warning(target: str, script_dir: pathlib.Path = SCRIPT_DIR) -> str | None:
    """NAN-5489: the warning to print when an OLDER release's upgrader runs a
    newer bundle. The checks and the rollout order are the running
    upgrader's, so the target's new upgrade steps silently do not run (the
    v2.0.27 coordinator rolled v2.0.28's ClickHouse hosts without its
    workload users)."""
    running = upgrader_release(script_dir)
    if running is None:
        return None
    try:
        if semver(running) >= semver(target):
            return None
    except UpgradeError:
        return None
    rule = "!" * 76
    return "\n".join([
        rule,
        f"!! WARNING: this is the v{running} upgrader, and the bundle is v{target}.",
        f"!! The upgrade runs v{running}'s checks and steps, not v{target}'s: anything",
        f"!! v{target} added to the upgrade is skipped without an error.",
        f"!! Stop, extract the v{target} installer package (nano-compose-<edition>-{target}.tar.gz,",
        "!! verified with scripts/nano bundle verify) over the install directory on",
        "!! EVERY host as the install owner, then run its scripts/nano upgrade.",
        "!! The extracted release's upgrader is the one that must run.",
        "!! See docs/administration/upgrades.md.",
        rule,
    ])


def check_registry_control_tree(install_dir: pathlib.Path, target: str) -> str:
    """NAN-5251: a registry upgrade runs the target's Compose files and scripts.

    The image bundle carries only images; a registry upgrade has no images to
    carry, so the operator extracts the signed package over the install
    directory on every host first (it never contains .env or host state).
    """
    marker = install_dir / ".nano-bundle"
    try:
        value = marker.read_text(encoding="utf-8").strip() if marker.is_file() else ""
    except OSError as error:
        raise UpgradeError(f"cannot read {marker}") from error
    if value != f"nano compose release v{target}":
        found = value.rsplit(" ", 1)[-1] if value else "none"
        raise UpgradeError(
            f"install directory holds the {found} control tree, not v{target}. Verify "
            f"nano-compose-<edition>-{target}.tar.gz against its .sha256 and .sha256.sig "
            "(scripts/nano bundle verify <package>, or the Upgrade guide's check) and only "
            f"then extract it over {install_dir} on this host as the user that owns it, "
            f"not root (tar -xzf <package> --strip-components=1 -C {install_dir}); it keeps .env"
        )
    return f"control tree is v{target}"


def image_needs_registry_login(ref: str) -> bool:
    """NAN-5269: only nano's enterprise application images are private.

    They are the `nanosiem-*` repositories (nanosiem-api, -search, -jobs, ...)
    in the customer registry the license issues a pull credential for (or
    nano's own registry for internal builds). Everything else an enterprise
    package pins is public and pulls anonymously: Docker Hub and quay.io
    base images and nano's public ghcr.io/nano-rs/vector. Deciding by the
    `nano-rs` substring refused ghcr.io for every customer, who can never log
    in there. The registry-pull check still pulls every image by digest, so
    a repository that does need a credential still fails before any change.
    """
    head, _, last = ref.rpartition("/")
    if not head or "/" not in head:
        return False  # a Docker Hub name such as postgres:17 or a two-part Hub path
    repository = last.split("@", 1)[0].split(":", 1)[0]
    return repository.startswith("nanosiem-")


# NAN-5975: what the docker CLI prints when the buildx plugin is missing (or
# too old for `imagetools inspect --raw`). Docker 29.x does not say "unknown
# command" for `docker buildx imagetools inspect --raw ...`: it reads the whole
# line as top-level flags and answers "unknown flag: --raw". Registry answers
# (401/403, "unauthorized", "denied", "<ref>: not found") never match.
_BUILDX_MISSING_PATTERNS = (
    re.compile(r"unknown flag:\s*--raw\b"),
    re.compile(r"unknown command:?\s*(?:\"?docker\s+)?buildx\b"),
    re.compile(r"'?buildx'?\s+is not a docker command"),
    re.compile(r"cli-plugins/docker-buildx\b.*(?:no such file|not found|permission denied)"),
    re.compile(r"\bdocker-buildx:?\s+(?:command\s+)?not found"),
)

BUILDX_MISSING_NOTE = (
    "the Docker buildx plugin is not installed, so the image pulls below check "
    "this host's registry credential instead (to add it on Debian or Ubuntu: "
    "apt-get install docker-buildx-plugin)"
)


def buildx_plugin_missing(output: str) -> bool:
    """True when docker's output says the buildx plugin is missing or cannot
    run `imagetools inspect --raw`, not that the registry refused us."""
    text = " ".join((output or "").split())
    return any(pattern.search(text) for pattern in _BUILDX_MISSING_PATTERNS)


def private_registry_images(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    if manifest.get("edition") != "enterprise":
        return []
    return [
        image for image in manifest.get("images", [])
        if isinstance(image, dict) and image_needs_registry_login(str(image.get("ref", "")))
    ]


# NAN-5509: the registry a license-API login of an older upgrader logged in
# to. NAN-5524 no longer writes it; it is only removed when found.
REGISTRY_LOGIN_MARKER = ".nano-registry-login"


class PrivateDockerConfig:
    """NAN-5524: a private, temporary DOCKER_CONFIG for the license-API login.

    The one-hour pull credential is written here (by registry-login.sh), never
    into the user's own docker config: an interrupt cannot leave it behind
    there, a customer's own entry for the registry is never overwritten or
    logged out, and a credential helper configured for the registry is never
    in the way. The directory is a mkdtemp (0700); close() removes it, and an
    atexit hook backs that up (SIGTERM/SIGHUP raise SystemExit through
    install_termination_handlers, Ctrl-C raises KeyboardInterrupt, so both
    unwind through `finally` and atexit). registry-login.sh writes its
    config.json with the user's CLI plugin dirs and current context."""

    def __init__(self) -> None:
        self.path: pathlib.Path | None = None
        self.logged_in = False
        self._hooked = False

    def ensure(self) -> pathlib.Path:
        if self.path is None or not self.path.is_dir():
            self.path = pathlib.Path(tempfile.mkdtemp(prefix="nano-docker-config."))
            self.path.chmod(0o700)
            self.logged_in = False
            if not self._hooked:
                atexit.register(self.close)
                self._hooked = True
        return self.path

    def close(self) -> None:
        path, self.path, self.logged_in = self.path, None, False
        if path is not None:
            shutil.rmtree(path, ignore_errors=True)


def check_registry_login(
    manifest: dict[str, Any], *, online_license: bool = False, docker_config: str | None = None,
) -> str:
    """Pulls happen mid-upgrade; refuse up front when no credential is configured.

    `online_license`: .env holds an online license (NAN-5518: the refusal only
    says "no online license" when that is true). `docker_config`: the private
    config the license-API login wrote (NAN-5524), else this user's own."""
    if manifest.get("edition") != "enterprise":
        return "open images come from a public registry"
    registries = sorted({
        str(image.get("ref", "")).split("/", 1)[0]
        for image in private_registry_images(manifest)
    })
    if not registries:
        return "no private registry images"
    config_dir = pathlib.Path(docker_config or os.environ.get("DOCKER_CONFIG") or pathlib.Path.home() / ".docker")
    try:
        config = json.loads((config_dir / "config.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        config = {}
    if not isinstance(config, dict):
        config = {}
    if config.get("credsStore"):
        return f"credential store {config['credsStore']} configured (checked by registry-pull)"
    auths = config.get("auths") if isinstance(config.get("auths"), dict) else {}
    helpers = config.get("credHelpers") if isinstance(config.get("credHelpers"), dict) else {}
    missing = [
        registry for registry in registries
        if registry not in helpers and not any(
            key == registry or key.rstrip("/").endswith(f"//{registry}") for key in auths
        )
    ]
    if missing and online_license:
        raise UpgradeError(
            f"not logged in to {', '.join(missing)}: the license-API login did not leave a docker login "
            "for it in this user's docker config "
            f"({config_dir / 'config.json'}). Rerun as the same user that runs scripts/nano upgrade, "
            "not with sudo (root's docker login is not this user's), or log in with a registry pull "
            f"credential from app.nano.rs (docker login {missing[0]} -u oauth2accesstoken --password-stdin; "
            "it lasts about an hour), then rerun"
        )
    if missing:
        raise UpgradeError(
            f"not logged in to {', '.join(missing)}, and this install has no online license "
            "(LICENSE_TOKEN and NANO_DEPLOYMENT_ID in .env) to get a credential from: log in with a "
            f"registry pull credential from app.nano.rs (docker login {missing[0]} -u oauth2accesstoken "
            "--password-stdin; it lasts about an hour) as the same user that runs scripts/nano upgrade, "
            "not with sudo (root's docker login is not this user's), or load the offline image bundle, "
            "then rerun"
        )
    return f"logged in to {', '.join(registries)}"


COMPOSE_PACKAGE_RE = re.compile(
    r"^nano-compose-(open|enterprise)-[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[1-9][0-9]*)?\.tar\.gz$"
)


def is_compose_package(bundle: pathlib.Path) -> bool:
    """NAN-5251: the signed installer package, used for registry-pull upgrades."""
    return COMPOSE_PACKAGE_RE.fullmatch(bundle.name) is not None


def bundle_cli_arguments(bundle: pathlib.Path, image_prefix: str) -> list[str]:
    """Extra `nano bundle verify|load` arguments for a registry-pull package."""
    if is_compose_package(bundle) and image_prefix:
        return ["--image-prefix", image_prefix]
    return []


def load_cli_arguments(bundle: pathlib.Path, image_prefix: str) -> list[str]:
    """NAN-5487: `nano bundle load` arguments. An image bundle is retagged to the
    install's NANO_IMAGE_PREFIX (a registry install names the customer
    repository; the release bundle carries nano's own image names)."""
    return ["--image-prefix", image_prefix] if image_prefix else []


def bundle_image_names_detail(
    manifest: dict[str, Any], image_prefix: str, nano_cli: pathlib.Path,
) -> str:
    """NAN-5487 preflight: the image bundle's first-party images must reach the
    names this install's Compose asks for (NANO_IMAGE_PREFIX), checked before
    any host changes. Raises UpgradeError when they cannot."""
    loader = load_bundle_library(nano_cli.parent / "lib/nano_bundle.py")
    effective = image_prefix or loader.DEFAULT_IMAGE_PREFIX
    try:
        retags = loader.install_image_retags(manifest, effective)
    except loader.BundleError as error:
        raise UpgradeError(f"{error}; nothing was changed") from error
    source = loader.bundle_image_prefix(manifest)
    if not retags:
        return f"bundle images are named {source}-*, as this install expects"
    if not image_prefix:
        raise UpgradeError(
            f"the bundle's images are named {source}-*, but this install has no "
            f"NANO_IMAGE_PREFIX and its Compose files ask for {effective}-*. Set "
            f"NANO_IMAGE_PREFIX={source} in .env if this install runs those images, or use "
            "the release bundle that matches this install; nothing was changed"
        )
    return (
        f"bundle images are named {source}-*; loading retags {len(retags)} first-party "
        f"image(s) to this install's {image_prefix}-* by their verified digests"
    )


BUNDLE_IMAGE_NAMES_CHECK = "bundle-image-names"
_BUNDLE_LIBRARIES: dict[str, Any] = {}


def missing_bundle_image_name_checks(
    manifest: dict[str, Any], node_name: str, node_checks: Sequence[Check],
) -> list[Check]:
    """NAN-5487: a host whose worker predates the bundle-image-names check also
    predates the loader's retag, so its load would leave the install's names
    missing mid-rollout. Refuse it in preflight instead."""
    if (
        manifest.get("source") == "registry"
        or str(manifest.get("version", "")) == nano_legacy_bridge.TARGET_VERSION
    ):
        return []
    if any(check.name == BUNDLE_IMAGE_NAMES_CHECK for check in node_checks):
        return []
    return [Check(
        BUNDLE_IMAGE_NAMES_CHECK, False,
        "this host's nano predates matching image-bundle names to NANO_IMAGE_PREFIX "
        "(NAN-5487): extract the target release on it first, then rerun",
        node_name,
    )]


def load_bundle_library(path: pathlib.Path) -> Any:
    key = str(path)
    if key not in _BUNDLE_LIBRARIES:
        spec = importlib.util.spec_from_file_location(f"_nano_upgrade_loader_{len(_BUNDLE_LIBRARIES)}", path)
        if spec is None or spec.loader is None:
            raise UpgradeError(f"cannot load the bundle loader: {path}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        if not hasattr(module, "install_image_retags"):
            raise UpgradeError(
                f"this host's bundle loader ({path}) predates image retagging (NAN-5487); "
                "extract the target release on this host first"
            )
        _BUNDLE_LIBRARIES[key] = module
    return _BUNDLE_LIBRARIES[key]


def verify_manifest(
    nano_cli: pathlib.Path, bundle: pathlib.Path, runner: Runner, image_prefix: str = "",
) -> dict[str, Any]:
    if bundle.is_symlink() or not bundle.is_file():
        raise UpgradeError(f"bundle must be a regular non-symlink file: {bundle}")
    if bundle.name.endswith(".tar.gz") and not is_compose_package(bundle):
        raise UpgradeError(
            f"{bundle.name} is not a nano release artifact; pass the signed image bundle "
            "nano-<version>-<edition>.tar or the signed installer package "
            "nano-compose-<edition>-<version>.tar.gz with its .sha256 and .sha256.sig beside it"
        )
    result = runner.run(
        [str(nano_cli), "bundle", "verify", str(bundle), "--json",
         *bundle_cli_arguments(bundle, image_prefix)],
        timeout=7200, check=False,
    )
    try:
        manifest = json_object(json.loads(result.stdout), "bundle verification result")
    except json.JSONDecodeError as error:
        raise UpgradeError(
            f"bundle verifier failed (exit {result.returncode}) for {bundle.name}"
        ) from error
    if result.returncode != 0 or "error" in manifest:
        # `nano bundle verify --json` reports a safe, user-facing reason.
        raise UpgradeError(
            f"cannot verify {bundle.name}: {manifest.get('error', f'exit {result.returncode}')}"
        )
    if manifest.get("schema_version") != 1:
        raise UpgradeError("bundle verifier returned an unsupported schema")
    canonical_version(str(manifest.get("version", "")))
    if manifest.get("edition") not in {"open", "enterprise"}:
        raise UpgradeError("bundle verifier returned an invalid edition")
    return manifest


def check_version_path(
    installed: str, manifest: dict[str, Any], edition: str, *, resuming: bool = False,
) -> list[Check]:
    checks: list[Check] = []
    target = canonical_version(str(manifest.get("version", "")))
    if manifest.get("edition") != edition:
        checks.append(Check("edition", False, f"installed {edition}, bundle {manifest.get('edition')}", "coordinator"))
    else:
        checks.append(Check("edition", True, f"{edition} matches", "coordinator"))
    if resuming and semver(target) == semver(installed):
        checks.append(Check("version-path", True, f"resuming partially applied target {target}", "coordinator"))
        return checks
    if semver(target) <= semver(installed):
        checks.append(Check("version-path", False, f"target {target} is not newer than installed {installed}", "coordinator"))
        return checks
    minimum = canonical_version(str(manifest.get("min_from_version", installed)))
    if semver(installed) < semver(minimum):
        checks.append(Check("version-path", False, f"target requires at least {minimum}; installed {installed}", "coordinator"))
        return checks
    # NAN-5354: the signer puts the PATH UNION in the manifest (every stop any
    # release up to the target requires, nano_bundle._required_stops_on_path),
    # so this check covers every release between the installed version and the
    # target, not only the target's own policy entry.
    stops = manifest.get("required_stops", [])
    if not isinstance(stops, list) or not all(isinstance(stop, str) for stop in stops):
        checks.append(Check("version-path", False, "manifest required_stops is invalid", "coordinator"))
        return checks
    skipped = sorted(
        (canonical_version(stop) for stop in stops if semver(installed) < semver(stop) < semver(target)),
        key=semver,
    )
    if skipped:
        checks.append(Check("version-path", False, f"required stop(s) would be skipped: {', '.join(skipped)}", "coordinator"))
    else:
        checks.append(Check("version-path", True, f"{installed} -> {target}; no required stop skipped", "coordinator"))
    return checks


def enforce_signed_backup_policy(
    manifest: dict[str, Any], *, skip_requested: bool = False, journal_skipped: bool = False
) -> bool:
    requires = json_object(manifest.get("requires", {}), "manifest requirements")
    mandatory = requires.get("mandatory_backup", False)
    if not isinstance(mandatory, bool):
        raise UpgradeError("manifest mandatory_backup requirement is invalid")
    if mandatory and skip_requested:
        raise UpgradeError(
            "this signed upgrade requires a backup; "
            "--skip-backup-I-understand is forbidden"
        )
    if mandatory and journal_skipped:
        raise UpgradeError(
            "the signed upgrade requires a backup, but the journal records "
            "a skipped backup"
        )
    return mandatory


# The first words of a report that stops the upgrade (scripts/lib/pre-upgrade-check.sql).
PRE_UPGRADE_STOP = "Pre-upgrade check: DO NOT UPGRADE YET."


def pre_upgrade_timeout(arguments: Sequence[str]) -> int:
    """The script's own limit, and 5 seconds for a script or SSH that hangs."""
    return (int(arguments[arguments.index("--limit") + 1]) if "--limit" in arguments else 90) + 5


def pre_upgrade_result(result: Any, host: str = "") -> dict[str, Any]:
    """The report, or the script's own sentence on why there is none."""
    if result.returncode == 0 and result.stdout.strip():
        return {"ok": True, "report": result.stdout.strip()[-1_000_000:]}
    said = [line.strip() for line in result.stderr.splitlines() if line.startswith("Pre-upgrade check: not run.")]
    where = f" Host {host} did not run it (exit {result.returncode})." if host else ""
    return {"ok": False, "report": (said[-1][:500] if said else "Pre-upgrade check: not run.") + where}


def pre_upgrade_settings(nodes: Sequence[Node], executors: dict[str, Any]) -> tuple[list[str], list[str]]:
    """NAN-6339: the settings of the hosts that run nano's services, as arguments
    for the check on the PostgreSQL host, and the hosts that did not answer."""
    roles = {node.name: node.roles for node in nodes}
    hosts = [name for name, held in roles.items() if held & {"app", "ingest"}]
    answers: list[dict[str, str]] = []
    silent: list[str] = []

    def ask(host: str) -> dict[str, str]:
        result = executors[host].pre_upgrade_check("--settings", "--limit", "20")
        if not result.get("ok"):
            raise UpgradeError("no answer")
        return dict(line.split("=", 1) for line in str(result["report"]).splitlines() if "=" in line)

    if hosts:
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(hosts)) as pool:
            for host, future in [(host, pool.submit(ask, host)) for host in hosts]:
                try:
                    answers.append(future.result() | {"app": "yes" if "app" in roles[host] else "no"})
                    if answers[-1].get("settings_incomplete") != "no":
                        silent.append(host)
                except Exception:  # noqa: BLE001 - advisory
                    silent.append(host)

    def strongest(key: str, *order: str) -> str:
        return next((value for value in order if any(answer.get(key) == value for answer in answers)), order[-1])

    # Off only when it is off on every host that enforces it, and all answered.
    enforcing = [answer for answer in answers if answer.get("uses_allowlist") == "yes"]
    allowlist_off = not silent and bool(enforcing) and all(a.get("allowlist_off") == "yes" for a in enforcing)
    settings = {
        "engine": strongest("engine", "nano", "clickhouse", "unknown"),
        "install_token": strongest("install_token", "public", "private", "none"),
        "install_shared": strongest("install_shared", "yes", "no"),
        "log_filter_core": strongest("log_filter_core", "yes", "no"),
        "allowlist_off": "yes" if allowlist_off else "no",
        # Only the app hosts enforce it; the line does nothing on the others.
        "allowlist_leftover": "yes" if any(a["app"] == "yes" and a.get("allowlist_leftover") == "yes" for a in answers) else "no",
        # Never the settings of the PostgreSQL host instead: it does not know them.
        "settings_incomplete": "yes" if silent or not answers else "no",
    }
    return [part for key, value in settings.items() for part in ("--use", f"{key}={value}")], silent


def pre_upgrade_report(nodes: Sequence[Node], executors: dict[str, Any], postgres: str, role_split: bool) -> str:
    """NAN-6339: the advisory report as text. It never raises."""
    try:
        arguments: list[str] = []
        silent: list[str] = []
        if role_split:
            arguments, silent = pre_upgrade_settings(nodes, executors)
            arguments += ["--limit", "60"]  # with the 20 above: 90 seconds in total
        report = str(executors[postgres].pre_upgrade_check(*arguments).get("report") or "Pre-upgrade check: not run.")
        if silent:
            headline, newline, rest = report.partition("\n")
            report = f"{headline}\nThe settings of these hosts could not be read: {', '.join(silent)}." + newline + rest
        return report
    except Exception as error:  # noqa: BLE001 - advisory
        return f"Pre-upgrade check: not run ({type(error).__name__})."


def say_allowlist_line_once(report: str, warnings: list[str]) -> tuple[str, list[str]]:
    """The report can already list the .env line that the warnings are about. Then
    the report names the hosts, and only the other warnings are left. Only the line of
    the item counts: its title is also in the list of what could not be checked."""
    off = "The IP allowlist is OFF"
    line = "\n     - The .env file has NANO_IP_ALLOWLIST_DISABLED"
    if line not in report:
        return report, warnings
    hosts = [host[:-2] for host, found, _ in (warning.partition(off) for warning in warnings) if found and host]
    if hosts:
        report = report.replace(line, line.replace("file has", f"file on {', '.join(hosts)} has"), 1)
    return report, [warning for warning in warnings if off not in warning]


def print_checks(checks: Sequence[Check]) -> None:
    widths = [4, 8, 18]
    rows = [
        ("FAIL" if not check.passed else "WARN" if check.warning else "PASS", check.node, check.name, check.detail)
        for check in checks
    ]
    for row in rows:
        widths[0] = max(widths[0], len(row[0]))
        widths[1] = max(widths[1], len(row[1]))
        widths[2] = max(widths[2], len(row[2]))
    print(f"{'RESULT':<{widths[0]}}  {'HOST':<{widths[1]}}  {'CHECK':<{widths[2]}}  DETAIL")
    for result, host, name, detail in rows:
        print(f"{result:<{widths[0]}}  {host:<{widths[1]}}  {name:<{widths[2]}}  {detail}")
    passed = sum(check.passed for check in checks)
    warnings = sum(check.passed and check.warning for check in checks)
    # NAN-6136: this counts every row above (all hosts, their identity checks
    # and the coordinator's), so it is larger than each host's step line.
    print(
        f"Preflight: {passed}/{len(checks)} PASS; {len(checks) - passed} FAIL"
        + (f"; {warnings} WARN (passed, but read the WARN line)" if warnings else "")
        + " (all checks in the table: every host, identity and coordinator)"
    )
    notes: list[str] = []
    for check in checks:
        if check.note and check.note not in notes:
            notes.append(check.note)
    for note in notes:
        print("\nACTION NEEDED (see the WARN line above):")
        print(note)


def validate_manifest_ledgers(
    manifest: dict[str, Any], ledgers: Sequence[dict[str, list[list[str]]]], *,
    require_complete: bool = False, schema_profile: str = "udm",
    include_clickhouse: bool = True,
) -> list[Check]:
    expected = json_object(manifest.get("migrations", {}), "manifest.migrations")
    checks: list[Check] = []
    edition = manifest.get("edition")
    groups: dict[str, tuple[str, ...]] = {
        "postgres": ("postgres", "postgres_enterprise") if edition == "enterprise" else ("postgres",),
    }
    if include_clickhouse:
        groups["clickhouse"] = (
            ("clickhouse", "clickhouse_enterprise") if edition == "enterprise" else ("clickhouse",)
        )
    for engine, manifest_keys in groups.items():
        expected_map: dict[str, str] = {}
        optional_expected_map: dict[str, str] = {}

        def normalized_version(value: Any) -> str:
            version = str(value)
            # SQLx stores numeric migration versions as integers, while the
            # signed bundle derives them from filenames such as 001_init.sql.
            # Treat those two canonical spellings as the same migration; keep
            # ClickHouse suffixes/profile namespaces byte-exact.
            if engine == "postgres" and version.isdigit():
                return str(int(version))
            return version

        try:
            for manifest_key in manifest_keys:
                entries = expected.get(manifest_key, [])
                if not isinstance(entries, list):
                    raise UpgradeError(f"manifest {manifest_key} migration list is invalid")
                for entry in entries:
                    item = json_object(entry, f"manifest {manifest_key} migration")
                    version = normalized_version(item["version"])
                    checksum = str(item["checksum"]).lower()
                    if version in expected_map and expected_map[version] != checksum:
                        raise UpgradeError(f"manifest repeats migration {version} with different checksums")
                    expected_map[version] = checksum
            if engine == "clickhouse":
                optional_expected_map.update(CLICKHOUSE_BASELINE_ALLOWLIST)
                profile_entries = PROFILE_LEDGER_ALLOWLIST.get(schema_profile, {})
                for version, checksum in profile_entries.items():
                    expected_map[version] = checksum
        except (KeyError, UpgradeError) as error:
            checks.append(Check(f"ledger-{engine}", False, str(error), "coordinator"))
            continue
        def normalized_checksum(value: str) -> str:
            lowered = value.lower()
            if re.fullmatch(r"[0-9a-f]{64}", lowered):
                return f"sha256:{lowered}"
            if re.fullmatch(r"[0-9a-f]{96}", lowered):
                return f"sha384:{lowered}"
            return lowered

        actual: dict[str, str] = {}
        for ledger in ledgers:
            for version, checksum in ledger.get(engine, []):
                version = normalized_version(version)
                normalized = normalized_checksum(checksum)
                previous = actual.get(version)
                if previous is not None and previous != normalized:
                    checks.append(Check(f"ledger-{engine}", False, f"hosts disagree on migration {version}", "coordinator"))
                actual[version] = normalized

        drifted = sorted(
            version for version, checksum in actual.items()
            if (
                version in expected_map
                and not (
                    engine == "clickhouse"
                    and version in optional_expected_map
                    and checksum == ""
                )
                and expected_map[version] != checksum
            ) or (
                version not in expected_map
                and version in optional_expected_map
                and optional_expected_map[version] != checksum
            )
        )
        # ClickHouse init/overlay sentinels are updated and content-verified by
        # the migrator itself. They are not numbered migrations and therefore
        # do not appear in the release bundle's migration index.
        unknown = sorted(
            version for version in actual
            if version not in expected_map
            and version not in optional_expected_map
            and not (engine == "clickhouse" and version.startswith("__"))
        )
        unapplied = sorted(version for version in expected_map if version not in actual) if require_complete else []
        if drifted or unknown or unapplied:
            detail = "; ".join(filter(None, [
                f"checksum drift {','.join(drifted)}" if drifted else "",
                f"not in target {','.join(unknown)}" if unknown else "",
                f"not applied {','.join(unapplied)}" if unapplied else "",
            ]))
            checks.append(Check(f"ledger-{engine}", False, detail, "coordinator"))
        else:
            suffix = " and target-complete" if require_complete else ""
            checks.append(Check(f"ledger-{engine}", True, f"{len(actual)} applied entries are compatible{suffix}", "coordinator"))
    return checks


def bundle_url_template() -> str:
    """NAN-5812: there is no public bundle host, so `--version` downloads only
    from a mirror the operator configured in NANO_BUNDLE_URL_TEMPLATE."""
    return os.environ.get("NANO_BUNDLE_URL_TEMPLATE", "").strip()


def missing_bundle_source_error(version: str) -> UpgradeError:
    return UpgradeError(
        f"--version {version} needs NANO_BUNDLE_URL_TEMPLATE (a mirror URL with {{version}} and "
        "{edition}); nano publishes no download host for release bundles. Get the bundle and pass "
        "it with --bundle instead. Self-run (enterprise): download "
        f"nano-compose-enterprise-{version}.tar.gz with its .sha256 and .sha256.sig from your "
        "deployment's page in app.nano.rs or with your license values "
        "(https://nano.rs/docs/getting-started/install-compose/); air-gapped installs use the "
        "offline image bundle (https://nano.rs/docs/getting-started/air-gapped/). Open: upgrade "
        "with the get.nano.rs installer or a git checkout of the release tag of "
        "https://github.com/nano-rs/nano"
    )


def bundle_for_version(args: argparse.Namespace, ops: LocalOps, runner: Runner) -> tuple[pathlib.Path, tempfile.TemporaryDirectory[str] | None]:
    if args.bundle:
        return pathlib.Path(args.bundle).expanduser().resolve(), None
    version = canonical_version(args.version)
    template = bundle_url_template()
    if not template:
        raise missing_bundle_source_error(version)
    if set(re.findall(r"{([^{}]+)}", template)) - {"version", "edition"}:
        raise UpgradeError("NANO_BUNDLE_URL_TEMPLATE contains an unsupported placeholder")
    url = template.format(version=version, edition=ops.edition)
    temporary = tempfile.TemporaryDirectory(prefix="nano-upgrade-bundle-")
    destination = pathlib.Path(temporary.name) / f"nano-{version}-{ops.edition}.tar"
    try:
        with urllib.request.urlopen(url, timeout=120) as response, destination.open("wb") as output:
            shutil.copyfileobj(response, output)
    except OSError as error:
        temporary.cleanup()
        raise UpgradeError(
            f"could not download the image bundle for {version} from {url}. Enterprise image "
            "bundles are not published for registry installs: download the signed installer "
            f"package nano-compose-{ops.edition}-{version}.tar.gz (with .sha256 and .sha256.sig) "
            "with your license values, verify its signature, then extract it over the install "
            "directory on every host and pass the package with --bundle (see the Upgrade guide)"
        ) from error
    os.chmod(destination, 0o600)
    return destination, temporary


@contextlib.contextmanager
def preflight_progress(label: str, summary: Callable[[], str] | None = None) -> Any:
    """NAN-5285 (v2.0.13 retest F5): the preflight / dry run printed nothing
    until every host's checks were done (2.5-4.5 minutes over plain ssh: image
    pulls, hook round trips, renders). Stream one line when each phase starts
    and one when it ends, on stderr like the upgrade steps, so an operator
    sees progress as it happens."""
    started = time.monotonic()
    eprint(f"==> {utc_now()} preflight {label}: started")
    try:
        yield
    except BaseException:
        eprint(f"==> {utc_now()} preflight {label}: FAILED after {time.monotonic() - started:.0f}s")
        raise
    detail = ""
    if summary is not None:
        with contextlib.suppress(Exception):
            detail = f" ({summary()})"
    eprint(f"==> {utc_now()} preflight {label}: done in {time.monotonic() - started:.0f}s{detail}")


def run_step(journal: Journal, state: RunState, step: str, function: Callable[[], Any]) -> Any:
    if step in state.done_steps:
        eprint(f"==> resume: already completed {step}")
        previous = next(event for event in reversed(state.events) if event.get("event") == "step_done" and event.get("step") == step)
        return previous.get("result")
    journal.append(state, "step_started", step=step)
    # NAN-5279: one line per step as it starts and ends, so an operator
    # watching over plain SSH (no TTY) sees progress, not 12 silent minutes.
    eprint(f"==> {utc_now()} {step}: started")
    started = time.monotonic()
    try:
        result = function()
    except BaseException as error:
        journal.append(state, "step_failed", step=step, reason=str(error))
        eprint(f"==> {utc_now()} {step}: FAILED after {time.monotonic() - started:.0f}s")
        raise
    journal_lb_hook_calls(journal, state, step, result)
    journal.append(state, "step_done", step=step, result=result)
    eprint(f"==> {utc_now()} {step}: done in {time.monotonic() - started:.0f}s")
    return result


def journal_lb_hook_calls(journal: Journal, state: RunState, step: str, result: Any) -> None:
    """NAN-5285 F8: one `lb_hook` journal event per drain/rejoin hook call a
    step's worker made (host, kind, rc, duration). A resumed step that already
    completed is not re-run, so its calls are never journaled twice; a step
    re-run after a failure journals the calls it makes again."""
    if not isinstance(result, dict):
        return
    for call in result.get("lb_hooks") or []:
        if isinstance(call, dict):
            journal.append(
                state, "lb_hook", step=step,
                **{key: call[key] for key in ("host", "kind", "rc", "at", "duration_ms") if key in call},
            )


def sha256_path(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def require_bundle_digest(path: pathlib.Path, expected: str) -> None:
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise UpgradeError("coordinator did not provide a valid expected bundle digest")
    if sha256_path(path) != expected:
        raise UpgradeError("bundle digest differs from the coordinator-verified bundle")


# NAN-5214: the current Patroni leader's node name. Every coordinator path that
# talks to "the PostgreSQL host" (fence, advisory locks, backups, ledger)
# takes node_sort(nodes, "postgres")[0], so resolving the leader once per
# command and sorting it first keeps those paths on the writable member.
PG_PRIMARY_NODE: str | None = None


def resolve_pg_primary(nodes: Sequence[Node], executors: dict[str, Any]) -> str | None:
    """Ask each postgres node's worker which one holds Patroni leadership."""
    global PG_PRIMARY_NODE
    postgres = sorted((node for node in nodes if "postgres" in node.roles), key=lambda node: node.name)
    if len(postgres) <= 1:
        PG_PRIMARY_NODE = postgres[0].name if postgres else None
        return PG_PRIMARY_NODE
    errors: list[str] = []
    for node in postgres:
        try:
            status = executors[node.name].pg_ha_status()
        except UpgradeError as error:
            errors.append(f"{node.name}: {error}")
            continue
        if status.get("leader"):
            PG_PRIMARY_NODE = node.name
            return node.name
    raise UpgradeError(
        "no postgres host reports Patroni leadership" + (f" ({'; '.join(errors)})" if errors else "")
    )


def roll_postgres_members(
    nodes: Sequence[Node],
    executors: dict[str, Any],
    journal: Any,
    state: Any,
    step: str,
    timeout: int,
    action: Callable[[Node], Any],
    before: Callable[[Node], None] | None = None,
) -> None:
    """NAN-5214: apply `action` to every Patroni member, replicas first.

    Before the leader's turn, leadership moves to a streaming (preferably
    synchronous) member that has already been handled, so PostgreSQL stays
    writable and a recreate never hits the primary.
    """
    members = node_sort(nodes, "postgres")
    leader_name = resolve_pg_primary(nodes, executors)
    ordered = [n for n in members if n.name != leader_name] + [n for n in members if n.name == leader_name]
    for node in ordered:
        if before is not None:
            before(node)
        if node.name == leader_name:
            def switch(node: Node = node) -> dict[str, Any]:
                status = executors[node.name].pg_ha_status()
                if not status.get("leader"):
                    return {"switched": False, "reason": "no longer the leader"}
                streaming = [
                    m for m in status.get("members", [])
                    if m.get("member") != status.get("member") and m.get("state") == "streaming"
                ]
                preferred = [m for m in streaming if m.get("role") == "Sync Standby"] or streaming
                if not preferred:
                    raise UpgradeError("no streaming replica can take PostgreSQL leadership")
                return executors[node.name].pg_switchover(str(preferred[0]["member"]), timeout)

            run_step(journal, state, f"switchover:{step}:{node.name}", switch)
        run_step(journal, state, f"{step}:postgres:{node.name}", lambda node=node: action(node))
    resolve_pg_primary(nodes, executors)


def _load_pg_ha_system_id() -> Any:
    """scripts/lib/pg_ha_system_id.py, shared with install.sh (NAN-5214)."""
    path = pathlib.Path(__file__).resolve().parent / "lib" / "pg_ha_system_id.py"
    spec = importlib.util.spec_from_file_location("nano_pg_ha_system_id", path)
    if spec is None or spec.loader is None:
        raise UpgradeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def node_sort(nodes: Iterable[Node], role: str) -> list[Node]:
    if role == "postgres" and PG_PRIMARY_NODE is not None:
        return sorted(
            (node for node in nodes if role in node.roles),
            key=lambda node: (node.name != PG_PRIMARY_NODE, node.name),
        )
    if role == "keeper":
        return sorted((node for node in nodes if role in node.roles), key=lambda node: node.keeper_id or 0)
    if role == "clickhouse":
        return sorted((node for node in nodes if role in node.roles), key=lambda node: (node.clickhouse_shard or 0, node.clickhouse_replica or 0))
    return sorted((node for node in nodes if role in node.roles), key=lambda node: node.name)


def role_node_pairs(
    nodes: Iterable[Node], roles: Iterable[str], *, dependents_first: bool = False,
) -> list[tuple[Node, str]]:
    selected = set(roles)
    ordered_roles = [role for role in ROLE_ORDER if role in selected]
    if selected != set(ordered_roles):
        raise UpgradeError(f"unknown dependency-ordered roles: {sorted(selected - set(ordered_roles))}")
    if dependents_first:
        ordered_roles.reverse()
    materialized = list(nodes)
    return [
        (node, role)
        for role in ordered_roles
        for node in node_sort(materialized, role)
    ]


@dataclasses.dataclass(frozen=True)
class BackupComponent:
    component_id: str
    kind: str
    node: Node


def backup_components_for(
    nodes: Sequence[Node], role_split: bool, include_clickhouse_data: bool = True,
) -> list[BackupComponent]:
    """Hosts that write a bundle. Without ClickHouse data (the NAN-5202
    default) a role-split set is the PostgreSQL component alone."""
    if not role_split:
        if len(nodes) != 1:
            raise UpgradeError("single-node backup requires exactly one host")
        return [BackupComponent("single", "auto", nodes[0])]
    postgres = node_sort(nodes, "postgres")
    clickhouse = [
        node for node in node_sort(nodes, "clickhouse")
        if node.clickhouse_replica == 1
    ]
    if not postgres:
        raise UpgradeError("consistent backup requires a PostgreSQL host")
    shards = {node.clickhouse_shard for node in clickhouse}
    expected = {
        node.clickhouse_shard for node in nodes if "clickhouse" in node.roles
    }
    if shards != expected:
        raise UpgradeError("consistent backup requires replica 1 for every ClickHouse shard")
    components = [BackupComponent("postgres", "postgres", postgres[0])]
    if not include_clickhouse_data:
        return components
    components.extend(
        BackupComponent(f"clickhouse-shard-{node.clickhouse_shard}", "clickhouse", node)
        for node in clickhouse
    )
    return components


def backup_nodes_for(
    nodes: Sequence[Node], role_split: bool, include_clickhouse_data: bool = True,
) -> list[Node]:
    """Compatibility view for callers that only need the selected hosts."""
    return [
        component.node
        for component in backup_components_for(nodes, role_split, include_clickhouse_data)
    ]


def create_consistent_backup_set(
    nodes: Sequence[Node], executors: dict[str, NodeExecutor], *,
    key: pathlib.Path, backup_root: pathlib.Path, run_id: str, epoch: str,
    role_split: bool, timeout: int, require_lb_hooks: bool,
    nano_cli: pathlib.Path, runner: Runner, clickhouse_disk: str = "backups",
    gate_run_id: str | None = None,
    record_event: Callable[..., None] | None = None,
    manual_fence: ManualBackupFence | None = None,
    manual_deployment: dict[str, Any] | None = None,
    manual_inventory: str = "",
    boundary_hook: Callable[[str], None] | None = None,
    include_clickhouse_data: bool = False,
) -> dict[str, Any]:
    """Capture one recovery set while the live ingest data plane stays online.

    By default (NAN-5202) no ClickHouse data is captured: PostgreSQL plus
    configuration only, and the ClickHouse schema is rebuilt from migrations
    on restore. ``include_clickhouse_data`` restores the full ClickHouse
    capture."""
    started = time.monotonic()
    emit = record_event or (lambda *_args, **_fields: None)

    def emit_lb_hooks(step: str, result: Any) -> None:
        # NAN-5285 F8: the drain/rejoin calls the backup's writer fence made.
        for call in (result.get("lb_hooks") or []) if isinstance(result, dict) else []:
            if isinstance(call, dict):
                emit("lb_hook", step=step, **{
                    key: call[key] for key in ("host", "kind", "rc", "at", "duration_ms")
                    if key in call
                })
    components = backup_components_for(nodes, role_split, include_clickhouse_data)
    writer_resume_pairs = role_node_pairs(nodes, ("app",)) if role_split else []
    writer_quiesce_pairs = (
        role_node_pairs(nodes, ("app",), dependents_first=True)
        if role_split else []
    )
    gates: dict[str, pathlib.Path] = {}
    futures: dict[str, concurrent.futures.Future[str]] = {}
    executor_pool: concurrent.futures.ThreadPoolExecutor | None = None
    writer_plans: dict[tuple[str, str], list[str]] = {}
    quiesced: list[tuple[Node, str]] = []
    resumed: set[tuple[str, str]] = set()
    writer_down_started: float | None = None
    writer_down_ms = 0
    primary_error: BaseException | None = None
    recovery = ""
    gate_id = safe_name(gate_run_id or run_id, "backup gate run id")
    backup_results: list[str] = []
    mutation_lease: Any | None = None
    mutation_active = False
    app_nodes = node_sort(nodes, "app") if role_split else []
    postgres_nodes = node_sort(nodes, "postgres") if role_split else []
    api_fence_capable = False

    def component_gate_id(component: BackupComponent) -> str:
        return safe_name(
            f"{gate_id}-{component.component_id}", "backup component gate run id",
        )

    def boundary(name: str) -> None:
        if manual_fence is not None:
            manual_fence.phase(name)
        if boundary_hook is not None:
            boundary_hook(name)

    def wait_for_gate(marker: str) -> None:
        deadline = time.monotonic() + timeout
        pending = {component.component_id for component in components}
        while pending:
            for component in components:
                if component.component_id not in pending:
                    continue
                future = futures[component.component_id]
                if future.done():
                    future.result()
                status = executors[component.node.name].backup_gate(
                    component_gate_id(component), "status",
                )
                if status.get(marker):
                    pending.remove(component.component_id)
            if pending and time.monotonic() >= deadline:
                raise UpgradeError(
                    f"timed out waiting for backup snapshot gate {marker.replace('_', '-')} "
                    f"on {', '.join(sorted(pending))}"
                )
            if pending:
                time.sleep(0.5)

    def resume_quiesced() -> list[str]:
        errors: list[str] = []
        for node, role in writer_resume_pairs:
            key_pair = (node.name, role)
            if key_pair not in {(item.name, item_role) for item, item_role in quiesced}:
                continue
            if key_pair in resumed:
                continue
            try:
                result = executors[node.name].resume_writers(
                    role, timeout, require_lb_hooks, writer_plans[key_pair],
                )
                resumed.add(key_pair)
                emit_lb_hooks("backup:writer-resume", result)
                emit("writer_resumed", node=node.name, role=role, result=result)
            except BaseException as error:
                errors.append(f"{node.name}/{role}: {error}")
        return errors

    try:
        if role_split:
            if not app_nodes or not postgres_nodes:
                raise UpgradeError(
                    "consistent backup requires at least one app host and a PostgreSQL host"
                )
            # NAN-5213: the PostgreSQL mutation fence is honoured by an API
            # only if its image has the capability. With several app hosts
            # every API must have it; otherwise every API is stopped.
            api_fence_capable = all(
                executors[node.name].api_mutation_fence_capable() for node in app_nodes
            )
            for component in components:
                result = executors[component.node.name].backup_gate(
                    component_gate_id(component), "prepare",
                )
                gate = pathlib.Path(str(result.get("gate", "")))
                if not gate.is_absolute():
                    raise UpgradeError(
                        f"host {component.node.name} returned an invalid backup snapshot gate"
                    )
                gates[component.component_id] = gate
                emit(
                    "backup_gate_prepared", node=component.node.name,
                    component=component.component_id, gate=str(gate),
                    gate_run_id=component_gate_id(component),
                )
        executor_pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=max(1, len(components)),
            thread_name_prefix="nano-backup",
        )
        for component in components:
            output = backup_root / component.component_id if role_split else backup_root
            futures[component.component_id] = executor_pool.submit(
                executors[component.node.name].backup,
                key, output, run_id, epoch, role_split,
                gates.get(component.component_id), clickhouse_disk,
                component.kind if role_split else None,
                include_clickhouse_data,
            )
            emit(
                "component_backup_started", node=component.node.name,
                component=component.component_id, output=str(output),
            )

        if role_split:
            wait_for_gate("preflight_ready")
            for node, role in writer_quiesce_pairs:
                snapshot = executors[node.name].running_writers(role)
                raw_services = snapshot.get("services")
                if not isinstance(raw_services, list) or not all(
                    isinstance(service, str) for service in raw_services
                ):
                    raise UpgradeError(
                        f"host {node.name} returned an invalid running writer set"
                    )
                services = exact_role_services(role, raw_services, writers_only=True)
                if api_fence_capable:
                    services = [service for service in services if service != "nano-api"]
                writer_plans[(node.name, role)] = services
                emit(
                    "writer_quiesce_planned", node=node.name, role=role,
                    services=services,
                )
            emit(
                "api_mutation_fence_planned", capable=api_fence_capable,
                node=app_nodes[0].name,
                nodes=[node.name for node in app_nodes],
                fallback_stops_api=not api_fence_capable,
            )
            if manual_fence is not None:
                if manual_deployment is None:
                    raise UpgradeError("manual backup fence requires deployment identity")
                manual_fence.begin({
                    "run_id": run_id,
                    "phase": "planned",
                    "created_at": utc_now(),
                    "inventory": manual_inventory,
                    "deployment": manual_deployment,
                    "api_fence": api_fence_capable,
                    "postgres_node": postgres_nodes[0].name,
                    "gates": [
                        {
                            "component": component.component_id,
                            "node": component.node.name,
                            "gate_run_id": component_gate_id(component),
                        }
                        for component in components
                    ],
                    "writers": [
                        {"node": node, "role": role, "services": services}
                        for (node, role), services in sorted(writer_plans.items())
                    ],
                })
            boundary("planned")
            if api_fence_capable:
                executors[postgres_nodes[0].name].set_api_mutation_fence(True, run_id)
                mutation_active = True
                emit(
                    "api_mutation_fence_activated", node=postgres_nodes[0].name,
                    owner=run_id,
                )
                pending_mutation_lease = executors[
                    postgres_nodes[0].name
                ].backup_mutation_lock(timeout)
                pending_mutation_lease.__enter__()
                mutation_lease = pending_mutation_lease
                emit("api_mutations_drained", node=postgres_nodes[0].name)
            writer_down_started = time.monotonic()
            for node, role in writer_quiesce_pairs:
                key_pair = (node.name, role)
                # Resume the exact plan even if the stop command reports an
                # error after partially stopping a multi-service app role.
                # Starting an already-running planned writer is idempotent;
                # omitting a partially stopped one is a data-availability bug.
                quiesced.append((node, role))
                result = executors[node.name].quiesce(
                    role, timeout, require_lb_hooks, writer_plans[key_pair],
                )
                emit_lb_hooks("backup:writer-quiesce", result)
                emit("writer_quiesced", node=node.name, role=role, result=result)
            boundary("stopped")
            for component in components:
                executors[component.node.name].backup_gate(
                    component_gate_id(component), "release",
                )
                emit(
                    "backup_gate_released", node=component.node.name,
                    component=component.component_id,
                )
            boundary("released")
            wait_for_gate("snapshot_ready")
            resume_errors = resume_quiesced()
            writer_down_ms = round((time.monotonic() - writer_down_started) * 1000)
            if resume_errors:
                raise UpgradeError(
                    "backup snapshots completed but writer resume failed on "
                    + "; ".join(resume_errors)
                )
            boundary("resumed")
            if mutation_lease is not None:
                mutation_lease.__exit__(None, None, None)
                mutation_lease = None
            if mutation_active:
                executors[postgres_nodes[0].name].set_api_mutation_fence(False, run_id)
                mutation_active = False
                emit(
                    "api_mutation_fence_cleared", node=postgres_nodes[0].name,
                    owner=run_id,
                )

        remote_results = [
            futures[component.component_id].result() for component in components
        ]
        for component, result in zip(components, remote_results):
            local_output = (
                backup_root / component.component_id if role_split else backup_root
            )
            returned_output = pathlib.Path(result)
            if returned_output != local_output:
                raise UpgradeError(
                    f"host {component.node.name} returned backup path {returned_output}; "
                    f"expected {local_output}"
                )
            collected = executors[component.node.name].collect_backup(
                returned_output, local_output,
            )
            backup_results.append(str(collected))
            emit(
                "component_backup_completed", node=component.node.name,
                component=component.component_id,
                backup=str(collected), remote_backup=result,
            )
        if role_split:
            recovery_set = backup_root / "recovery-set"
            arguments = [
                str(nano_cli), "recovery-set-create", "--key-file", str(key),
                "--output", str(recovery_set),
            ]
            for backup in backup_results:
                arguments.extend(["--bundle", backup])
            runner.run(arguments, timeout=7200)
            recovery = str(recovery_set)
    except BaseException as error:
        primary_error = error
    finally:
        if primary_error is not None:
            for component in components:
                if component.component_id not in gates:
                    continue
                with contextlib.suppress(BaseException):
                    executors[component.node.name].backup_gate(
                        component_gate_id(component), "abort",
                    )
        resume_errors = resume_quiesced()
        mutation_errors: list[str] = []
        if mutation_lease is not None:
            try:
                mutation_lease.__exit__(None, None, None)
            except BaseException as error:
                mutation_errors.append(f"mutation lock release: {error}")
            mutation_lease = None
        if mutation_active:
            try:
                executors[postgres_nodes[0].name].set_api_mutation_fence(False, run_id)
                mutation_active = False
            except BaseException as error:
                mutation_errors.append(f"mutation fence clear: {error}")
        if executor_pool is not None:
            executor_pool.shutdown(wait=True, cancel_futures=False)
        cleanup_errors: list[str] = []
        for component in components:
            if component.component_id not in gates:
                continue
            try:
                executors[component.node.name].backup_gate(
                    component_gate_id(component), "cleanup",
                )
            except BaseException as error:
                cleanup_errors.append(
                    f"{component.node.name}/{component.component_id}: {error}"
                )
        if (
            manual_fence is not None
            and not resume_errors
            and not mutation_errors
            and not cleanup_errors
        ):
            manual_fence.complete()
        if primary_error is not None:
            details = []
            if resume_errors:
                details.append("writer resume failed on " + "; ".join(resume_errors))
            if mutation_errors:
                details.append("API mutation recovery failed: " + "; ".join(mutation_errors))
            if cleanup_errors:
                details.append("gate cleanup failed on " + "; ".join(cleanup_errors))
            if details:
                raise UpgradeError(
                    f"backup failed ({primary_error}); " + "; ".join(details)
                ) from primary_error
            raise primary_error
        if resume_errors:
            raise UpgradeError(
                "backup completed but writer resume failed on " + "; ".join(resume_errors)
            )
        if mutation_errors:
            raise UpgradeError(
                "backup completed but API mutation recovery failed: "
                + "; ".join(mutation_errors)
            )
        if cleanup_errors:
            raise UpgradeError(
                "backup completed but snapshot gate cleanup failed on "
                + "; ".join(cleanup_errors)
            )

    return {
        "backups": backup_results,
        "recovery_set": recovery,
        "writers": [
            {"node": node, "role": role, "services": services}
            for (node, role), services in sorted(writer_plans.items())
        ],
        "writers_down_ms": writer_down_ms,
        "total_ms": round((time.monotonic() - started) * 1000),
    }


def deployment_identity(
    nodes: Sequence[Node], *, role_split: bool, remote_install_dir: pathlib.Path,
) -> dict[str, Any]:
    document = {
        "role_split": role_split,
        "remote_install_dir": str(remote_install_dir),
        "nodes": [
            {
                "name": node.name,
                "host_id": node.host_id,
                "address": node.address,
                "roles": sorted(node.roles),
                "clickhouse_shard": node.clickhouse_shard,
                "clickhouse_replica": node.clickhouse_replica,
                "keeper_id": node.keeper_id,
                "ssh_user": node.ssh_user,
                "ssh_port": node.ssh_port,
                "ssh_identity": node.ssh_identity,
            }
            for node in sorted(nodes, key=lambda item: item.name)
        ],
    }
    encoded = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
    return {"sha256": hashlib.sha256(encoded).hexdigest(), "document": document}


def recover_manual_backup_fence(
    fence: ManualBackupFence,
    nodes: Sequence[Node],
    executors: dict[str, NodeExecutor],
    deployment: dict[str, Any],
    *,
    timeout: int,
    require_lb_hooks: bool,
) -> bool:
    """Recover an exact manual plan left by coordinator death."""
    if not fence.exists():
        return False
    value = fence.load()
    if value.get("deployment") != deployment:
        raise UpgradeError(
            "unrecovered manual backup fence belongs to a different inventory/deployment"
        )
    by_name = {node.name: node for node in nodes}
    run_id = safe_name(str(value.get("run_id", "")), "manual backup fence run id")
    raw_gates = value.get("gates")
    raw_writers = value.get("writers")
    if not isinstance(raw_gates, list) or not isinstance(raw_writers, list):
        raise UpgradeError("manual backup fence recovery plan is invalid")
    gates: list[tuple[NodeExecutor, str, str]] = []
    for raw in raw_gates:
        item = json_object(raw, "manual backup component gate")
        node_name = str(item.get("node", ""))
        component = safe_name(str(item.get("component", "")), "backup component")
        gate_run_id = safe_name(str(item.get("gate_run_id", "")), "backup gate run id")
        if node_name not in by_name:
            raise UpgradeError("manual backup fence names a host absent from inventory")
        gates.append((executors[node_name], gate_run_id, component))
    writers: list[tuple[NodeExecutor, str, list[str]]] = []
    for raw in raw_writers:
        item = json_object(raw, "manual backup writer plan")
        node_name = str(item.get("node", ""))
        role = str(item.get("role", ""))
        raw_services = item.get("services")
        if (
            node_name not in by_name
            or role not in by_name[node_name].roles
            or not isinstance(raw_services, list)
            or not all(isinstance(service, str) for service in raw_services)
        ):
            raise UpgradeError("manual backup fence contains an invalid writer plan")
        writers.append((
            executors[node_name], role,
            exact_role_services(role, raw_services, writers_only=True),
        ))
    postgres_name = str(value.get("postgres_node", ""))
    if postgres_name not in by_name or "postgres" not in by_name[postgres_name].roles:
        raise UpgradeError("manual backup fence PostgreSQL host is absent from inventory")

    fence.phase("recovering")
    for executor, gate_run_id, _component in gates:
        executor.backup_gate(gate_run_id, "abort")
    for executor, role, services in writers:
        executor.resume_writers(role, timeout, require_lb_hooks, services)
    if value.get("api_fence") is True:
        # NAN-5214: the fence row lives on the PostgreSQL primary, which may
        # have moved since the journal recorded `postgres_node` (failover or
        # switchover). Clear it on the current Patroni leader.
        current = resolve_pg_primary(list(by_name.values()), executors) or postgres_name
        executors[current].set_api_mutation_fence(False, run_id)

    cleanup_errors: list[str] = []
    for executor, gate_run_id, component in gates:
        deadline = time.monotonic() + min(timeout, 30)
        while True:
            try:
                executor.backup_gate(gate_run_id, "cleanup")
                break
            except BaseException as error:
                if time.monotonic() >= deadline:
                    cleanup_errors.append(f"{component}: {error}")
                    break
                time.sleep(0.25)
    if cleanup_errors:
        raise UpgradeError(
            "manual backup fence could not clean component gates: "
            + "; ".join(cleanup_errors)
        )
    fence.complete()
    return True


def stable_runtime_identity(value: dict[str, Any]) -> dict[str, Any]:
    return {key: item for key, item in value.items() if key != "version"}


def runtime_identity_checks(
    node: Node,
    actual: dict[str, Any],
    manifest: dict[str, Any],
    *,
    source_version: str,
    target_version: str,
    prepare_started: bool,
    prepared: bool,
    recorded: dict[str, Any] | None,
    role_split: bool,
) -> list[Check]:
    checks: list[Check] = []

    def exact(name: str, observed: Any, expected: Any) -> None:
        if observed == expected:
            checks.append(Check(name, True, f"{observed!r} matches", node.name))
        else:
            checks.append(Check(name, False, f"expected {expected!r}; observed {observed!r}", node.name))

    exact("identity-host", actual.get("host_name"), node.name)
    exact("identity-host-id", actual.get("host_id"), node.host_id)
    exact("identity-address", actual.get("address"), node.address)
    exact("identity-roles", actual.get("roles"), sorted(node.roles))
    exact("identity-shard", actual.get("clickhouse_shard"), node.clickhouse_shard)
    exact("identity-replica", actual.get("clickhouse_replica"), node.clickhouse_replica)
    exact("identity-keeper", actual.get("keeper_id"), node.keeper_id)
    exact("identity-edition", actual.get("edition"), manifest.get("edition"))
    if role_split:
        deployment_id = actual.get("deployment_id")
        deployment_sha = actual.get("deployment_identity_sha256")
        deployment_ok = bool(
            isinstance(deployment_id, str) and SAFE_NAME_RE.fullmatch(deployment_id)
            and isinstance(deployment_sha, str) and re.fullmatch(r"[0-9a-f]{64}", deployment_sha)
        )
        checks.append(Check(
            "identity-deployment", deployment_ok,
            "rendered deployment identity is pinned" if deployment_ok else "rendered deployment identity is invalid",
            node.name,
        ))
    if recorded is not None:
        exact("identity-journal", stable_runtime_identity(actual), stable_runtime_identity(recorded))

    observed_version = str(actual.get("version", ""))
    expected_version = target_version if prepared else source_version
    if prepared:
        exact("identity-version", observed_version, expected_version)
    elif prepare_started:
        accepted = observed_version in {source_version, target_version}
        checks.append(Check(
            "identity-prepare-version", accepted,
            f"{observed_version} is journaled source-or-target"
            if accepted else (
                f"expected journaled source {source_version} or target {target_version}; "
                f"observed {observed_version}"
            ),
            node.name,
        ))
    else:
        for item in check_version_path(observed_version, manifest, str(actual.get("edition", ""))):
            checks.append(Check(f"worker-{item.name}", item.passed, item.detail, node.name))
        exact("identity-source-version", observed_version, expected_version)
    return checks


@contextlib.contextmanager
def acquire_process_lock(install_dir: pathlib.Path) -> Iterable[None]:
    try:
        descriptor = os.open(install_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError as error:
        raise UpgradeError(f"cannot open install directory for upgrade locking: {install_dir}") from error
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as error:
        os.close(descriptor)
        raise UpgradeError("another live nano upgrade/rollback process holds the install lock") from error
    # NAN-5963: the backup and restore this operation runs through
    # `scripts/nano` run under this lock instead of waiting for it.
    previous = os.environ.get("NANO_INSTALL_LOCK_OWNER")
    os.environ["NANO_INSTALL_LOCK_OWNER"] = f"{os.getpid()}:{install_dir}"
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("NANO_INSTALL_LOCK_OWNER", None)
        else:
            os.environ["NANO_INSTALL_LOCK_OWNER"] = previous
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def make_executors(args: argparse.Namespace, ops: LocalOps, runner: Runner) -> tuple[list[Node], dict[str, NodeExecutor], bool]:
    for kind in ("drain", "rejoin"):
        value = getattr(args, f"lb_{kind}_command", None)
        if value:
            os.environ[f"NANO_UPGRADE_LB_{kind.upper()}_COMMAND"] = value
    if args.inventory:
        nodes, _ = load_inventory(pathlib.Path(args.inventory).expanduser().resolve())
        role_split = True
    elif ops.role_env:
        raise UpgradeError("role-split upgrade requires --inventory on the coordinator")
    else:
        nodes = [Node("single", "127.0.0.1", ops.roles)]
        role_split = False
    remote_install = pathlib.Path(args.remote_install_dir or str(ops.install_dir))
    executors = {
        node.name: NodeExecutor(node, ops, runner, remote_install, ops.host_name)
        for node in nodes
    }
    return nodes, executors, role_split


def validate_backup_runtime_identities(
    nodes: Sequence[Node], executors: dict[str, NodeExecutor],
) -> dict[str, dict[str, Any]]:
    identities: dict[str, dict[str, Any]] = {}
    common: set[tuple[Any, Any, Any, Any]] = set()
    for node in nodes:
        actual = executors[node.name].runtime_identity()
        expected = {
            "host_name": node.name,
            "host_id": node.host_id,
            "address": node.address,
            "roles": sorted(node.roles),
            "clickhouse_shard": node.clickhouse_shard,
            "clickhouse_replica": node.clickhouse_replica,
            "keeper_id": node.keeper_id,
        }
        drift = [
            f"{field} expected {value!r}, observed {actual.get(field)!r}"
            for field, value in expected.items()
            if actual.get(field) != value
        ]
        if drift:
            raise UpgradeError(
                f"backup inventory/runtime identity mismatch on {node.name}: "
                + "; ".join(drift)
            )
        deployment_id = actual.get("deployment_id")
        deployment_sha = actual.get("deployment_identity_sha256")
        if not isinstance(deployment_id, str) or not SAFE_NAME_RE.fullmatch(deployment_id):
            raise UpgradeError(f"host {node.name} has an invalid deployment id")
        if not isinstance(deployment_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", deployment_sha):
            raise UpgradeError(f"host {node.name} has an invalid deployment identity digest")
        common.add((
            deployment_id, deployment_sha,
            canonical_version(str(actual.get("version", ""))),
            actual.get("edition"),
        ))
        identities[node.name] = actual
    if len(common) != 1:
        raise UpgradeError(
            "backup workers disagree on deployment identity, release version, or edition"
        )
    return identities


def backup_set_command(args: argparse.Namespace) -> int:
    install_dir = pathlib.Path(args.install_dir).expanduser().resolve()
    nano_cli = pathlib.Path(args.nano_cli or SCRIPT_DIR / "nano").expanduser().resolve()
    raw_key = pathlib.Path(args.backup_key_file).expanduser()
    if raw_key.is_symlink() or not raw_key.is_file():
        raise UpgradeError("--backup-key-file must be a regular non-symlink file")
    key = raw_key.resolve()
    runner = Runner()
    ops = LocalOps(install_dir, nano_cli, runner)
    run_id = f"backup-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    raw_backup_root = pathlib.Path(
        args.backup_output or install_dir / "backups" / run_id
    ).expanduser()
    if raw_backup_root.is_symlink() or raw_backup_root.exists():
        raise UpgradeError(f"backup output already exists: {raw_backup_root}")
    backup_root = raw_backup_root.resolve()
    if backup_root.exists():
        raise UpgradeError(f"backup output already exists: {backup_root}")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,63}", args.clickhouse_disk):
        raise UpgradeError("--clickhouse-disk is invalid")
    epoch = utc_now()
    with acquire_process_lock(install_dir):
        nodes, executors, role_split = make_executors(args, ops, runner)
        if not role_split:
            raise UpgradeError("backup-set requires a role-split --inventory")
        remote_install = pathlib.Path(args.remote_install_dir or str(install_dir))
        normalized_deployment = deployment_identity(
            nodes, role_split=True, remote_install_dir=remote_install,
        )
        manual_fence = ManualBackupFence(install_dir)
        require_lb_hooks = sum("ingest" in node.roles for node in nodes) > 1
        recovered = recover_manual_backup_fence(
            manual_fence, nodes, executors, normalized_deployment,
            timeout=args.timeout, require_lb_hooks=require_lb_hooks,
        )
        if recovered:
            eprint("Recovered an incomplete manual backup fence before starting a new backup.")
        identities = validate_backup_runtime_identities(nodes, executors)
        # NAN-5214: the Patroni leader sorts first (see resolve_pg_primary).
        resolve_pg_primary(nodes, executors)
        postgres_nodes = node_sort(nodes, "postgres")
        if not postgres_nodes:
            raise UpgradeError("backup-set requires a PostgreSQL host")
        try:
            with executors[postgres_nodes[0].name].upgrade_lock():
                summary = create_consistent_backup_set(
                    nodes, executors,
                    key=key, backup_root=backup_root, run_id=run_id, epoch=epoch,
                    role_split=True, timeout=args.timeout,
                    require_lb_hooks=require_lb_hooks,
                    nano_cli=nano_cli, runner=runner,
                    clickhouse_disk=args.clickhouse_disk,
                    include_clickhouse_data=getattr(args, "include_clickhouse_data", False),
                    manual_fence=manual_fence,
                    manual_deployment=normalized_deployment,
                    manual_inventory=str(pathlib.Path(args.inventory).expanduser().resolve()),
                )
        except BaseException as error:
            ops.audit(run_id, "nano_backup_set", False, {"reason": str(error)})
            raise
        ops.audit(
            run_id, "nano_backup_set", True,
            {
                "inventory_hosts": sorted(identities),
                "recovery_set": summary["recovery_set"],
                "writers_down_ms": summary["writers_down_ms"],
                "total_ms": summary["total_ms"],
            },
        )
    print(f"Backup set complete: {summary['recovery_set']}")
    print(
        "Backup timing: "
        f"writers_down_ms={summary['writers_down_ms']} total_ms={summary['total_ms']}"
    )
    return 0


def abandon_command(args: argparse.Namespace) -> int:
    install_dir = pathlib.Path(args.install_dir).expanduser().resolve()
    nano_cli = pathlib.Path(args.nano_cli or SCRIPT_DIR / "nano").expanduser().resolve()
    reason = str(args.abandon_reason or "").strip()
    if not reason or len(reason) > 500 or any(ord(character) < 0x20 for character in reason):
        raise UpgradeError("--abandon-reason must be a non-empty bounded printable explanation")
    runner = Runner()
    ops = LocalOps(install_dir, nano_cli, runner)
    with acquire_process_lock(install_dir):
        journal = Journal(install_dir)
        state = journal.load_latest_incomplete()
        if state.run_id != args.abandon_incomplete:
            raise UpgradeError(
                f"latest incomplete run is {state.run_id}; explicit abandon requested "
                f"{args.abandon_incomplete}"
            )
        started = state.latest("run_started") or {}
        if not args.inventory and started.get("inventory"):
            args.inventory = str(started["inventory"])
        if not args.remote_install_dir and started.get("remote_install_dir"):
            args.remote_install_dir = str(started["remote_install_dir"])
        nodes, executors, _ = make_executors(args, ops, runner)
        # NAN-5214: the Patroni leader sorts first (see resolve_pg_primary).
        resolve_pg_primary(nodes, executors)
        postgres_nodes = node_sort(nodes, "postgres")
        if not postgres_nodes:
            raise UpgradeError("abandon requires a PostgreSQL host")
        with executors[postgres_nodes[0].name].upgrade_lock():
            close_incomplete_run(journal, state, ops, nodes, executors, reason)
    print(f"Abandoned incomplete upgrade {state.run_id} after explicit reconciliation audit.")
    return 0


def close_incomplete_run(
    journal: Journal, state: RunState, ops: Any, nodes: Sequence[Node],
    executors: dict[str, Any], reason: str, *, automatic: bool = False,
) -> None:
    """Journal and audit `run_abandoned` for `state`. The caller holds the
    install lock and the PostgreSQL upgrade lock. NAN-5969: `automatic` marks
    the upgrade closing a run stopped only at its SIEM Health gate."""
    # NAN-5488: an abandoned run must not leave an ingest edge closed.
    for node in node_sort(nodes, "ingest"):
        try:
            reopened = executors[node.name].reconcile_ingest_edge_closure()
        except (UpgradeError, OSError, ValueError) as error:
            eprint(
                f"WARNING: could not reopen the ingest edge on {node.name}: {error}. Check it "
                "with `scripts/nano cluster-health` there"
            )
            continue
        if reopened.get("reconciled"):
            journal.append(state, "ingest_edge_reopened_on_abandon", node=node.name)
    extra = {"automatic": True} if automatic else {}
    journal.append(
        state, "run_abandoned", reason=reason, reconciled_by_uid=os.getuid(),
        reconciled_on=socket.gethostname(), **extra,
    )
    ops.audit(
        state.run_id, "nano_upgrade_abandon", True,
        {"reason": reason, "reconciled_by_uid": os.getuid(), **extra},
    )


def probe_running_versions(ops: Any) -> list[str]:
    """NAN-5969: the running first-party release tags, or [] (which never
    closes a run) when they cannot be read."""
    try:
        return list(ops.running_first_party_versions())
    except (UpgradeError, OSError, ValueError, AttributeError) as error:
        eprint(f"note: could not list the running nano images: {error}")
        return []


def stuck_run_refusal(run_id: str) -> UpgradeError:
    return UpgradeError(
        f"incomplete upgrade journal {run_id} exists; resume it or use "
        "the explicit audited abandon operation"
    )


def only_unfinished_run(journal: Journal, expected: RunState | None = None) -> RunState | None:
    """NAN-5969: the single unfinished run, or None. More than one (or, with
    `expected`, any other run or a changed journal) refuses before any write."""
    unfinished = journal.find_all_incomplete()
    if not unfinished:
        return None
    if len(unfinished) > 1:
        raise stuck_run_refusal(unfinished[0].run_id)
    current = unfinished[0]
    if expected is not None and (
        current.run_id != expected.run_id or current.events != expected.events
    ):
        raise UpgradeError(
            f"incomplete upgrade journal {current.run_id} changed while the upgrade was "
            "checking it; run the upgrade again"
        )
    return current


def close_stuck_run(
    journal: Journal, stuck: RunState, ops: Any, nodes: Sequence[Node],
    executors: dict[str, Any], *, new_target: str,
) -> None:
    """NAN-5969: close an earlier upgrade that stopped only at its SIEM Health
    gate (NAN-5957/5958) so the newer release can install. The caller holds the
    install lock and the PostgreSQL upgrade lease, and preflight has passed.
    The journal is re-read and re-checked here; any change refuses."""
    current = only_unfinished_run(journal, stuck)
    if current is None:
        raise UpgradeError(
            f"incomplete upgrade journal {stuck.run_id} changed while the upgrade was "
            "checking it; run the upgrade again"
        )
    why_not = stuck_at_siem_health(
        current, installed_version=ops.version, edition=ops.edition,
        new_target=new_target, running_versions=probe_running_versions(ops),
        role_split=bool(ops.role_env) or len(nodes) != 1,
    )
    if why_not is not None:
        raise stuck_run_refusal(current.run_id)
    started = current.latest("run_started") or {}
    source = str(started.get("installed_version", ""))
    target = str(started.get("target_version", ""))
    reason = (
        f"Closed by the upgrade to {new_target}: the {source} to {target} upgrade finished "
        f"every change step and {target} is installed and running; it stopped only at "
        "the final SIEM Health check (NAN-5958), so there was nothing to undo."
    )
    eprint(
        f"note: closing unfinished upgrade {current.run_id} ({source} to {target}). Every "
        f"change step finished and {target} is installed; it stopped only at the final "
        "SIEM Health check. This is recorded in its journal and in the audit log."
    )
    close_incomplete_run(journal, current, ops, nodes, executors, reason, automatic=True)
    remaining = journal.find_latest_incomplete()
    if remaining is not None:
        raise stuck_run_refusal(remaining.run_id)


def upgrade_command(args: argparse.Namespace) -> int:
    if getattr(args, "ack_clickhouse_network_lockout", False):
        # NAN-5435: read by the single-node clickhouse-network-clients preflight.
        os.environ["NANO_ACK_CH_NETWORK_LOCKOUT"] = "1"
    install_dir = pathlib.Path(args.install_dir).expanduser().resolve()
    nano_cli = pathlib.Path(args.nano_cli or SCRIPT_DIR / "nano").expanduser().resolve()
    runner = Runner()
    recovery_path = install_dir / ".nano-legacy-backup-recovery.json"
    if recovery_path.exists() or recovery_path.is_symlink():
        if not args.resume:
            raise UpgradeError(
                "an interrupted legacy physical backup is pending; rerun with --resume"
            )
        with acquire_process_lock(install_dir):
            recover_legacy_backup_services(install_dir, runner)
        eprint("Recovered the exact legacy service set stopped by the interrupted backup.")
    ops = LocalOps(install_dir, nano_cli, runner)
    # NAN-5521: preflight's overlay check reports, never writes, on a dry run.
    ops.dry_run = bool(getattr(args, "dry_run", False))
    ops.staged_control_tree = bool(getattr(args, "staged_control_tree", False))
    if args.test_license_rehearsal:
        if ops.edition != "enterprise":
            raise UpgradeError("--test-license-rehearsal is enterprise-only")
        embedded_test_root_key_id(install_dir)
    with acquire_process_lock(install_dir):
        state: RunState | None = None
        temporary: tempfile.TemporaryDirectory[str] | None = None
        cluster_lease: Any | None = None
        manual_fence = ManualBackupFence(install_dir)
        try:
            journal = Journal(install_dir)
            refuse_during_conversion(install_dir)
            refuse_during_cutover(install_dir)
            if manual_fence.exists():
                pending_manual = manual_fence.load()
                if args.dry_run:
                    raise UpgradeError(
                        "an unrecovered manual backup fence exists; run a non-dry upgrade "
                        "or backup-set with the recorded inventory to recover it"
                    )
                if not args.inventory and pending_manual.get("inventory"):
                    args.inventory = str(pending_manual["inventory"])
                pending_deployment = pending_manual.get("deployment")
                if not args.remote_install_dir and isinstance(pending_deployment, dict):
                    document = pending_deployment.get("document")
                    if isinstance(document, dict) and document.get("remote_install_dir"):
                        args.remote_install_dir = str(document["remote_install_dir"])
            # NAN-5969: an unfinished run stopped only at its SIEM Health gate,
            # with its release installed, is closed (audited) after preflight
            # passes; every other unfinished run refuses exactly as before.
            stuck_run: RunState | None = None
            if not args.resume and not args.dry_run:
                incomplete = only_unfinished_run(journal)
                if incomplete is not None:
                    if stuck_at_siem_health(
                        incomplete, installed_version=ops.version, edition=ops.edition,
                        role_split=bool(args.inventory or ops.role_env),
                    ) is not None:
                        raise stuck_run_refusal(incomplete.run_id)
                    stuck_run = incomplete
            if args.resume:
                state = journal.load_latest_incomplete()
                started = state.latest("run_started") or {}
                recorded_bundle = started.get("bundle")
                if args.bundle and pathlib.Path(args.bundle).resolve() != pathlib.Path(str(recorded_bundle)).resolve():
                    raise UpgradeError("--resume bundle differs from the journaled bundle")
                if not args.bundle and not args.version:
                    if recorded_bundle and pathlib.Path(str(recorded_bundle)).is_file():
                        args.bundle = recorded_bundle
                    else:
                        args.version = started.get("target_version")
                if not args.inventory and started.get("inventory"):
                    args.inventory = str(started["inventory"])
                if not args.remote_install_dir and started.get("remote_install_dir"):
                    args.remote_install_dir = str(started["remote_install_dir"])
                if not args.remote_bundle and started.get("remote_bundle"):
                    args.remote_bundle = str(started["remote_bundle"])
                if not args.backup_output and started.get("backup_output"):
                    args.backup_output = str(started["backup_output"])
                # The backup scope is part of the run: `--resume` keeps the
                # original choice even when the flag is not repeated.
                if started.get("include_clickhouse_data") is True:
                    args.include_clickhouse_data = True
            bundle, temporary = bundle_for_version(args, ops, runner)
            bundle_digest = sha256_path(bundle)
            manifest = verify_manifest(
                nano_cli, bundle, runner, ops.env.get("NANO_IMAGE_PREFIX", ""),
            )
            require_bundle_digest(bundle, bundle_digest)
            # NAN-5489: say so, loudly, when an older upgrader runs a newer bundle.
            stale = older_upgrader_warning(canonical_version(str(manifest["version"])))
            if stale:
                eprint(stale)
            if stuck_run is not None and stuck_at_siem_health(
                stuck_run, installed_version=ops.version, edition=ops.edition,
                new_target=canonical_version(str(manifest["version"])),
                running_versions=probe_running_versions(ops),
                role_split=bool(args.inventory or ops.role_env),
            ) is not None:
                # NAN-5969: before anything below writes .env or recovers a fence.
                raise stuck_run_refusal(stuck_run.run_id)
            # NAN-5470: right after the bundle's signature is verified and
            # before preflight, the backup, prepare or any other compose call
            # (args.inventory is final here, `--resume` included). A dry run
            # writes nothing: the Compose file tolerates the missing keys.
            generated_env_keys = [] if args.dry_run else backfill_single_node_env(args, ops)
            target = canonical_version(str(manifest["version"]))
            mandatory_backup = enforce_signed_backup_policy(
                manifest, skip_requested=args.skip_backup_I_understand
            )
            nodes, executors, role_split = make_executors(args, ops, runner)
            preflight_backup_root = pathlib.Path(
                args.backup_output or install_dir / "backups"
            ).expanduser().resolve()
            for node in nodes:
                executors[node.name].backup_output = (
                    preflight_backup_root / node.name if role_split else preflight_backup_root
                )
                executors[node.name].include_clickhouse_data = getattr(args, "include_clickhouse_data", False)
            remote_bundle = pathlib.Path(args.remote_bundle or str(bundle))
            remote_install = pathlib.Path(args.remote_install_dir or str(ops.install_dir))
            normalized_deployment = deployment_identity(
                nodes, role_split=role_split, remote_install_dir=remote_install,
            )
            require_lb_hooks = sum("ingest" in node.roles for node in nodes) > 1
            recovered_manual = recover_manual_backup_fence(
                manual_fence, nodes, executors, normalized_deployment,
                timeout=args.timeout, require_lb_hooks=require_lb_hooks,
            )
            if recovered_manual:
                eprint(
                    "Recovered an incomplete manual backup fence before starting the upgrade."
                )
            schema_profile = getattr(
                ops, "schema_profile", ops.env.get("NANO_SCHEMA_PROFILE", "udm")
            )

            if state is not None:
                expected_digest = (state.latest("run_started") or {}).get("bundle_sha256")
                if expected_digest and bundle_digest != expected_digest:
                    raise UpgradeError("resume bundle digest differs from the journaled bundle")
            started = state.latest("run_started") if state is not None else None
            started = started or {}
            source_version = canonical_version(str(started.get("installed_version", ops.version)))
            legacy_transition = (
                getattr(ops, "legacy_layout", None) is not None
                or bool(started.get("legacy_layout"))
            )
            if legacy_transition and role_split:
                raise UpgradeError("legacy managed layout transition supports only single-node Compose")
            if legacy_transition and args.skip_backup_I_understand:
                raise UpgradeError("legacy managed layout transition never permits the backup override")
            if state is not None and started.get("deployment") != normalized_deployment:
                raise UpgradeError("normalized inventory/deployment identity differs from the journal")
            runtime_identities = {}
            with preflight_progress(f"identity of {len(nodes)} host(s)"):
                for node in nodes:
                    runtime_identities[node.name] = executors[node.name].runtime_identity()
            recorded_workers = started.get("workers", {}) if state is not None else {}
            if not isinstance(recorded_workers, dict):
                raise UpgradeError("journaled worker identities are invalid")
            checks = check_version_path(ops.version, manifest, ops.edition, resuming=state is not None)
            if args.dry_run and not args.resume:
                checks.append(unfinished_upgrade_check(
                    journal, installed_version=ops.version, edition=ops.edition,
                    new_target=target,
                    running_versions=lambda: probe_running_versions(ops),
                    role_split=role_split,
                ))
            if legacy_transition:
                checks.append(legacy_backup_retention_check(args.backup_output, install_dir))
            for node in nodes:
                recorded = recorded_workers.get(node.name)
                checks.extend(runtime_identity_checks(
                    node, runtime_identities[node.name], manifest,
                    source_version=source_version, target_version=target,
                    prepare_started=(
                        state is not None
                        and f"prepare:{node.name}" in state.started_steps
                    ),
                    prepared=state is not None and f"prepare:{node.name}" in state.done_steps,
                    recorded=json_object(recorded, f"journal worker {node.name}") if recorded is not None else None,
                    role_split=role_split,
                ))
            if role_split:
                rendered_clusters = {
                    (
                        identity.get("deployment_id"),
                        identity.get("deployment_identity_sha256"),
                    )
                    for identity in runtime_identities.values()
                }
                checks.append(Check(
                    "identity-cluster", len(rendered_clusters) == 1,
                    "all workers share one rendered deployment identity"
                    if len(rendered_clusters) == 1 else "workers disagree on rendered deployment identity",
                    "coordinator",
                ))
            ledgers: dict[str, dict[str, list[list[str]]]] = {}
            # The recovery-set consistency fence stops cross-store app/jobs
            # writers, but deliberately leaves every ingest edge and Vector
            # process online. Ingest writes only to ClickHouse; during the
            # ClickHouse snapshot's short internal writer gate, its existing
            # disk buffers absorb traffic. Draining all ingest roles here
            # caused a measured 219-second total HAProxy outage.
            # NAN-5214: the Patroni leader sorts first (see resolve_pg_primary).
            resolve_pg_primary(nodes, executors)
            postgres_nodes = node_sort(nodes, "postgres")
            if not postgres_nodes:
                raise UpgradeError("upgrade requires a PostgreSQL host")
            if not args.dry_run:
                cluster_lease = executors[postgres_nodes[0].name].upgrade_lock()
                cluster_lease.__enter__()
                if state is None:
                    incomplete = journal.find_latest_incomplete()
                    if incomplete is not None and (
                        stuck_run is None
                        or only_unfinished_run(journal, stuck_run) is None
                    ):
                        raise UpgradeError(
                            f"incomplete upgrade journal {incomplete.run_id} appeared while acquiring "
                            "the cluster lease; resume or explicitly abandon it"
                        )
            if state is not None and any(
                event.get("event") == "step_started" and event.get("step") == "backup:consistent-set"
                for event in state.events
            ) and "backup:consistent-set" not in state.done_steps:
                node_names = {node.name for node in nodes}
                recorded_plans_by_key: dict[
                    tuple[str, str], tuple[Node, str, list[str]]
                ] = {}
                for event in state.events:
                    if event.get("event") != "writer_quiesce_planned":
                        continue
                    node_name = str(event.get("node", ""))
                    role = str(event.get("role", ""))
                    key = (node_name, role)
                    if node_name not in node_names or role not in {"app", "ingest"}:
                        raise UpgradeError(
                            "journal contains an invalid quiesced writer identity"
                        )
                    node = next(item for item in nodes if item.name == node_name)
                    if role not in node.roles:
                        raise UpgradeError(
                            "journaled quiesced writer role no longer matches inventory"
                        )
                    raw_services = event.get("services")
                    if not isinstance(raw_services, list) or not all(
                        isinstance(service, str) for service in raw_services
                    ):
                        raise UpgradeError(
                            "journal contains an invalid exact writer service set"
                        )
                    services = exact_role_services(
                        role, raw_services, writers_only=True,
                    )
                    # A retried consistent-set step can journal a newer
                    # pre-fence snapshot. Recovery must honor the latest exact
                    # set, not resurrect a service absent from the retry.
                    recorded_plans_by_key[key] = (node, role, services)
                recorded_plans = list(recorded_plans_by_key.values())
                recovered: list[dict[str, Any]] = []
                for node, role, services in recorded_plans:
                    executors[node.name].resume_writers(
                        role, args.timeout, require_lb_hooks, services,
                    )
                    recovered.append({
                        "node": node.name, "role": role, "services": services,
                    })
                if recovered:
                    journal.append(
                        state, "writers_recovered_before_resume", pairs=recovered,
                    )
                activated_index = max(
                    (
                        index for index, event in enumerate(state.events)
                        if event.get("event") == "api_mutation_fence_activated"
                    ),
                    default=-1,
                )
                cleared_index = max(
                    (
                        index for index, event in enumerate(state.events)
                        if event.get("event") == "api_mutation_fence_cleared"
                    ),
                    default=-1,
                )
                if activated_index > cleared_index:
                    executors[postgres_nodes[0].name].set_api_mutation_fence(
                        False, state.run_id,
                    )
                    journal.append(
                        state, "api_mutation_fence_recovered_before_resume",
                        node=postgres_nodes[0].name,
                    )
            # NAN-6132: check the backup key in preflight (the dry run too)
            # exactly as the backup step below will use it: the same path
            # (resolved here, as below), on the host(s) that write a backup
            # component, with the same NANO_BACKUP_SIGNING_KEY environment.
            # Skipped when the backup is skipped or already done (resume).
            key_checks: list[Check] = []
            if not args.skip_backup_I_understand and not (
                state is not None and "backup-skipped" in state.done_steps
            ):
                try:
                    preflight_backup_nodes = backup_nodes_for(
                        nodes, role_split, getattr(args, "include_clickhouse_data", False),
                    )
                except UpgradeError as error:
                    key_checks.append(Check("backup-key", False, str(error), "coordinator"))
                    preflight_backup_nodes = []
                backup_done = state is not None and bool(preflight_backup_nodes) and (
                    "backup:consistent-set" if role_split
                    else f"backup:{preflight_backup_nodes[0].name}"
                ) in state.done_steps
                preflight_raw_key = args.backup_key_file or os.environ.get("NANO_BACKUP_KEY_FILE", "")
                if backup_done or not preflight_backup_nodes:
                    pass
                elif preflight_raw_key and looks_like_key_text(preflight_raw_key):
                    # Review P1-2: never resolve, pass on or echo key text.
                    key_checks.append(Check(
                        "backup-key", False,
                        str(not_a_path_error("the backup key", "--backup-key-file or NANO_BACKUP_KEY_FILE")),
                        "coordinator",
                    ))
                elif preflight_raw_key:
                    preflight_key = str(pathlib.Path(preflight_raw_key).expanduser().resolve())
                    for node in preflight_backup_nodes:
                        executors[node.name].backup_key_file = preflight_key
                    if role_split and not any(
                        getattr(executors[node.name], "local", False) for node in preflight_backup_nodes
                    ):
                        # Review P1-1: the coordinator signs the recovery set
                        # (`scripts/nano recovery-set-create --key-file`) with
                        # the same key and its own NANO_BACKUP_SIGNING_KEY.
                        coordinator = f"{ops.host_name} (coordinator)"
                        try:
                            key_checks.append(Check("backup-key", True, check_backup_key(
                                pathlib.Path(preflight_key),
                                os.environ.get("NANO_BACKUP_SIGNING_KEY", ""), install_dir,
                            ), coordinator))
                        except (UpgradeError, OSError, ValueError) as error:
                            key_checks.append(Check("backup-key", False, str(error), coordinator))
                else:
                    key_checks.append(Check(
                        "backup-key", False, missing_backup_key_detail(install_dir), "coordinator",
                    ))
            checks.extend(key_checks)
            # NAN-5279: the lb-hooks check drains and rejoins each host for
            # real, one host at a time. After a failed round trip (a host may
            # be left drained) no further host is drained, so a broken hook
            # can never take every app or ingest host out of the pool.
            lb_roundtrip = os.environ.get("NANO_UPGRADE_LB_HOOK_TEST", "1") != "0"
            for node in nodes:
                node_checks: list[Check] = []

                def node_summary(results: list[Check] = node_checks) -> str:
                    # NAN-6136: this host's own checks only; the
                    # "Preflight:" total below adds identity and
                    # coordinator checks, so say which count this is.
                    failed = [check.name for check in results if not check.passed]
                    passed = len(results) - len(failed)
                    return f"this host's checks: {passed}/{len(results)} PASS" + (
                        f"; FAIL: {', '.join(failed)}" if failed else ""
                    )

                with preflight_progress(f"checks on {node.name}", node_summary):
                    node_checks.extend(executors[node.name].preflight(
                        manifest, bundle, remote_bundle, require_lb_hooks, bundle_digest,
                        prepared=state is not None and f"prepare:{node.name}" in state.done_steps,
                        test_license_rehearsal=args.test_license_rehearsal,
                        lb_roundtrip=lb_roundtrip,
                    ))
                checks.extend(node_checks)
                checks.extend(missing_bundle_image_name_checks(manifest, node.name, node_checks))
                if lb_roundtrip and any(
                    check.name == "lb-hooks" and not check.passed for check in node_checks
                ):
                    lb_roundtrip = False
                    eprint(
                        f"WARNING: the load-balancer hook round trip failed on {node.name}; "
                        "the remaining hosts' hooks are checked without draining them"
                    )
                try:
                    ledgers[node.name] = executors[node.name].ledger()
                except (UpgradeError, OSError, ValueError, json.JSONDecodeError) as error:
                    checks.append(Check("migration-ledger", False, str(error), node.name))
                    ledgers[node.name] = {"postgres": [], "clickhouse": []}
            if role_split:
                # NAN-5285 F1: the coordinator collects every component's
                # archive under --backup-output too.
                try:
                    checks.append(Check(
                        "backup-output", True,
                        check_backup_output_writable(preflight_backup_root),
                        f"{ops.host_name} (coordinator)",
                    ))
                except UpgradeError as error:
                    checks.append(Check(
                        "backup-output", False, str(error), f"{ops.host_name} (coordinator)",
                    ))
            checks.extend(validate_manifest_ledgers(
                manifest, list(ledgers.values()), schema_profile=schema_profile,
                include_clickhouse=bool(node_sort(nodes, "clickhouse")),
            ))
            baseline_event = state.latest("preflight_passed") if state is not None else None
            recorded_baseline = (
                baseline_event.get("siem_health_before")
                if baseline_event is not None else None
            )
            if isinstance(recorded_baseline, dict):
                siem_health_before = recorded_baseline
                siem_health_ok = True
                siem_health_error = ""
            else:
                try:
                    siem_health_before = executors[postgres_nodes[0].name].siem_health()
                    siem_health_ok = True
                    siem_health_error = ""
                except (UpgradeError, OSError, ValueError, json.JSONDecodeError) as error:
                    siem_health_before = {"status": "unavailable"}
                    siem_health_ok = False
                    siem_health_error = str(error) or type(error).__name__
            # NAN-5528: what ClickHouse's error counters showed before the
            # upgrade touched anything, so the final gate can tell an error
            # burst the rollout caused from one that was already happening.
            if baseline_event is not None and "clickhouse_errors_before" in baseline_event:
                clickhouse_errors_before = baseline_event.get("clickhouse_errors_before")
            else:
                clickhouse_errors_before = read_clickhouse_error_counters(
                    executors[node.name].clickhouse_error_counters
                    for node in node_sort(nodes, "clickhouse")
                )
            if siem_health_ok:
                checks.append(Check(
                    "siem-health-baseline", True,
                    f"recorded pre-upgrade status {siem_health_before.get('status', 'unknown')}",
                    postgres_nodes[0].name,
                ))
            else:
                checks.append(Check(
                    "siem-health-baseline", False,
                    siem_health_error,
                    postgres_nodes[0].name,
                ))
            # NAN-5279 F1: preview each host's re-rendered configuration
            # (the upgrade publishes exactly this render after `prepare`).
            inventory_text = (
                pathlib.Path(args.inventory).expanduser().resolve().read_text(encoding="utf-8")
                if role_split and args.inventory else ""
            )
            render_diffs: list[tuple[str, str]] = []
            if role_split:
                for node in nodes:
                    try:
                        with preflight_progress(f"config render preview on {node.name}"):
                            preview = executors[node.name].render_config(inventory_text, False)
                    except (UpgradeError, OSError, ValueError, json.JSONDecodeError) as error:
                        checks.append(Check("config-render", False, str(error), node.name))
                        continue
                    changed = [str(item) for item in preview.get("changed", [])]
                    detail = (
                        f"{len(changed)} rendered file(s)/setting(s) change: "
                        + ", ".join(changed[:8]) + (" ..." if len(changed) > 8 else "")
                        if changed else "rendered configuration is unchanged"
                    )
                    checks.append(Check("config-render", True, detail, node.name))
                    if preview.get("diff"):
                        render_diffs.append((node.name, str(preview["diff"])))
            report = ""
            accept_text_loss = getattr(args, "ack_event_text_loss", False) or os.environ.get("NANO_ACK_EVENT_TEXT_LOSS") == "1"
            if state is None:
                # NAN-6339: a resumed run may already have the new database.
                report = pre_upgrade_report(nodes, executors, postgres_nodes[0].name, role_split)
                if report.startswith(PRE_UPGRADE_STOP):
                    checks.append(Check(
                        "event-text", accept_text_loss,
                        "accepted: nano will not keep the text of the events of the log sources in item 1 of the report below"
                        if accept_text_loss else
                        "nano would lose the text of some events. Item 1 of the report below names the log sources and the fix. "
                        "To upgrade anyway and lose that text: --ack-event-text-loss (NANO_ACK_EVENT_TEXT_LOSS=1)",
                        postgres_nodes[0].name, warning=accept_text_loss,
                    ))
            json_output = bool(getattr(args, "json", False)) and bool(args.dry_run)
            allowlist_warnings = ip_allowlist_warnings(nodes, executors, runner)
            first_warnings = allowlist_warnings
            if report:
                report, first_warnings = say_allowlist_line_once(report, allowlist_warnings)
            if json_output:
                passed = all(check.passed for check in checks)
                payload: dict[str, Any] = {
                    "passed": passed,
                    "from_version": source_version,
                    "target_version": target,
                    "edition": ops.edition,
                    "topology": "role_split_compose" if role_split else "single_compose",
                    "storage_engine": getattr(ops, "storage_engine", "clickhouse"),
                    "bundle_sha256": bundle_digest,
                    "checks": [check.as_dict() for check in checks],
                    "disk_plan": getattr(ops, "last_disk_plan", None),
                    "config_diff": [
                        {"host": host, "diff": diff} for host, diff in render_diffs
                    ],
                    "warnings": list(first_warnings),
                }
                if report:
                    payload["pre_upgrade_report"] = report
                print(json.dumps(payload, sort_keys=True, separators=(",", ":")))
                return 0 if passed else 1
            print_checks(checks)
            for host, diff in render_diffs:
                print(f"\n--- rendered configuration diff for {host} (applied by the upgrade) ---")
                print(diff)
            if report:
                print()
                print(report)
            for warning in first_warnings:
                eprint(f"WARNING: {warning}")
            if any(not check.passed for check in checks):
                raise UpgradeError("preflight failed; no installation state was changed")
            if args.dry_run:
                print("Dry run complete: verification and all read-only preflight checks passed.")
                return 0

            if stuck_run is not None:
                close_stuck_run(
                    journal, stuck_run, ops, nodes, executors, new_target=target,
                )
                stuck_run = None

            if state is None:
                requested_run_id = getattr(args, "run_id", None) or ""
                if requested_run_id:
                    run_id = requested_run_id
                else:
                    run_id = f"upgrade-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
                state = journal.create(run_id, {
                    "bundle": str(bundle), "bundle_sha256": bundle_digest,
                    "installed_version": ops.version, "target_version": target, "edition": ops.edition,
                    "manifest": manifest, "inventory": str(args.inventory or ""),
                    "remote_install_dir": str(remote_install), "remote_bundle": str(remote_bundle),
                    "deployment": normalized_deployment, "workers": runtime_identities,
                    "backup_skip_override": args.skip_backup_I_understand,
                    "event_text_loss_accepted": accept_text_loss and report.startswith(PRE_UPGRADE_STOP),
                    "legacy_layout": legacy_transition,
                    "backup_output": str(args.backup_output or ""),
                    "include_clickhouse_data": bool(getattr(args, "include_clickhouse_data", False)),
                })
                if generated_env_keys:
                    # Names only. Idempotent on --resume (the keys exist); a
                    # rollback leaves them in .env, unread by the old release.
                    journal.append(state, "env_keys_generated", keys=generated_env_keys)
                journal.append(
                    state, "preflight_passed",
                    checks=[check.as_dict() for check in checks], ledger_before=ledgers,
                    siem_health_before=siem_health_before,
                    clickhouse_errors_before=clickhouse_errors_before,
                )
            else:
                started = state.latest("run_started") or {}
                if started.get("target_version") != target or started.get("edition") != ops.edition:
                    raise UpgradeError("resume target does not match the journal")
                requested_run_id = getattr(args, "run_id", None) or ""
                if requested_run_id and requested_run_id != state.run_id:
                    raise UpgradeError(
                        f"--run-id {requested_run_id} does not match incomplete journal {state.run_id}"
                    )
                run_id = state.run_id

            # NAN-6046 review r2 P2-2: the upgrade's start on PostgreSQL's
            # clock, read before the first step is journaled (never on a
            # resume that already started steps). Best effort: without it no
            # rule counts as pre-existing in the SIEM Health check.
            if not any(
                event.get("event") in ("step_started", POSTGRES_CLOCK_EVENT) for event in state.events
            ):
                try:
                    postgres_clock = executors[postgres_nodes[0].name].postgres_now()
                    journal.append(
                        state, POSTGRES_CLOCK_EVENT,
                        postgres_now=postgres_clock.astimezone(dt.timezone.utc).isoformat(),
                    )
                except Exception as error:  # noqa: BLE001 - only makes the gate stricter
                    eprint(
                        "note: could not read PostgreSQL's clock before the upgrade "
                        f"({str(error)[:200]}); the final SIEM Health check counts every "
                        "detection rule failure it lists"
                    )
            backup_root = pathlib.Path(
                args.backup_output or install_dir / "backups" / run_id
            ).expanduser().resolve()
            backup_results: list[str] = []
            recovery_set_result = ""
            backup_nodes = backup_nodes_for(nodes, role_split, getattr(args, "include_clickhouse_data", False))
            skipped_before = "backup-skipped" in state.done_steps
            if mandatory_backup:
                enforce_signed_backup_policy(manifest, journal_skipped=skipped_before)
            skip_backup = args.skip_backup_I_understand or skipped_before
            if skip_backup:
                eprint("WARNING: BACKUP SKIPPED BY EXPLICIT OPERATOR OVERRIDE --skip-backup-I-understand")
                run_step(journal, state, "backup-skipped", lambda: {"override": True})
            else:
                expected_backup_steps = {
                    "backup:consistent-set" if role_split
                    else f"backup:{backup_nodes[0].name}"
                }
                raw_key = args.backup_key_file or os.environ.get("NANO_BACKUP_KEY_FILE", "")
                if not expected_backup_steps <= state.done_steps and not raw_key:
                    raise UpgradeError("backup is mandatory; provide --backup-key-file or NANO_BACKUP_KEY_FILE")
                key = pathlib.Path(raw_key).expanduser().resolve() if raw_key else pathlib.Path("/already-completed")
                epoch_result = json_object(
                    run_step(
                        journal, state, "backup:quiesce-epoch",
                        lambda: {"epoch": utc_now()},
                    ),
                    "journaled backup quiesce epoch",
                )
                epoch = str(epoch_result.get("epoch", ""))
                if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", epoch):
                    raise UpgradeError("journaled backup quiesce epoch is invalid")

                attempts = 1 + sum(
                    event.get("event") == "step_started"
                    and event.get("step") == "backup:consistent-set"
                    for event in state.events
                )
                attempt_root = (
                    backup_root if attempts == 1
                    else backup_root / f"retry-{attempts}"
                )

                def create_backups() -> dict[str, Any]:
                    return create_consistent_backup_set(
                        nodes, executors,
                        key=key, backup_root=attempt_root, run_id=run_id,
                        epoch=epoch, role_split=role_split, timeout=args.timeout,
                        require_lb_hooks=require_lb_hooks,
                        nano_cli=nano_cli, runner=runner,
                        clickhouse_disk=(
                            "default" if legacy_transition else "backups"
                        ),
                        # A coordinator SIGKILL can leave the prior workers
                        # waiting on their old gates. A retry uses a distinct
                        # private gate while retaining the journaled recovery
                        # set ID and common epoch, so it cannot collide with
                        # or release an abandoned attempt.
                        gate_run_id=f"{run_id}-attempt-{attempts}",
                        include_clickhouse_data=getattr(args, "include_clickhouse_data", False),
                        record_event=lambda event, **fields: journal.append(
                            state, event, **fields,
                        ),
                    )

                if role_split:
                    backup_summary = run_step(journal, state, "backup:consistent-set", create_backups)
                    backup_summary_object = json_object(backup_summary, "backup summary")
                    backup_results = [str(item) for item in backup_summary_object.get("backups", [])]
                    recovery_set_result = str(backup_summary_object.get("recovery_set", ""))
                else:
                    backup_summary = run_step(
                        journal, state, f"backup:{backup_nodes[0].name}", create_backups,
                    )
                    backup_summary_object = json_object(backup_summary, "backup summary")
                    backup_results = [
                        str(item) for item in backup_summary_object.get("backups", [])
                    ]

            prepared: set[str] = set()

            def ensure_prepared(node: Node) -> None:
                """Load the target images, then (role-split) publish the
                host's re-rendered configuration before any of its roles roll."""
                if node.name in prepared:
                    return
                run_step(
                    journal, state, f"prepare:{node.name}",
                    lambda: executors[node.name].prepare(
                        bundle, remote_bundle, source_version, target, run_id,
                        bundle_digest,
                    ),
                )
                if role_split:
                    def render() -> dict[str, Any]:
                        result = executors[node.name].render_config(
                            inventory_text, True, run_id,
                        )
                        # The journal keeps what changed, not the diff text.
                        return {key: value for key, value in result.items() if key != "diff"}

                    run_step(journal, state, f"render-config:{node.name}", render)
                else:
                    # NAN-5435: install.sh's network pin and ClickHouse
                    # allow-list, before ClickHouse rolls with the new list.
                    run_step(
                        journal, state, f"network-pin:plan:{node.name}",
                        lambda: executors[node.name].network_pin_plan(),
                    )
                prepared.add(node.name)

            for role in ROLE_ORDER:
                if role == "migration":
                    app_nodes = node_sort(nodes, "app")
                    # NAN-5214: the migration lock must be held on the leader.
                    resolve_pg_primary(nodes, executors)
                    postgres_nodes = node_sort(nodes, "postgres")
                    if not app_nodes or not postgres_nodes:
                        raise UpgradeError("migration requires an app host and a PostgreSQL host")
                    # NAN-5213: migrations run once, from the first app host;
                    # the migrator also holds a cluster-wide PostgreSQL lock.
                    app_node = app_nodes[0]
                    postgres_node = postgres_nodes[0]
                    ensure_prepared(app_node)

                    def migrate() -> dict[str, Any]:
                        with executors[postgres_node.name].migration_lock():
                            return executors[app_node.name].rollout("migration", args.timeout, require_lb_hooks)

                    run_step(journal, state, f"rollout:migration:{app_node.name}", migrate)
                    continue
                selected_role = "app" if role == "migration" else role
                selected = node_sort(nodes, selected_role)
                if role == "postgres" and len(selected) > 1:
                    # NAN-5214: roll Patroni members replicas first, then move
                    # leadership to an upgraded replica and roll the old
                    # leader. The cluster lease is a session on the leader,
                    # which the switchover ends, so it is re-taken after.
                    if cluster_lease is not None:
                        cluster_lease.__exit__(None, None, None)
                        cluster_lease = None
                    def prepare_member(node: Node) -> None:
                        ensure_prepared(node)

                    roll_postgres_members(
                        nodes, executors, journal, state, "rollout", args.timeout,
                        lambda node: executors[node.name].rollout("postgres", args.timeout, require_lb_hooks),
                        before=prepare_member,
                    )
                    if not args.dry_run:
                        cluster_lease = executors[node_sort(nodes, "postgres")[0].name].upgrade_lock()
                        cluster_lease.__enter__()
                    continue
                for node in selected:
                    ensure_prepared(node)
                    run_step(
                        journal, state, f"rollout:{role}:{node.name}",
                        lambda node=node, role=role: executors[node.name].rollout(role, args.timeout, require_lb_hooks),
                    )

            if not role_split:
                # NAN-5435: a single node from before the pin moves onto its
                # pinned network once, as install.sh does before `up`.
                apply_step = f"network-pin:apply:{nodes[0].name}"
                apply_resumed = any(
                    event.get("event") == "step_started" and event.get("step") == apply_step
                    for event in state.events
                )
                run_step(
                    journal, state, apply_step,
                    lambda: executors[nodes[0].name].network_pin_apply(args.timeout, apply_resumed),
                )
            ledger_after = {node.name: executors[node.name].ledger() for node in nodes}
            ledger_checks = validate_manifest_ledgers(
                manifest, list(ledger_after.values()), require_complete=True,
                schema_profile=schema_profile,
                include_clickhouse=bool(node_sort(nodes, "clickhouse")),
            )
            if any(not check.passed for check in ledger_checks):
                raise UpgradeError("post-migration ledger does not match the verified bundle manifest")
            post_results = []
            for node in nodes:
                if node.roles & {"app", "ingest", "postgres", "clickhouse"}:
                    post_results.append(run_step(
                        journal, state, f"post-verify:{node.name}",
                        lambda node=node: executors[node.name].post_verify(target, args.timeout),
                    ))
            previous_smoke = next(
                (
                    event.get("result", {}).get("marker")
                    for event in reversed(state.events)
                    if event.get("event") == "step_done" and event.get("step") == "post-verify:smoke-ingest"
                ),
                None,
            )
            marker = str(previous_smoke or f"nano-upgrade-{uuid.uuid4()}")
            ingest_node = node_sort(nodes, "ingest")[0]
            clickhouse_nodes = node_sort(nodes, "clickhouse")
            clickhouse_node = clickhouse_nodes[0] if clickhouse_nodes else None
            search_node = clickhouse_node if clickhouse_node is not None else node_sort(nodes, "app")[0]
            postgres_node = node_sort(nodes, "postgres")[0]
            smoke_ingest = run_step(
                journal, state, "post-verify:smoke-ingest",
                lambda: executors[ingest_node.name].smoke_ingest(marker),
            )
            smoke_search = run_step(
                journal, state, "post-verify:smoke-search",
                lambda: executors[search_node.name].smoke_search(marker, args.timeout),
            )
            def verify_siem_health_regression() -> dict[str, Any]:
                # NAN-5279 F5: compare against a report generated after the
                # application rollout began, never the baseline report again.
                rollout_started = next(
                    (
                        str(event.get("at"))
                        for event in state.events
                        if event.get("event") == "step_started"
                        and str(event.get("step", "")).startswith(("rollout:migration:", "rollout:app:"))
                    ),
                    None,
                )
                wait_seconds = env_seconds("NANO_UPGRADE_SIEM_HEALTH_WAIT_SECONDS", 600)
                fetch_report = executors[postgres_node.name].siem_health

                def record_rollout_windows() -> bool:
                    # NAN-5976: before the report runs (and again after each
                    # nano-jobs restart for a fresh one), so SIEM Health shows
                    # this rollout's own ClickHouse errors without scoring
                    # them. Best effort: without the record SIEM Health counts
                    # every error, exactly as before.
                    if clickhouse_node is None:
                        return False
                    try:
                        read_started = dt.datetime.now(dt.timezone.utc)
                        clickhouse_now = executors[clickhouse_node.name].clickhouse_now()
                        read_finished = dt.datetime.now(dt.timezone.utc)
                        record = rollout_window_record(
                            state.events, clickhouse_errors_before,
                            clickhouse_now=clickhouse_now, read_started=read_started,
                            read_finished=read_finished,
                        )
                        if record is None:
                            return False
                        written = executors[postgres_node.name].record_upgrade_rollout_windows(
                            state.run_id, record,
                        )
                    except Exception as error:  # noqa: BLE001 - never fails the upgrade
                        eprint(
                            "note: could not record the upgrade's rollout window for SIEM "
                            f"Health ({str(error)[:200]}); a ClickHouse error from the "
                            "rollout may lower the SIEM Health score for up to 24 hours"
                        )
                        return False
                    return bool(written.get("recorded"))

                def on_restarted() -> None:
                    journal.append(state, "siem_health_refresh_restarted")
                    record_rollout_windows()

                recorded = record_rollout_windows()
                app_nodes = node_sort(nodes, "app")
                after, fresh = siem_health_report_for_gate(
                    fetch_report,
                    [
                        lambda executor=executors[node.name]: executor.request_siem_health_report()
                        for node in app_nodes
                    ],
                    siem_health_before, rollout_started, wait_seconds,
                    resumed=siem_health_gate_resumed(state.events),
                    on_requested=lambda: journal.append(state, "siem_health_refresh_requested"),
                    on_restarted=on_restarted,
                )
                if not fresh:
                    eprint(
                        "WARNING: no SIEM Health report was generated after the upgrade within "
                        "the wait (NANO_UPGRADE_SIEM_HEALTH_WAIT_SECONDS); the regression gate "
                        "was NOT evaluated. Check Settings > SIEM Health once its next report runs."
                    )
                    return {
                        "before": siem_health_before, "after": after, "regressions": [],
                        "override": False, "compared": False,
                        "reason": "no post-upgrade SIEM Health report within the wait",
                    }
                transient = upgrade_transient_findings(
                    siem_health_before, after, clickhouse_errors_before, state.events,
                    [
                        lambda executor=executors[node.name]: executor.clickhouse_error_counters()
                        for node in node_sort(nodes, "clickhouse")
                    ],
                    quiet_seconds=env_seconds(
                        "NANO_UPGRADE_TRANSIENT_ERROR_QUIET_SECONDS",
                        TRANSIENT_ERROR_QUIET_SECONDS,
                    ),
                )
                transient.update(recovered_rule_failure_transients(
                    siem_health_before, after, state.events,
                ))
                result = gate_siem_health_regressions(
                    siem_health_before, after, args.allow_siem_health_regression,
                    transient=transient,
                    counted=recovered_rule_failures_counted(siem_health_before, after, state.events),
                )
                result["compared"] = True
                if recorded and not result["regressions"] and rollout_error_findings(
                    siem_health_before, after,
                ):
                    refresh_report_after_rollout_errors(
                        [executors[node.name] for node in app_nodes],
                        on_requested=lambda: journal.append(state, "siem_health_report_refresh_requested"),
                    )
                for note in result["transient"]:
                    eprint(
                        f"note: SIEM Health finding from the upgrade's own rollout, not "
                        f"counted as a regression: {note}"
                    )
                for note in result["no_data_dimensions"]:
                    eprint(
                        f"WARNING: SIEM Health status worsened from {siem_health_before.get('status')} "
                        f"to {after.get('status')} only because a dimension had no data before "
                        f"the upgrade and is now measured ({note}). Not counted as a regression; "
                        "check that dimension in Settings > SIEM Health."
                    )
                if result["override"]:
                    details = {
                        "reason": args.allow_siem_health_regression,
                        "regressions": result["regressions"],
                        "before_report": siem_health_before.get("id"),
                        "after_report": after.get("id"),
                    }
                    journal.append(state, "siem_health_regression_overridden", **details)
                    ops.audit(
                        state.run_id, "nano_upgrade_siem_health_override", True, details,
                    )
                return result

            siem_health = run_step(
                journal, state, SIEM_HEALTH_STEP,
                verify_siem_health_regression,
            )
            installed_version = str(
                (state.latest("run_started") or {}).get("installed_version", ops.version)
            )
            journal.append(
                state, "run_completed", ledger_after=ledger_after, post_verify=post_results,
                smoke_ingest=smoke_ingest, smoke_search=smoke_search, siem_health=siem_health,
                backups=backup_results, recovery_set=recovery_set_result,
            )
            ops.audit(
                run_id, "nano_upgrade", True,
                {
                    "from": installed_version, "to": target,
                    "backup_skipped": skip_backup,
                    "siem_health_regression_override": bool(
                        siem_health.get("override")
                    ),
                },
            )
            print(f"Upgrade complete: {installed_version} -> {target}")
            print(f"Journal: {state.journal}")
            for note in (siem_health.get("transient") or []) if isinstance(siem_health, dict) else []:
                print(f"SIEM Health: not counted as a regression (upgrade rollout transient): {note}")
            with contextlib.suppress(Exception):
                for line in ops.vector_native_cutover_summary():
                    print(line)
            for warning in allowlist_warnings:
                eprint(f"WARNING: {warning}")
            return 0
        except BaseException as error:
            if state is not None:
                with contextlib.suppress(Exception):
                    Journal(install_dir).append(state, "run_failed", reason=str(error), resume=f"scripts/nano upgrade --bundle <bundle> --resume")
                    ops.audit(state.run_id, "nano_upgrade", False, {"reason": str(error)})
                eprint(f"Upgrade stopped safely. Journal: {state.journal}")
                eprint("After correcting the reported cause, run: scripts/nano upgrade --bundle <same-bundle> --resume")
            raise
        finally:
            if cluster_lease is not None:
                cluster_lease.__exit__(None, None, None)
            if temporary is not None:
                temporary.cleanup()


def ledgers_equal(before: Any, after: Any) -> bool:
    return before == after


def ledger_map(value: Any, nodes: Sequence[Node], label: str) -> dict[str, Any]:
    if isinstance(value, dict):
        if set(value) != {node.name for node in nodes}:
            raise UpgradeError(f"{label} does not cover the pinned inventory")
        return value
    if isinstance(value, list) and len(value) == len(nodes):
        if len(nodes) != len(value):  # zip strict mode needs Python 3.10
            raise UpgradeError("parallel worker results do not match the host list")
        return {node.name: item for node, item in zip(nodes, value)}
    raise UpgradeError(f"{label} is not an all-node ledger snapshot")


CUTOVER_TERMINAL_STEPS = frozenset({"committed", "aborted", "done"})


def refuse_during_cutover(install_dir: pathlib.Path) -> None:
    """Refuse upgrade/rollback while an in-place storage cutover or rollback
    has not reached a terminal step (`committed`, `aborted`, or `done`)."""
    path = install_dir / ".cutover-state.json"
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink():
        raise UpgradeError(
            f"cutover journal {path} is a symbolic link; resolve the cutover state first"
        )
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        step = doc.get("step") if isinstance(doc, dict) else None
        action = doc.get("action") if isinstance(doc, dict) else ""
    except (OSError, ValueError, AttributeError) as error:
        raise UpgradeError(
            f"cannot read the storage cutover journal {path}; finish or roll back the cutover first"
        ) from error
    if not isinstance(step, str) or step.strip().lower() not in CUTOVER_TERMINAL_STEPS:
        label = f"{action}:{step}" if action else str(step)
        raise UpgradeError(
            f"a storage cutover/rollback is in progress (.cutover-state.json step={label}); "
            "finish it with ./install.sh --cutover-to-nanostore or revert with "
            "./install.sh --rollback-to-clickhouse before upgrading"
        )


def refuse_during_conversion(install_dir: pathlib.Path) -> None:
    """NAN-5558: an unfinished `scripts/nano convert` owns this install until
    it is verified or rolled back."""
    path = install_dir / ".nano-convert.json"
    if not path.exists() and not path.is_symlink():
        return
    try:
        state = json.loads(path.read_text(encoding="utf-8")).get("state")
    except (OSError, ValueError, AttributeError) as error:
        raise UpgradeError(f"cannot read the conversion journal {path}; finish or roll back the conversion first") from error
    if state not in {"verified", "rolled-back"}:
        raise UpgradeError(
            f"a conversion to enterprise is in progress (state {state}); finish it with "
            "scripts/nano convert --resume or undo it with scripts/nano convert --rollback first"
        )


def rollback_command(args: argparse.Namespace) -> int:
    install_dir = pathlib.Path(args.install_dir).expanduser().resolve()
    nano_cli = pathlib.Path(args.nano_cli or SCRIPT_DIR / "nano").expanduser().resolve()
    runner = Runner()
    ops = LocalOps(install_dir, nano_cli, runner)
    refuse_during_conversion(install_dir)
    refuse_during_cutover(install_dir)
    with acquire_process_lock(install_dir):
        journal = Journal(install_dir)
        state = journal.load_latest_completed()
        started = state.latest("run_started") or {}
        completed = state.latest("run_completed") or {}
        previous = canonical_version(str(started.get("installed_version", "")))
        target = canonical_version(str(started.get("target_version", "")))
        if not args.inventory and started.get("inventory"):
            args.inventory = str(started["inventory"])
        if not args.remote_install_dir and started.get("remote_install_dir"):
            args.remote_install_dir = str(started["remote_install_dir"])
        nodes, executors, role_split = make_executors(args, ops, runner)
        remote_install = pathlib.Path(args.remote_install_dir or str(ops.install_dir))
        pinned_deployment = deployment_identity(
            nodes, role_split=role_split, remote_install_dir=remote_install,
        )
        if started.get("deployment") != pinned_deployment:
            raise UpgradeError("rollback inventory/deployment identity differs from the upgrade journal")
        recorded_workers = started.get("workers")
        if not isinstance(recorded_workers, dict) or set(recorded_workers) != {node.name for node in nodes}:
            raise UpgradeError("rollback journal does not contain every pinned worker identity")

        checks: list[Check] = []
        live_identities: dict[str, dict[str, Any]] = {}
        for node in nodes:
            identity = executors[node.name].runtime_identity()
            live_identities[node.name] = identity
            recorded = json_object(recorded_workers[node.name], f"journal worker {node.name}")
            stable_match = stable_runtime_identity(identity) == stable_runtime_identity(recorded)
            checks.append(Check(
                "rollback-identity", stable_match,
                "worker identity matches the upgrade journal"
                if stable_match else "worker identity differs from the upgrade journal",
                node.name,
            ))
            current = str(identity.get("version", ""))
            checks.append(Check(
                "rollback-version", current in {target, previous},
                f"current {current}; expected {target} or idempotent {previous}", node.name,
            ))
            checks.extend(executors[node.name].rollback_preflight(previous, target))

        live_ledgers = {node.name: executors[node.name].ledger() for node in nodes}
        before_ledgers = ledger_map(
            (state.latest("preflight_passed") or {}).get("ledger_before"),
            nodes, "pre-upgrade ledger snapshot",
        )
        completed_ledgers = ledger_map(
            completed.get("ledger_after"), nodes, "completed-upgrade ledger snapshot",
        )
        live_matches_completed = ledgers_equal(live_ledgers, completed_ledgers)
        checks.append(Check(
            "rollback-live-ledger", live_matches_completed,
            "live all-node ledgers match the completed upgrade"
            if live_matches_completed else "live ledgers changed after the completed upgrade",
            "coordinator",
        ))
        print_checks(checks)
        backups = completed.get("backups") or []
        legacy_layout = bool(started.get("legacy_layout"))
        compatible = (
            live_matches_completed
            and ledgers_equal(before_ledgers, live_ledgers)
            and not legacy_layout
        )
        if not compatible:
            key = args.backup_key_file or "$NANO_BACKUP_KEY_FILE"
            if legacy_layout:
                eprint(
                    "Rollback refused: this run transitioned a signed legacy layout. "
                    "Return with the journal-bound backup and explicit legacy layout restore."
                )
            else:
                eprint(
                    "Rollback refused: live all-node migration ledgers are not exactly the "
                    "pre-upgrade schema. Signed bundle schema v1 declares no image-rollback exception."
                )
            recovery_set = str(completed.get("recovery_set") or "")
            if backups and recovery_set:
                eprint("Restore every role-split component with the signed recovery set:")
                for backup in backups:
                    eprint(
                        f"scripts/nano restore --key-file {key} --from {backup} "
                        f"--recovery-set {recovery_set} --force"
                    )
            elif backups:
                layout_option = " --restore-layout legacy" if legacy_layout else ""
                eprint(
                    f"Restore the mandatory backup instead: scripts/nano restore --key-file {key} "
                    f"--from {backups[0]} --force{layout_option}"
                )
            else:
                eprint("No upgrade backup was recorded; restore the separately proven backup used for the override.")
            return 3
        if any(not check.passed for check in checks):
            raise UpgradeError("rollback preflight failed; no installation state was changed")
        # NAN-5214: the Patroni leader sorts first (see resolve_pg_primary).
        resolve_pg_primary(nodes, executors)
        postgres_nodes = node_sort(nodes, "postgres")
        if not postgres_nodes:
            raise UpgradeError("rollback requires a PostgreSQL host")
        require_lb_hooks = sum("ingest" in node.roles for node in nodes) > 1
        try:
            with executors[postgres_nodes[0].name].upgrade_lock():
                if state.latest("rollback_started") is None:
                    journal.append(state, "rollback_started", from_version=target, to_version=previous)
                for role in reversed(ROLE_ORDER):
                    if role == "migration":
                        continue
                    if role == "postgres" and len(node_sort(nodes, role)) > 1:
                        roll_postgres_members(
                            nodes, executors, journal, state, "rollback", args.timeout,
                            lambda node: executors[node.name].rollback(
                                "postgres", previous, target, args.timeout, require_lb_hooks,
                                run_id=state.run_id,
                            ),
                        )
                        continue
                    for node in reversed(node_sort(nodes, role)):
                        run_step(
                            journal, state, f"rollback:{role}:{node.name}",
                            lambda node=node, role=role: executors[node.name].rollback(
                                role, previous, target, args.timeout, require_lb_hooks,
                                run_id=state.run_id,
                            ),
                        )
                for node in nodes:
                    run_step(
                        journal, state, f"rollback-post-verify:{node.name}",
                        lambda node=node: executors[node.name].post_verify(previous, args.timeout),
                    )
                journal.append(
                    state, "rollback_completed", version=previous,
                    live_ledgers=live_ledgers, workers=live_identities,
                )
                ops.audit(state.run_id, "nano_rollback", True, {"from": target, "to": previous})
                print(f"Rollback complete: {target} -> {previous}")
                return 0
        except BaseException as error:
            journal.append(state, "rollback_failed", reason=str(error))
            ops.audit(state.run_id, "nano_rollback", False, {"reason": str(error)})
            raise


def worker_command(args: argparse.Namespace) -> int:
    install_dir = pathlib.Path(args.install_dir).expanduser().resolve()
    nano_cli = install_dir / "scripts/nano"
    runner = Runner()
    for kind in ("drain", "rejoin"):
        value = getattr(args, f"lb_{kind}_command", None)
        if value:
            os.environ[f"NANO_UPGRADE_LB_{kind.upper()}_COMMAND"] = value
    ops = LocalOps(install_dir, nano_cli, runner)
    bundle = pathlib.Path(args.bundle).expanduser().resolve() if args.bundle else None
    if args.worker_action == "identity":
        value: Any = ops.runtime_identity()
    elif args.worker_action == "preflight":
        assert bundle is not None
        if args.backup_output:
            ops.backup_output = pathlib.Path(args.backup_output).expanduser()
        ops.include_clickhouse_data = getattr(args, "include_clickhouse_data", False)
        ops.backup_key_file = getattr(args, "backup_key_file", "") or ""
        require_bundle_digest(bundle, args.expected_bundle_sha256)
        manifest = verify_manifest(
            nano_cli, bundle, runner, ops.env.get("NANO_IMAGE_PREFIX", ""),
        )
        require_bundle_digest(bundle, args.expected_bundle_sha256)
        value = [
            check.as_dict()
            for check in ops.preflight(
                manifest, bundle, args.require_lb_hooks, args.prepared,
                args.test_license_rehearsal, not args.no_lb_roundtrip,
            )
        ]
    elif args.worker_action == "ledger":
        value = ops.ledger()
    elif args.worker_action == "pg-ha-status":
        value = ops.pg_ha_status()
    elif args.worker_action == "pg-switchover":
        value = ops.pg_switchover(safe_name(args.candidate, "switchover candidate"), args.timeout)
    elif args.worker_action == "backup-gate":
        value = ops.backup_gate(args.run_id, args.gate_action)
    elif args.worker_action == "api-mutation-capability":
        value = ops.api_mutation_fence_capable()
    elif args.worker_action == "api-mutation-fence":
        value = ops.set_api_mutation_fence(
            args.fence_action == "activate", args.run_id,
        )
    elif args.worker_action == "backup":
        value = {"backup": ops.backup(
            pathlib.Path(args.backup_key_file), pathlib.Path(args.backup_output),
            args.run_id, args.quiesce_epoch, True,
            pathlib.Path(args.snapshot_gate) if args.snapshot_gate else None,
            args.clickhouse_disk, args.component or None,
            getattr(args, "include_clickhouse_data", False),
        )}
    elif args.worker_action == "running-writers":
        value = ops.running_writers(args.role)
    elif args.worker_action == "quiesce":
        value = ops.quiesce(
            args.role, args.timeout, args.require_lb_hooks, services=args.service,
        )
    elif args.worker_action == "resume-writers":
        value = ops.resume_writers(
            args.role, args.timeout, args.require_lb_hooks, services=args.service,
        )
    elif args.worker_action == "hold-advisory-lock":
        with PgMigrationLock(
            ops, args.lock_kind, acquire_timeout=args.timeout,
        ):
            marker_kind = args.lock_kind.replace("-", "_").upper()
            print(f"__NANO_REMOTE_{marker_kind}_LOCKED__", flush=True)
            sys.stdin.read()
        return 0
    elif args.worker_action == "prepare":
        assert bundle is not None
        require_bundle_digest(bundle, args.expected_bundle_sha256)
        manifest = verify_manifest(
            nano_cli, bundle, runner, ops.env.get("NANO_IMAGE_PREFIX", ""),
        )
        require_bundle_digest(bundle, args.expected_bundle_sha256)
        target = canonical_version(args.target)
        source = canonical_version(args.source)
        if canonical_version(str(manifest.get("version", ""))) != target:
            raise UpgradeError("worker bundle version differs from the coordinator target")
        value = ops.prepare(
            bundle, source, target, args.run_id, args.expected_bundle_sha256,
        )
    elif args.worker_action == "render-config":
        value = ops.render_config(sys.stdin.read(), args.apply, args.run_id)
    elif args.worker_action == "rollout":
        value = ops.rollout(args.role, args.timeout, args.require_lb_hooks)
    elif args.worker_action == "post-verify":
        value = ops.post_verify(canonical_version(args.target), args.timeout)
    elif args.worker_action == "smoke-ingest":
        value = ops.smoke_ingest(safe_name(args.marker, "smoke marker"))
    elif args.worker_action == "reopen-ingest-edge":
        value = ops.reconcile_ingest_edge_closure()
    elif args.worker_action == "smoke-search":
        value = ops.smoke_search(safe_name(args.marker, "smoke marker"), args.timeout)
    elif args.worker_action == "siem-health":
        value = ops.siem_health()
    elif args.worker_action == "clickhouse-errors":
        value = ops.clickhouse_error_counters()
    elif args.worker_action == "siem-health-refresh":
        value = ops.request_siem_health_report()
    elif args.worker_action == "clickhouse-now":
        value = {"now": ops.clickhouse_now().isoformat()}
    elif args.worker_action == "postgres-now":
        value = {"now": ops.postgres_now().isoformat()}
    elif args.worker_action == "record-rollout-windows":
        value = ops.record_upgrade_rollout_windows(
            args.run_id, json_object(json.loads(sys.stdin.read(65536) or "{}"), "rollout windows"),
        )
    elif args.worker_action == "rollback-preflight":
        value = [
            check.as_dict()
            for check in ops.rollback_preflight(
                canonical_version(args.previous), canonical_version(args.target),
            )
        ]
    elif args.worker_action == "rollback":
        value = ops.rollback_role(
            args.role, canonical_version(args.previous), canonical_version(args.target),
            args.timeout, args.require_lb_hooks, args.run_id,
        )
    else:
        raise UpgradeError("unsupported worker action")
    print(json.dumps(value, sort_keys=True, separators=(",", ":")))
    return 0


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="scripts/nano")
    commands = root.add_subparsers(dest="command", required=True)
    backup_set = commands.add_parser("backup-set")
    backup_set.add_argument("--inventory", required=True)
    backup_set.add_argument("--backup-key-file", required=True)
    backup_set.add_argument("--backup-output")
    backup_set.add_argument("--clickhouse-disk", default="backups")
    backup_set.add_argument(
        "--install-dir", default=os.environ.get("NANO_INSTALL_DIR", str(DEFAULT_INSTALL_DIR)),
    )
    backup_set.add_argument(
        "--include-clickhouse-data", "--include-events", dest="include_clickhouse_data",
        action="store_true",
        help="also back up every ClickHouse table (default: PostgreSQL and configuration only)",
    )
    backup_set.add_argument("--remote-install-dir")
    backup_set.add_argument("--lb-drain-command")
    backup_set.add_argument("--lb-rejoin-command")
    backup_set.add_argument("--timeout", type=int, default=600)
    backup_set.add_argument("--nano-cli", help=argparse.SUPPRESS)

    upgrade = commands.add_parser("upgrade")
    source = upgrade.add_mutually_exclusive_group(required=False)
    source.add_argument("--bundle")
    source.add_argument("--version")
    upgrade.add_argument("--dry-run", action="store_true")
    upgrade.add_argument(
        "--json", action="store_true",
        help="with --dry-run, emit machine-readable JSON on stdout with no prose",
    )
    upgrade.add_argument(
        "--staged-control-tree", action="store_true",
        help=argparse.SUPPRESS,
    )
    upgrade.add_argument(
        "--run-id", default="",
        help="explicit upgrade run identifier (8-128 chars: leading alphanumeric, then [A-Za-z0-9_-])",
    )
    upgrade.add_argument("--skip-backup-I-understand", dest="skip_backup_I_understand", action="store_true")
    upgrade.add_argument("--resume", action="store_true")
    upgrade.add_argument("--abandon-incomplete", metavar="RUN_ID")
    upgrade.add_argument("--abandon-reason")
    upgrade.add_argument("--install-dir", default=os.environ.get("NANO_INSTALL_DIR", str(DEFAULT_INSTALL_DIR)))
    upgrade.add_argument("--inventory")
    upgrade.add_argument("--remote-install-dir")
    upgrade.add_argument("--remote-bundle")
    upgrade.add_argument("--backup-key-file")
    upgrade.add_argument("--backup-output")
    upgrade.add_argument(
        "--include-clickhouse-data", "--include-events", dest="include_clickhouse_data",
        action="store_true",
        help="also back up every ClickHouse table (default: PostgreSQL and configuration only)",
    )
    upgrade.add_argument("--lb-drain-command")
    upgrade.add_argument("--lb-rejoin-command")
    upgrade.add_argument(
        "--ack-event-text-loss", action="store_true",
        help="upgrade although the pre-upgrade check says that nano will not keep the text "
        "of some events (NANO_ACK_EVENT_TEXT_LOSS=1)",
    )
    upgrade.add_argument(
        "--ack-clickhouse-network-lockout", action="store_true",
        help="continue although clients outside the upgraded ClickHouse network "
        "allow-list used nano's users in the last 7 days (NANO_ACK_CH_NETWORK_LOCKOUT=1)",
    )
    upgrade.add_argument(
        "--allow-siem-health-regression", metavar="REASON",
        help="audited emergency override for new post-upgrade critical SIEM Health findings",
    )
    upgrade.add_argument("--timeout", type=int, default=600)
    upgrade.add_argument("--nano-cli", help=argparse.SUPPRESS)
    upgrade.add_argument(
        "--test-license-rehearsal", action="store_true",
        help=(
            "TEST-root compose bundles only: allow a disposable lab to rehearse "
            "upgrade preflight without writing C05 state"
        ),
    )

    rollback = commands.add_parser("rollback")
    rollback.add_argument("--install-dir", default=os.environ.get("NANO_INSTALL_DIR", str(DEFAULT_INSTALL_DIR)))
    rollback.add_argument("--inventory")
    rollback.add_argument("--remote-install-dir")
    rollback.add_argument("--backup-key-file")
    rollback.add_argument("--lb-drain-command")
    rollback.add_argument("--lb-rejoin-command")
    rollback.add_argument("--timeout", type=int, default=600)
    rollback.add_argument("--nano-cli", help=argparse.SUPPRESS)

    worker = commands.add_parser("_upgrade-worker", help=argparse.SUPPRESS)
    worker.add_argument("worker_action", choices=("identity", "preflight", "ledger", "pg-ha-status", "pg-switchover", "backup-gate", "api-mutation-capability", "api-mutation-fence", "backup", "running-writers", "quiesce", "resume-writers", "hold-advisory-lock", "prepare", "render-config", "rollout", "post-verify", "smoke-ingest", "smoke-search", "siem-health", "clickhouse-errors", "siem-health-refresh", "record-rollout-windows", "clickhouse-now", "postgres-now", "rollback-preflight", "rollback", "reopen-ingest-edge"))
    worker.add_argument("--install-dir", required=True)
    worker.add_argument("--candidate", default="")
    worker.add_argument("--bundle")
    worker.add_argument("--expected-bundle-sha256", default="")
    worker.add_argument("--target", default="")
    worker.add_argument("--source", default="")
    worker.add_argument("--previous", default="")
    worker.add_argument("--run-id", default="")
    worker.add_argument("--quiesce-epoch", default="")
    worker.add_argument("--snapshot-gate", default="")
    worker.add_argument("--component", choices=("postgres", "clickhouse"), default="")
    worker.add_argument(
        "--gate-action", choices=("prepare", "status", "release", "abort", "cleanup"),
        default="status",
    )
    worker.add_argument(
        "--fence-action", choices=("activate", "clear"), default="clear",
    )
    worker.add_argument("--backup-key-file", default="")
    worker.add_argument("--backup-output", default="")
    worker.add_argument("--clickhouse-disk", default="backups")
    worker.add_argument("--include-clickhouse-data", action="store_true")
    worker.add_argument("--role", default="")
    worker.add_argument("--service", action="append", default=[])
    worker.add_argument(
        "--lock-kind", choices=("upgrade", "migration", "backup-mutation"),
        default="migration",
    )
    worker.add_argument("--marker", default="")
    worker.add_argument("--require-lb-hooks", action="store_true")
    worker.add_argument("--prepared", action="store_true")
    worker.add_argument("--apply", action="store_true")
    worker.add_argument("--no-lb-roundtrip", action="store_true")
    worker.add_argument("--test-license-rehearsal", action="store_true")
    worker.add_argument("--lb-drain-command")
    worker.add_argument("--lb-rejoin-command")
    worker.add_argument("--timeout", type=int, default=600)
    return root


def install_termination_handlers() -> None:
    """NAN-5488: SIGTERM and SIGHUP (a dropped SSH session) raise SystemExit, so
    the cleanup paths (`finally`, `except BaseException`: reopening a closed
    ingest edge, releasing fences) run instead of the process dying mid-step.
    SIGKILL, OOM and a reboot are covered by the on-disk closure record."""
    def terminate(signum: int, _frame: Any) -> None:
        raise SystemExit(128 + signum)

    for name in ("SIGTERM", "SIGHUP"):
        number = getattr(signal, name, None)
        if number is not None:
            signal.signal(number, terminate)


def main() -> int:
    # NAN-5279: line-buffer stdout even when run without -u (scripts/nano
    # passes -u), so a non-TTY caller sees each result line as it is printed.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(line_buffering=True)
    args = parser().parse_args()
    install_termination_handlers()
    if args.command == "backup-set":
        if args.timeout < 1:
            raise UpgradeError("--timeout must be positive")
        return backup_set_command(args)
    if args.command == "upgrade":
        json_dry_run = bool(args.dry_run and getattr(args, "json", False))
        try:
            if getattr(args, "json", False) and not args.dry_run:
                raise UpgradeError("--json is only supported with --dry-run")
            if getattr(args, "staged_control_tree", False) and not args.dry_run:
                raise UpgradeError("--staged-control-tree is only supported with --dry-run")
            if getattr(args, "run_id", ""):
                if (
                    args.run_id.lower() == "audit"
                    or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{7,127}", args.run_id)
                ):
                    raise UpgradeError(
                        "--run-id must be 8-128 characters starting with an alphanumeric "
                        "and matching [A-Za-z0-9][A-Za-z0-9_-]{7,127}"
                    )
            if args.abandon_incomplete:
                if args.bundle or args.version or args.resume or args.dry_run:
                    raise UpgradeError("--abandon-incomplete cannot be combined with an upgrade source, resume, or dry-run")
                return abandon_command(args)
            if args.abandon_reason:
                raise UpgradeError("--abandon-reason requires --abandon-incomplete")
            if not (args.bundle or args.version or args.resume):
                raise UpgradeError("upgrade requires --bundle, --version, or --resume")
            if args.version and not bundle_url_template():
                # NAN-5812: refuse before any journal, lock or host work.
                raise missing_bundle_source_error(args.version)
            if args.timeout < 1:
                raise UpgradeError("--timeout must be positive")
            if args.allow_siem_health_regression is not None:
                reason = args.allow_siem_health_regression.strip()
                if not reason or len(reason) > 500 or any(ord(char) < 32 for char in reason):
                    raise UpgradeError(
                        "--allow-siem-health-regression requires a 1-500 character audit reason"
                    )
                args.allow_siem_health_regression = reason
            return upgrade_command(args)
        except Exception as error:
            if json_dry_run:
                print(json.dumps({"passed": False, "error": str(error), "checks": []}, sort_keys=True, separators=(",", ":")))
                return 1
            raise
    if args.command == "rollback":
        return rollback_command(args)
    return worker_command(args)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except UpgradeError as error:
        eprint(f"nano: {error}")
        raise SystemExit(1)
