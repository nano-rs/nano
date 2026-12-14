#!/usr/bin/env python3
"""Render one sovereign compose host from inventory.yaml.

The parser deliberately supports the small, documented YAML subset used by the
inventory schema (mappings, lists, inline lists, strings, booleans and integers)
without adding PyYAML as an installer dependency. It never evaluates tags or
constructors. JSON is also accepted because it is a YAML subset.
"""

from __future__ import annotations

import argparse
import grp
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any


# NAN-5472: how ClickHouse servers authenticate the hops of a distributed
# query (remote_servers/default). Measured on 26.10.4.207 (2 nodes, every
# sender x receiver combination): a server whose cluster has a <secret> sends
# EVERY hop with it (per-replica user/password are then ignored), and a server
# accepts a secret hop only if its own cluster has the same <secret>. A plain
# hop (user/password) is accepted by every server. So there is no mode that
# accepts secret hops but still sends plain ones, and the switch is:
#   password  (v2.0.27 and earlier) hops log in as `nanosiem`; the remote part
#             runs as nanosiem (plus the initial user's row policies, looked
#             up by name).
#   staged    the shared .env holds NANO_CLICKHOUSE_CLUSTER_SECRET and the
#             server has it in its environment; remote_servers is still the
#             password shape. The default for an upgraded cluster (step 1).
#   secret    <secret> only: a hop runs as the initial user (grants, row
#             policies, profile, quota AND <networks>: the shard checks the
#             initial user's networks against the initial address, which is
#             0.0.0.0 for a forwarded client-data INSERT) and a user missing
#             on the shard fails with an authentication error. NAN-5477:
#             every user's rendered networks admit that exact address
#             (scripts/lib/clickhouse_networks.py INTERSERVER_INSERT_ADDRESS),
#             and on 2+ shards the switch waits until every peer advertises
#             it (nano_interserver_insert). Fresh installs start staged too.
#             A cluster switches (step 2) by setting
#             NANO_CLICKHOUSE_CLUSTER_AUTH=secret once every ClickHouse host
#             reports `staged`, then re-running the ClickHouse hosts back to
#             back; until the last one is re-run, hops from a switched host to
#             one that is not yet switched are refused.
# Each server advertises its mode in the `nano_cluster_auth` macro, and
# `--check-cluster-auth` refuses `secret` while a peer still runs `password`
# (it would reject this host's hops until it is upgraded).
CLUSTER_SECRET_ENV = "NANO_CLICKHOUSE_CLUSTER_SECRET"
CLUSTER_AUTH_ENV = "NANO_CLICKHOUSE_CLUSTER_AUTH"
# A fresh role-split .env is written with this set: the cluster was born in
# secret mode, so a peer that does not answer yet is one not installed yet,
# never a password-mode server.
CLUSTER_AUTH_INITIAL_ENV = "NANO_CLICKHOUSE_CLUSTER_AUTH_INITIAL"
# Operator override for an upgraded cluster: switch even though a peer did
# not answer (connection refused or timed out). Nothing else is overridable.
CLUSTER_AUTH_ALLOW_UNREACHABLE_ENV = "NANO_CLICKHOUSE_CLUSTER_AUTH_ALLOW_UNREACHABLE"
CLUSTER_AUTH_MACRO = "nano_cluster_auth"
# A fingerprint of the cluster secret (never the secret): peers compare it, so
# a host with a different NANO_CLICKHOUSE_CLUSTER_SECRET (a stale .env copy)
# is refused before it rejects every hop.
CLUSTER_SECRET_FP_MACRO = "nano_cluster_secret_fp"


def cluster_secret_fingerprint(env: dict[str, str]) -> str:
    import hashlib

    secret = env.get(CLUSTER_SECRET_ENV, "").strip()
    return hashlib.sha256(f"nano-cluster-secret:{secret}".encode()).hexdigest()[:16] if secret else ""
CLUSTER_AUTH_PASSWORD = "password"
CLUSTER_AUTH_STAGED = "staged"
CLUSTER_AUTH_SECRET = "secret"


# NAN-5477: on a <secret> hop the receiving shard checks the INITIAL user's
# <networks>, and an INSERT carrying client data arrives with the initial
# address 0.0.0.0, so on 2+ shards every insert through a *_distributed wrapper
# (Vector OTLP otel_*_raw_distributed, Tenzir ocsf_logs_raw_distributed) was
# refused (516). Every user's rendered networks now admit that one address,
# and each server advertises it in this macro: a server rendered before the
# fix would refuse the forwarded inserts of a switched peer, so on 2+ shards
# --check-cluster-auth refuses secret mode until every peer advertises it.
INTERSERVER_INSERT_MACRO = "nano_interserver_insert"


def _shard_count(ch_hosts: list[dict[str, Any]]) -> int:
    return len({host["clickhouse"]["shard"] for host in ch_hosts if "clickhouse" in host})


def cluster_auth_mode(env: dict[str, str]) -> str:
    """The remote_servers mode this host renders from the shared .env."""
    if not env.get(CLUSTER_SECRET_ENV, "").strip():
        return CLUSTER_AUTH_PASSWORD
    wanted = env.get(CLUSTER_AUTH_ENV, "").strip().lower()
    if wanted in ("", CLUSTER_AUTH_STAGED):
        return CLUSTER_AUTH_STAGED
    if wanted == CLUSTER_AUTH_SECRET:
        return CLUSTER_AUTH_SECRET
    raise InventoryError(f"{CLUSTER_AUTH_ENV} must be staged or secret (got {wanted!r})")


# NAN-5470: nano's ClickHouse workload identities (clickhouse/workload-users/).
WORKLOAD_USERS_XML = Path(__file__).resolve().parents[2] / "clickhouse" / "workload-users" / "nanosiem-workload-users.xml"


def _load_render_ha():
    """NAN-5214: the stateful-tier failover renderer lives beside this file.

    Loaded by path, so the module works however this script is imported
    (nano-upgrade.py and the tests load it with importlib), and only when the
    inventory asks for HA: a single-postgres render never needs it.
    """
    import importlib.util

    module_path = Path(__file__).resolve().with_name("render_ha.py")
    spec = importlib.util.spec_from_file_location("nano_render_ha", module_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {module_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_agentlane():
    """NAN-5361 / NAN-5880: the Agent Lane gate wiring, shared with install.sh.

    Loaded by path for the same reason as render_ha.py. Every role-split
    render needs it: the gate runs on every ClickHouse host.
    """
    import importlib.util

    module_path = Path(__file__).resolve().with_name("agentlane.py")
    spec = importlib.util.spec_from_file_location("nano_agentlane", module_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {module_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_clickhouse_networks():
    """NAN-5367: the shared ClickHouse <networks> renderer (also used by install.sh)."""
    import importlib.util

    module_path = Path(__file__).resolve().parents[2] / "scripts" / "lib" / "clickhouse_networks.py"
    spec = importlib.util.spec_from_file_location("nano_clickhouse_networks", module_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {module_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_clickhouse_tiering():
    """NAN-5445: the shared ClickHouse storage tiering renderer (also used by
    install.sh and scripts/nano tiering on a single host)."""
    import importlib.util

    module_path = Path(__file__).resolve().parents[2] / "scripts" / "lib" / "clickhouse_tiering.py"
    spec = importlib.util.spec_from_file_location("nano_clickhouse_tiering", module_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {module_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("nano_clickhouse_tiering", module)
    spec.loader.exec_module(module)
    return module


ROLES = {"app", "ingest", "clickhouse", "keeper", "postgres", "monitoring"}
# NAN-5250: the optional `monitoring` role (Prometheus + Grafana on one host)
# holds metrics only. It is not part of the durable topology identity: adding,
# moving or removing the monitoring host never touches a data volume, so it
# must never change NANO_DEPLOYMENT_IDENTITY_SHA256.
DURABLE_ROLES = ROLES - {"monitoring"}
# zz-agentlane-listener.xml is the inert single-host mount target (NAN-5361);
# no role-split host gets it (NAN-5880: agents reach ClickHouse only through
# the Agent Lane gate). Every ClickHouse host gets the gate's loopback-only
# upstream listener instead (zz-agentlane-gate.xml).
AGENTLANE_LISTENER_FILE = "zz-agentlane-listener.xml"
AGENTLANE_GATE_LISTENER_FILE = "zz-agentlane-gate.xml"
# Where docker-compose.enterprise.yml mounts the cluster CA (NANO_TLS_CA) in
# the agentlane-gate container.
AGENTLANE_GATE_API_CA_FILE = "/etc/nano/tls/ca.crt"
AGENTLANE_GATE_LISTENER_SOURCE = Path(__file__).resolve().parent / "agentlane" / "clickhouse-gate-listener.xml"
PRODUCTION_CLICKHOUSE_CONFIG_EXCLUDES = {"zzz-dev-override.xml", AGENTLANE_LISTENER_FILE}
# NAN-5494: the single-host placeholders older single-host Compose files
# mounted rendered files over. Never copied: the sizing (and, when configured,
# tiering) files are written into config.d / users.d as plain files, so
# nothing is bind-mounted inside either directory.
SIZING_FILE = "zzzz-nano-sizing.xml"
LEGACY_CLICKHOUSE_CONFIG_TARGETS = {SIZING_FILE, "zzz-nano-tiering.xml"}
LEGACY_CLICKHOUSE_USERS_TARGETS = {SIZING_FILE, "zzzz-nano-networks.xml"}
NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$")
PROJECT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
# app.nano.rs deployment ids are typeids (deploy_01...). Same character set
# and bound the enterprise health exporter accepts for NANO_DEPLOYMENT_ID.
LICENSE_DEPLOYMENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
PORT_DEFAULTS = {
    "app": 80,
    "ingest": 80,
    "api_internal": 3000,
    "vector_tap": 8687,
    "postgres": 5432,
    # NAN-5213: the cluster's one shared Valkey (sessions, JWT revocations,
    # search-job state) lives beside PostgreSQL, published through a TLS edge.
    "valkey": 6379,
    # NAN-5214: PostgreSQL/Valkey failover services (only with 2+ postgres hosts).
    "patroni_api": 8008,
    "etcd_client": 2379,
    "etcd_peer": 2380,
    "sentinel": 26379,
    "clickhouse_http": 8123,
    "clickhouse_native": 9000,
    "clickhouse_interserver": 9009,
    "clickhouse_metrics": 9363,
    "keeper_client": 9181,
    "keeper_raft": 9234,
    # NAN-5250: the monitoring role. Grafana is published on the host's
    # bind address; Prometheus only on loopback (SSH-tunnel to it).
    "grafana": 3030,
    "prometheus": 9090,
    # NAN-5250: exporters, published only when the inventory has a monitoring
    # host (otherwise on a random loopback port, or not at all).
    "node_exporter": 9100,
    "vector_metrics": 9598,
    "keeper_metrics": 9364,
    "clickhouse_proxy_metrics": 8405,
    "ingest_proxy_metrics": 8406,
    "app_api_proxy_metrics": 8407,
    "postgres_router_metrics": 8408,
    "valkey_router_metrics": 8409,
}
ROLE_PORTS = {
    "app": ("app", "api_internal"),
    "ingest": ("ingest", "vector_tap"),
    "postgres": ("postgres",),
    "clickhouse": (
        "clickhouse_http",
        "clickhouse_native",
        "clickhouse_interserver",
        "clickhouse_metrics",
    ),
    "keeper": ("keeper_client", "keeper_raft"),
    "monitoring": ("grafana", "prometheus"),
}
# NAN-5250: exporter ports each role publishes when the inventory has a
# monitoring host. Every host runs node-exporter. A key shared by two roles on
# one host (clickhouse-proxy runs once per app or ingest host) is one listener.
METRICS_ROLE_PORTS = {
    "app": (
        "node_exporter",
        "clickhouse_proxy_metrics",
        "ingest_proxy_metrics",
        "postgres_router_metrics",
        "valkey_router_metrics",
    ),
    "ingest": ("node_exporter", "vector_metrics", "clickhouse_proxy_metrics", "app_api_proxy_metrics"),
    "clickhouse": ("node_exporter",),
    "keeper": ("node_exporter", "keeper_metrics"),
    "postgres": ("node_exporter",),
    "monitoring": ("node_exporter",),
}
# The HAProxy metrics listener inside every rendered proxy (the built-in
# Prometheus exporter); published per proxy on the *_metrics ports above.
HAPROXY_METRICS_PORT = 8405


class InventoryError(ValueError):
    pass


def _strip_comment(line: str) -> str:
    quote: str | None = None
    escaped = False
    for index, char in enumerate(line):
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote == '"':
            escaped = True
            continue
        if char in "'\"":
            if quote == char:
                quote = None
            elif quote is None:
                quote = char
            continue
        if char == "#" and quote is None and (index == 0 or line[index - 1].isspace()):
            return line[:index].rstrip()
    return line.rstrip()


def _split_inline(value: str) -> list[str]:
    parts: list[str] = []
    start = 0
    quote: str | None = None
    escaped = False
    for index, char in enumerate(value):
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote == '"':
            escaped = True
            continue
        if char in "'\"":
            if quote == char:
                quote = None
            elif quote is None:
                quote = char
        elif char == "," and quote is None:
            parts.append(value[start:index].strip())
            start = index + 1
    if quote is not None:
        raise InventoryError("unterminated quote in inline list")
    parts.append(value[start:].strip())
    return parts


def _scalar(value: str) -> Any:
    value = value.strip()
    if not value:
        return ""
    if value.startswith("["):
        if not value.endswith("]"):
            raise InventoryError(f"unterminated inline list: {value}")
        inner = value[1:-1].strip()
        return [] if not inner else [_scalar(part) for part in _split_inline(inner)]
    if value.startswith("{"):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError as error:
            raise InventoryError(f"invalid inline JSON mapping: {error}") from error
        return parsed
    if value.startswith(('"', "'")):
        if value[0] == '"':
            try:
                return json.loads(value)
            except json.JSONDecodeError as error:
                raise InventoryError(f"invalid quoted string: {error}") from error
        if len(value) < 2 or value[-1] != "'":
            raise InventoryError("unterminated single-quoted string")
        return value[1:-1].replace("''", "'")
    lower = value.lower()
    if lower in {"true", "false"}:
        return lower == "true"
    if lower in {"null", "~"}:
        return None
    if re.fullmatch(r"-?(0|[1-9][0-9]*)", value):
        return int(value)
    return value


def _key_value(text: str, line_number: int) -> tuple[str, str]:
    if ":" not in text:
        raise InventoryError(f"line {line_number}: expected key: value")
    key, value = text.split(":", 1)
    key = key.strip()
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", key):
        raise InventoryError(f"line {line_number}: invalid key {key!r}")
    return key, value.strip()


def _parse_yaml_subset(text: str) -> Any:
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        try:
            return json.loads(text)
        except json.JSONDecodeError as error:
            raise InventoryError(f"invalid JSON/YAML inventory: {error}") from error

    tokens: list[tuple[int, str, int]] = []
    for line_number, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise InventoryError(f"line {line_number}: tabs are not allowed for indentation")
        clean = _strip_comment(raw)
        if not clean.strip():
            continue
        indent = len(clean) - len(clean.lstrip(" "))
        if indent % 2:
            raise InventoryError(f"line {line_number}: indentation must use multiples of two spaces")
        tokens.append((indent, clean.strip(), line_number))

    if not tokens:
        raise InventoryError("inventory is empty")

    def parse_block(index: int, indent: int) -> tuple[Any, int]:
        if index >= len(tokens) or tokens[index][0] != indent:
            raise InventoryError("invalid indentation")
        sequence = tokens[index][1].startswith("- ") or tokens[index][1] == "-"
        result: Any = [] if sequence else {}
        while index < len(tokens):
            current_indent, content, line_number = tokens[index]
            if current_indent < indent:
                break
            if current_indent > indent:
                raise InventoryError(f"line {line_number}: unexpected indentation")
            is_item = content.startswith("- ") or content == "-"
            if is_item != sequence:
                raise InventoryError(f"line {line_number}: cannot mix lists and mappings at one indentation")

            if sequence:
                item_text = content[1:].strip()
                if not item_text:
                    index += 1
                    if index >= len(tokens) or tokens[index][0] <= indent:
                        raise InventoryError(f"line {line_number}: empty list item")
                    item, index = parse_block(index, tokens[index][0])
                    result.append(item)
                    continue
                if ":" not in item_text:
                    result.append(_scalar(item_text))
                    index += 1
                    continue
                key, value = _key_value(item_text, line_number)
                item_map: dict[str, Any] = {}
                index += 1
                if value:
                    item_map[key] = _scalar(value)
                else:
                    if index >= len(tokens) or tokens[index][0] <= indent:
                        item_map[key] = {}
                    else:
                        item_map[key], index = parse_block(index, tokens[index][0])
                if index < len(tokens) and tokens[index][0] > indent:
                    extra_indent = tokens[index][0]
                    extra, index = parse_block(index, extra_indent)
                    if not isinstance(extra, dict):
                        raise InventoryError(f"line {line_number}: list item continuation must be a mapping")
                    overlap = item_map.keys() & extra.keys()
                    if overlap:
                        raise InventoryError(f"line {line_number}: duplicate key {sorted(overlap)[0]}")
                    item_map.update(extra)
                result.append(item_map)
                continue

            key, value = _key_value(content, line_number)
            if key in result:
                raise InventoryError(f"line {line_number}: duplicate key {key}")
            index += 1
            if value:
                result[key] = _scalar(value)
            elif index < len(tokens) and tokens[index][0] > indent:
                result[key], index = parse_block(index, tokens[index][0])
            else:
                result[key] = {}
        return result, index

    parsed, next_index = parse_block(0, tokens[0][0])
    if next_index != len(tokens):
        raise InventoryError(f"line {tokens[next_index][2]}: could not parse inventory")
    return parsed


def _mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InventoryError(f"{label} must be a mapping")
    return value


def _positive_int(value: Any, label: str, maximum: int = 65535) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1 or value > maximum:
        raise InventoryError(f"{label} must be an integer from 1 to {maximum}")
    return value


def _name(value: Any, label: str) -> str:
    if not isinstance(value, str) or not NAME_RE.fullmatch(value) or ":" in value:
        raise InventoryError(f"{label} must be a DNS name or IPv4 address without a port")
    return value


def _project_name(value: Any, label: str) -> str:
    if not isinstance(value, str) or not PROJECT_NAME_RE.fullmatch(value):
        raise InventoryError(f"{label} must use lowercase letters, digits, hyphens, or underscores")
    return value


def _private_address(value: Any, label: str) -> str:
    address = _name(value, label)
    if address.lower() in {"0.0.0.0", "::", "*", "localhost"}:
        raise InventoryError(f"{label} must be a specific inventory private address, not {address!r}")
    return address


def _private_cidr(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise InventoryError(f"{label} must be a private IPv4 or IPv6 CIDR")
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as error:
        raise InventoryError(f"{label} must be a canonical private IPv4 or IPv6 CIDR") from error
    if (
        network.prefixlen == 0
        or not network.is_private
        or network.is_loopback
        or network.is_multicast
        or network.is_unspecified
    ):
        raise InventoryError(f"{label} must name only the private load-balancer source network")
    return str(network)


def _absolute_path(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or not Path(value).is_absolute():
        raise InventoryError(f"{label} must be an absolute path")
    return value


def _host_port(host: dict[str, Any], key: str, default: int) -> int:
    ports = host.get("ports", {})
    if not isinstance(ports, dict):
        raise InventoryError(f"host {host.get('name', '?')} ports must be a mapping")
    return _positive_int(ports.get(key, default), f"host {host.get('name', '?')} ports.{key}")


def _host_roles(host: dict[str, Any]) -> set[str]:
    roles = host.get("roles")
    if not isinstance(roles, list) or not roles:
        raise InventoryError(f"host {host.get('name', '?')} roles must be a non-empty list")
    role_set = {str(role) for role in roles}
    unknown = role_set - ROLES
    if unknown:
        raise InventoryError(f"host {host.get('name', '?')} has unknown role(s): {', '.join(sorted(unknown))}")
    if len(role_set) != len(roles):
        raise InventoryError(f"host {host.get('name', '?')} repeats a role")
    return role_set


def _host_resources(host: dict[str, Any]) -> dict[str, Any]:
    resources = _mapping(host.get("resources", {}), f"host {host.get('name', '?')} resources")
    unknown = set(resources) - {
        "cpu_cores",
        "memory_gib",
        "memory_mib",
        "vector_data_capacity_bytes",
        "overrides",
    }
    if unknown:
        raise InventoryError(
            f"host {host.get('name', '?')} resources has unsupported key(s): {', '.join(sorted(unknown))}"
        )
    if "memory_gib" in resources and "memory_mib" in resources:
        raise InventoryError(f"host {host.get('name', '?')} resources may set memory_gib or memory_mib, not both")
    if "cpu_cores" in resources:
        resources["cpu_cores"] = _positive_int(
            resources["cpu_cores"], f"host {host.get('name', '?')} resources.cpu_cores", 4096
        )
    if "memory_gib" in resources:
        resources["memory_gib"] = _positive_int(
            resources["memory_gib"], f"host {host.get('name', '?')} resources.memory_gib", 1048576
        )
    if "memory_mib" in resources:
        resources["memory_mib"] = _positive_int(
            resources["memory_mib"], f"host {host.get('name', '?')} resources.memory_mib", 1073741824
        )
    if "vector_data_capacity_bytes" in resources:
        resources["vector_data_capacity_bytes"] = _positive_int(
            resources["vector_data_capacity_bytes"],
            f"host {host.get('name', '?')} resources.vector_data_capacity_bytes",
            2**63 - 1,
        )
    overrides = _mapping(resources.get("overrides", {}), f"host {host.get('name', '?')} resources.overrides")
    for key, value in overrides.items():
        if not isinstance(key, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise InventoryError(f"host {host.get('name', '?')} resources.overrides keys must be uppercase env names")
        if not isinstance(value, (str, int)) or isinstance(value, bool):
            raise InventoryError(f"host {host.get('name', '?')} resources.overrides.{key} must be a string or integer")
    resources["overrides"] = overrides
    return resources


def _sizing_command(
    current: dict[str, Any],
    sizing_roles: set[str],
    shard_count: int,
    override_env: Path | None,
    app_host_count: int = 1,
    postgres_budget: tuple[int, int] | None = None,
) -> list[str]:
    """resource-sizing.sh arguments for one inventory host (no output files)."""
    script = Path(__file__).resolve().parents[2] / "scripts" / "lib" / "resource-sizing.sh"
    if not script.is_file():
        raise InventoryError(f"resource sizing helper is missing: {script}")
    resources = current["_resources"]
    command = [
        "bash",
        str(script),
        "--topology",
        "role",
        "--roles",
        ",".join(sorted(sizing_roles)),
        "--shards",
        str(shard_count),
        "--format",
        "env",
        # The role inventory is enterprise-only: the API gets the Evidence
        # Pack floor where co-located roles can fund it (NAN-5433).
        "--edition",
        "enterprise",
    ]
    if "cpu_cores" in resources:
        command.extend(("--cpu", str(resources["cpu_cores"])))
    if "memory_mib" in resources:
        command.extend(("--memory-mib", str(resources["memory_mib"])))
    elif "memory_gib" in resources:
        command.extend(("--memory-mib", str(resources["memory_gib"] * 1024)))
    if "vector_data_capacity_bytes" in resources:
        command.extend(
            ("--vector-data-capacity-bytes", str(resources["vector_data_capacity_bytes"]))
        )
    if override_env is not None:
        command.extend(("--override-env", str(override_env)))
    # NAN-5345: the planned volume is a cluster property, so it lives in the
    # shared .env every host carries. Unset keeps host-only sizing.
    shared_env = _dotenv_values(override_env)
    planned = shared_env.get("NANO_PLANNED_GB_PER_DAY", "").strip()
    if planned:
        command.extend(("--planned-gb-per-day", planned))
    ingest_path = shared_env.get("NANO_INGEST_PATH", "").strip()
    if ingest_path:
        command.extend(("--ingest-path", ingest_path))
    avg_event_bytes = shared_env.get("NANO_AVG_EVENT_BYTES", "").strip()
    if avg_event_bytes:
        command.extend(("--avg-event-bytes", avg_event_bytes))
    for key, value in sorted(resources["overrides"].items()):
        command.extend(("--override", f"{key}={value}"))
    # NAN-5822: PostgreSQL pools are planned for every app host that shares the
    # database, and an app-only host sizes its pools from the PostgreSQL
    # host's budget instead of assuming 20-wide pools fit.
    command.extend(("--app-hosts", str(max(1, app_host_count))))
    if postgres_budget is not None and "app" in sizing_roles:
        command.extend(("--postgres-mib", str(postgres_budget[0]),
                        "--postgres-shared-mib", str(postgres_budget[1])))
    return command


def _sizing_memory_mib(value: str) -> int | None:
    """A Docker memory value (as resource-sizing.sh accepts it) in MiB."""
    match = re.fullmatch(r"([1-9][0-9]*)([KkMmGgTt]?)(i?[Bb]?)", value.strip())
    if not match:
        return None
    number, unit = int(match.group(1)), match.group(2).upper()
    return {"": number // 1048576, "K": number // 1024, "M": number,
            "G": number * 1024, "T": number * 1048576}[unit]


def _postgres_size_mib(value: str) -> int | None:
    """A PostgreSQL size (kB/MB/GB/TB, as resource-sizing.sh accepts) in MiB."""
    match = re.fullmatch(r"([1-9][0-9]*)(kB|MB|mb|GB|gb|TB|tb)", value.strip())
    if not match:
        return None
    number, unit = int(match.group(1)), match.group(2).upper()
    return {"KB": number // 1024, "MB": number, "GB": number * 1024, "TB": number * 1048576}[unit]


def _postgres_budget_mib(
    postgres_hosts: list[dict[str, Any]],
    shard_count: int,
    override_env: Path | None,
    app_host_count: int,
) -> tuple[int, int] | None:
    """NAN-5822: the PostgreSQL budget the app hosts' pools must fit, as
    (POSTGRES_MEM_LIMIT, shared_buffers) in MiB, from the postgres member
    whose budget holds the fewest backends (any member can lead), exactly as
    resource-sizing.sh sizes it, overrides included."""
    budgets: list[tuple[int, int]] = []
    for host in postgres_hosts:
        roles = host["_roles"] & DURABLE_ROLES
        if not roles:
            continue
        command = _sizing_command(host, roles, shard_count, override_env, app_host_count)
        completed = subprocess.run(command, text=True, capture_output=True, check=False)
        if completed.returncode != 0:
            detail = completed.stderr.strip() or f"exit {completed.returncode}"
            raise InventoryError(f"host {host['name']} resource sizing failed: {detail}")
        values = dict(line.split("=", 1) for line in completed.stdout.splitlines() if "=" in line)
        limit = _sizing_memory_mib(values.get("POSTGRES_MEM_LIMIT", ""))
        shared = _postgres_size_mib(values.get("POSTGRES_SHARED_BUFFERS", ""))
        if limit is None or shared is None:
            raise InventoryError(
                f"host {host['name']} has an unexpected PostgreSQL sizing "
                f"(POSTGRES_MEM_LIMIT={values.get('POSTGRES_MEM_LIMIT')!r}, "
                f"POSTGRES_SHARED_BUFFERS={values.get('POSTGRES_SHARED_BUFFERS')!r})"
            )
        budgets.append((limit, shared))
    return min(budgets, key=lambda budget: budget[0] - budget[1]) if budgets else None


def _render_resource_sizing(
    current: dict[str, Any],
    sizing_roles: set[str],
    shard_count: int,
    output: Path,
    override_env: Path | None,
    ingest_host_count: int = 1,
    app_host_count: int = 1,
    postgres_budget: tuple[int, int] | None = None,
) -> dict[str, str]:
    command = _sizing_command(
        current, sizing_roles, shard_count, override_env, app_host_count, postgres_budget
    )
    sizing_output = output / "sizing"
    sizing_stage = Path(tempfile.mkdtemp(prefix=".sizing-", dir=output))
    # tempfile.mkdtemp() is always 0700 regardless of the installer's umask.
    # This tree contains only non-secret sizing config that ClickHouse mounts;
    # keep it traversable while host.env and TLS keys retain explicit modes.
    sizing_stage.chmod(0o755)
    if "clickhouse" in sizing_roles:
        command.extend(
            (
                "--server-output",
                str(sizing_stage / "clickhouse-config.xml"),
                "--users-output",
                str(sizing_stage / "clickhouse-users.xml"),
            )
        )
    completed = subprocess.run(command, text=True, capture_output=True, check=False)
    if completed.returncode != 0:
        shutil.rmtree(sizing_stage, ignore_errors=True)
        detail = completed.stderr.strip() or completed.stdout.strip() or f"exit {completed.returncode}"
        raise InventoryError(f"host {current['name']} resource sizing failed: {detail}")
    values: dict[str, str] = {}
    for line in completed.stdout.splitlines():
        if "=" not in line:
            shutil.rmtree(sizing_stage, ignore_errors=True)
            raise InventoryError(f"host {current['name']} resource sizing returned an invalid line")
        key, value = line.split("=", 1)
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", key) or not value:
            shutil.rmtree(sizing_stage, ignore_errors=True)
            raise InventoryError(f"host {current['name']} resource sizing returned an invalid assignment")
        values[key] = value
    needed_hosts = values.get("NANO_SIZING_INGEST_HOSTS_NEEDED", "")
    if needed_hosts.isdigit() and int(needed_hosts) > ingest_host_count:
        print(
            f"WARNING: planned {values['NANO_SIZING_PLANNED_GB_PER_DAY']} GB/day of "
            f"{values['NANO_SIZING_INGEST_PATH']} ingest needs about "
            f"{values['NANO_SIZING_VECTOR_VCPU_NEEDED']} vCPU of Vector "
            f"(at ~{values.get('NANO_SIZING_AVG_EVENT_BYTES', '1000')} B/event); host "
            f"{current['name']} gives it {values['NANO_SIZING_VECTOR_VCPU_PER_HOST']}, so the "
            f"inventory needs {needed_hosts} ingest hosts of this size (it has {ingest_host_count}).",
            file=sys.stderr,
        )
    (sizing_stage / "host.env").write_text(completed.stdout, encoding="utf-8")
    (sizing_stage / "host.env").chmod(0o600)
    for public_name in ("clickhouse-config.xml", "clickhouse-users.xml"):
        public_path = sizing_stage / public_name
        if public_path.exists():
            public_path.chmod(0o644)
    _replace_managed_tree(sizing_stage, sizing_output)
    return values


def _place_clickhouse_sizing(output: Path) -> None:
    """NAN-5494: copy the rendered ClickHouse sizing into the config.d and
    users.d ClickHouse mounts as plain files (formerly single-file bind mounts
    over placeholders inside those directories). An empty <clickhouse/> when
    no sizing was rendered."""
    for rendered, directory in (("clickhouse-config.xml", "config.d"), ("clickhouse-users.xml", "users.d")):
        mount = output / "clickhouse" / directory
        if not mount.is_dir():
            continue
        source = output / "sizing" / rendered
        data = source.read_bytes() if source.is_file() else b'<?xml version="1.0"?>\n<clickhouse/>\n'
        fd, tmp = tempfile.mkstemp(prefix=".sizing-", dir=mount)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.chmod(tmp, 0o644)
        os.replace(tmp, mount / SIZING_FILE)


def _ensure_public_dir(path: Path) -> None:
    """Create a renderer-owned non-secret bind directory with a stable mode."""
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o755)


def _sub(parent: ET.Element, tag: str, text: Any | None = None, **attrs: str) -> ET.Element:
    child = ET.SubElement(parent, tag, attrs)
    if text is not None:
        child.text = str(text)
    return child


def _write_xml(root: ET.Element, path: Path) -> None:
    ET.indent(root, space="  ")
    _ensure_public_dir(path.parent)
    tree = ET.ElementTree(root)
    tree.write(path, encoding="utf-8", xml_declaration=True)
    # ClickHouse and Keeper run as non-root image users. These generated files
    # contain env references, not secret values, so they must be runtime-readable.
    path.chmod(0o644)


def _nano_tls_gid() -> int:
    """Resolve the dedicated runtime key group and validate installer membership."""
    try:
        tls_gid = grp.getgrnam("nano-tls").gr_gid
    except KeyError as error:
        # The isolated harness may run outside the Linux VM it models. It uses
        # an explicit test-only supplementary GID while a separate DinD proof
        # exercises the real root:nano-tls contract end to end.
        test_gid = os.environ.get("NANO_TEST_TLS_GID", "")
        if os.environ.get("NANO_TEST_TLS_STAGING") != "1" or not test_gid.isdigit():
            raise InventoryError(
                "dedicated group nano-tls is missing; run 'sudo scripts/nano-tls-stage ...', "
                "then start a new login session before installing"
            ) from error
        tls_gid = int(test_gid)
    if tls_gid == os.getgid():
        raise InventoryError("nano-tls must be a dedicated supplementary group, not the installer's primary group")
    if tls_gid not in os.getgroups():
        raise InventoryError(
            "the installer user is not an active member of nano-tls; start a new login session after TLS staging"
        )
    return tls_gid


def _read_tls_inputs(tls_config: dict[str, Any], tls_gid: int) -> dict[str, bytes]:
    material: dict[str, bytes] = {}
    for key in ("cert", "key", "ca"):
        source = Path(tls_config[key])
        try:
            source_stat = source.lstat()
        except OSError as error:
            raise InventoryError(f"cluster.tls.{key} must be a readable regular file: {source}") from error
        if not stat.S_ISREG(source_stat.st_mode):
            raise InventoryError(f"cluster.tls.{key} must be a non-symlink regular file: {source}")
        if key == "key":
            if source_stat.st_gid != tls_gid:
                raise InventoryError(f"cluster.tls.key must be owned by group nano-tls: {source}")
            if source_stat.st_mode & 0o007 or not source_stat.st_mode & stat.S_IRGRP:
                raise InventoryError(f"cluster.tls.key must be group-readable and inaccessible to other users: {source}")
        try:
            material[key] = source.read_bytes()
        except OSError as error:
            raise InventoryError(f"cluster.tls.{key} must be readable by the installer user: {source}") from error
    return material


def _stage_tls(
    tls_config: dict[str, Any],
    output: Path,
    published_output: Path,
) -> tuple[dict[str, str], int]:
    """Copy pre-staged TLS material into the unpublished host render tree."""
    tls_gid = _nano_tls_gid()
    material = _read_tls_inputs(tls_config, tls_gid)
    tls_output = output / "tls"
    tls_output.mkdir(parents=True, exist_ok=True)
    tls_output.chmod(0o750)
    os.chown(tls_output, -1, tls_gid)
    staged: dict[str, str] = {}
    for key, filename, mode in (
        ("cert", "server.crt", 0o644),
        ("key", "server.key", 0o640),
        ("ca", "ca.crt", 0o644),
    ):
        target = tls_output / filename
        target.write_bytes(material[key])
        target.chmod(mode)
        os.chown(target, -1, tls_gid)
        staged[key] = str(published_output / "tls" / filename)
    return staged, tls_gid


def _trusted_proxy_directives(cidrs: list[str]) -> str:
    if not cidrs:
        return ""
    lines = [f"    set_real_ip_from {cidr};" for cidr in cidrs]
    lines.extend(("    real_ip_header X-Forwarded-For;", "    real_ip_recursive on;"))
    return "\n".join(lines)


def _replace_managed_tree(staging: Path, target: Path) -> None:
    """Publish a complete renderer-owned tree, pruning files from older renders."""
    target.parent.mkdir(parents=True, exist_ok=True)
    backup = Path(tempfile.mkdtemp(prefix=f".{target.name}-old-", dir=target.parent))
    backup.rmdir()
    had_target = target.exists()
    if had_target:
        os.replace(target, backup)
    try:
        os.replace(staging, target)
    except BaseException:
        if had_target and backup.exists() and not target.exists():
            os.replace(backup, target)
        raise
    if backup.exists():
        shutil.rmtree(backup)


def _unused_sibling(target: Path, directory: bool) -> Path:
    """Reserve, then release, a unique sibling path for a transaction backup."""
    target.parent.mkdir(parents=True, exist_ok=True)
    if directory:
        candidate = Path(tempfile.mkdtemp(prefix=f".{target.name}-old-", dir=target.parent))
        candidate.rmdir()
    else:
        descriptor, raw_candidate = tempfile.mkstemp(prefix=f".{target.name}-old-", dir=target.parent)
        os.close(descriptor)
        candidate = Path(raw_candidate)
        candidate.unlink()
    return candidate


def _publish_render(
    staged_output: Path,
    output: Path,
    staged_env: Path,
    env_output: Path,
) -> None:
    """Publish the complete generated tree and role env as one rollback-safe transaction."""
    output_backup = _unused_sibling(output, directory=True)
    env_backup = _unused_sibling(env_output, directory=False)
    output_existed = os.path.lexists(output)
    env_existed = os.path.lexists(env_output)
    output_published = False
    env_published = False
    try:
        if output_existed:
            os.replace(output, output_backup)
        if env_existed:
            os.replace(env_output, env_backup)
        os.replace(staged_output, output)
        output_published = True
        os.replace(staged_env, env_output)
        env_published = True
    except BaseException:
        if env_published and os.path.lexists(env_output):
            env_output.unlink()
        if output_published and os.path.lexists(output):
            if output.is_dir() and not output.is_symlink():
                shutil.rmtree(output)
            else:
                output.unlink()
        if env_existed and os.path.lexists(env_backup):
            os.replace(env_backup, env_output)
        if output_existed and os.path.lexists(output_backup):
            os.replace(output_backup, output)
        raise
    if output_existed and os.path.lexists(output_backup):
        if output_backup.is_dir() and not output_backup.is_symlink():
            shutil.rmtree(output_backup)
        else:
            output_backup.unlink()
    if env_existed and os.path.lexists(env_backup):
        env_backup.unlink()


def _add_openssl(root: ET.Element, *, require_client_certificate: bool = False) -> None:
    openssl = _sub(root, "openSSL")
    server = _sub(openssl, "server")
    _sub(server, "certificateFile", "/etc/nano/tls/server.crt")
    _sub(server, "privateKeyFile", "/run/nano-tls/server.key")
    _sub(server, "caConfig", "/etc/nano/tls/ca.crt")
    _sub(server, "verificationMode", "strict" if require_client_certificate else "relaxed")
    client = _sub(openssl, "client")
    _sub(client, "certificateFile", "/etc/nano/tls/server.crt")
    _sub(client, "privateKeyFile", "/run/nano-tls/server.key")
    _sub(client, "caConfig", "/etc/nano/tls/ca.crt")
    _sub(client, "verificationMode", "strict")


def _render_clickhouse(
    host: dict[str, Any],
    ch_hosts: list[dict[str, Any]],
    keeper_hosts: list[dict[str, Any]],
    output: Path,
    tls: bool,
    networks: dict[str, Any] | None = None,
    tiering: dict[str, Any] | None = None,
    cluster_auth: str = CLUSTER_AUTH_PASSWORD,
    cluster_secret_fp: str = "",
) -> None:
    clickhouse_output = output / "clickhouse"
    _ensure_public_dir(clickhouse_output)
    staging = Path(tempfile.mkdtemp(prefix=".clickhouse-", dir=output))
    config_output = staging / "config.d"
    _ensure_public_dir(config_output)
    source_config = Path(__file__).resolve().parents[2] / "clickhouse" / "config.d"
    for config in source_config.glob("*.xml"):
        if config.name in PRODUCTION_CLICKHOUSE_CONFIG_EXCLUDES | LEGACY_CLICKHOUSE_CONFIG_TARGETS:
            continue
        target = config_output / config.name
        shutil.copy2(config, target)
        target.chmod(0o644)
    users_output = staging / "users.d"
    _ensure_public_dir(users_output)
    source_users = Path(__file__).resolve().parents[2] / "clickhouse" / "users.d"
    for config in source_users.glob("*.xml"):
        if config.name in LEGACY_CLICKHOUSE_USERS_TARGETS:
            continue
        target = users_output / config.name
        shutil.copy2(config, target)
        target.chmod(0o644)
    current = _mapping(host.get("clickhouse"), f"host {host['name']} clickhouse")
    root = ET.Element("clickhouse")
    _sub(root, "listen_host", host["address"], replace="replace")
    # Prevalence and enrichment dictionaries deliberately self-connect through
    # localhost so every shard reads its own source tables. Keep loopback bound
    # in addition to the advertised inventory address; otherwise lazy CACHE
    # dictionaries cannot refill after a sovereign ClickHouse restart.
    if host["address"] != "127.0.0.1":
        _sub(root, "listen_host", "127.0.0.1")
    if tls:
        _sub(root, "http_port", None, remove="remove")
        _sub(root, "tcp_port", None, remove="remove")
        _sub(root, "https_port", _host_port(host, "clickhouse_http", 8123), replace="replace")
        _sub(root, "tcp_port_secure", _host_port(host, "clickhouse_native", 9000), replace="replace")
        _add_openssl(root)
    else:
        _sub(root, "http_port", _host_port(host, "clickhouse_http", 8123), replace="replace")
        _sub(root, "tcp_port", _host_port(host, "clickhouse_native", 9000), replace="replace")
    # Nano uses the native and HTTP protocols only. The image enables MySQL and
    # PostgreSQL compatibility listeners on fixed ports, which unnecessarily
    # expand the network surface and prevent safe same-host topology tests.
    _sub(root, "mysql_port", None, remove="remove")
    _sub(root, "postgresql_port", None, remove="remove")
    if tls:
        _sub(root, "interserver_http_port", None, remove="remove")
        _sub(root, "interserver_https_host", host["address"])
        _sub(root, "interserver_https_port", _host_port(host, "clickhouse_interserver", 9009))
    else:
        _sub(root, "interserver_http_host", host["address"])
        _sub(root, "interserver_http_port", _host_port(host, "clickhouse_interserver", 9009))
    prometheus = _sub(root, "prometheus")
    _sub(prometheus, "port", _host_port(host, "clickhouse_metrics", 9363), replace="replace")

    remote = _sub(root, "remote_servers")
    cluster = _sub(remote, "default")
    # NAN-5472: the cluster secret (see CLUSTER_AUTH_*). With it, a shard runs
    # the remote part of a distributed query as the user who started it, with
    # that user's grants, row policies, profile and quota, and a user missing
    # on that shard fails with an authentication error instead of falling back
    # to the remote_servers user.
    if cluster_auth == CLUSTER_AUTH_SECRET:
        _sub(cluster, "secret", None, from_env=CLUSTER_SECRET_ENV)
    shards: dict[int, list[dict[str, Any]]] = {}
    for node in ch_hosts:
        spec = _mapping(node["clickhouse"], f"host {node['name']} clickhouse")
        shards.setdefault(spec["shard"], []).append(node)
    for shard_number in sorted(shards):
        shard = _sub(cluster, "shard")
        _sub(shard, "internal_replication", "true")
        for node in sorted(shards[shard_number], key=lambda item: item["clickhouse"]["replica"]):
            replica = _sub(shard, "replica")
            _sub(replica, "host", node["address"])
            _sub(replica, "port", _host_port(node, "clickhouse_native", 9000))
            if cluster_auth != CLUSTER_AUTH_SECRET:
                _sub(replica, "user", "nanosiem")
                _sub(replica, "password", None, from_env="CLICKHOUSE_NANOSIEM_PASSWORD")
            if tls:
                _sub(replica, "secure", "1")

    zookeeper = _sub(root, "zookeeper")
    for node in keeper_hosts:
        keeper = _mapping(node["keeper"], f"host {node['name']} keeper")
        endpoint = _sub(zookeeper, "node", None, index=str(keeper["id"]))
        _sub(endpoint, "host", node["address"])
        _sub(endpoint, "port", _host_port(node, "keeper_client", 9181))
        if tls:
            _sub(endpoint, "secure", "1")
    _sub(zookeeper, "identity", None, from_env="NANO_KEEPER_IDENTITY")
    # Keeper authentication alone does not protect znodes: ACLs are attached
    # by the client that creates them. ClickHouse 26.10's path_acls support
    # makes the coordination root and its immediate namespace authenticated at
    # creation time, using the digest identity above. The root ACL prevents an
    # unauthenticated client from enumerating or mutating the ClickHouse tree.
    path_acls = _sub(zookeeper, "path_acls")
    clickhouse_acl = _sub(path_acls, "clickhouse")
    _sub(clickhouse_acl, "path", "/clickhouse")
    _sub(clickhouse_acl, "scheme", "auth")
    _sub(clickhouse_acl, "id", "")
    _sub(clickhouse_acl, "permissions", "all")
    _sub(clickhouse_acl, "apply_to_children", "true")

    macros = _sub(root, "macros")
    _sub(macros, "shard", f"{current['shard']:02d}")
    _sub(macros, "replica", host["name"])
    # NAN-5472: how this server authenticates cluster hops, readable by peers
    # (system.macros) so an installer can refuse a mixed state.
    _sub(macros, CLUSTER_AUTH_MACRO, cluster_auth)
    if cluster_secret_fp:
        _sub(macros, CLUSTER_SECRET_FP_MACRO, cluster_secret_fp)
    # NAN-5477: this server's users admit forwarded client-data INSERTs on a
    # cluster-secret hop (zz-sovereign-networks.xml and the workload users).
    _sub(macros, INTERSERVER_INSERT_MACRO, "1")
    ddl = _sub(root, "distributed_ddl")
    _sub(ddl, "path", "/clickhouse/task_queue/ddl")
    # DDLWorker otherwise identifies the container by its bridge address and
    # internal :9000, which do not match the VM address/custom port advertised
    # in remote_servers. The explicit canonical host plus the real tcp_port
    # above make ON CLUSTER tasks claim the correct inventory endpoint.
    _sub(ddl, "host_name", host["address"])
    _write_xml(root, config_output / "zz-sovereign-cluster.xml")

    # NAN-5880: the Agent Lane gate's upstream, on every ClickHouse host: a
    # plain HTTP listener on 127.0.0.1:18444 only (host networking: only
    # processes on this host reach it; the gate runs here). Static, so it
    # never depends on whether Agent Lane is on.
    if not AGENTLANE_GATE_LISTENER_SOURCE.is_file():
        raise InventoryError(f"{AGENTLANE_GATE_LISTENER_SOURCE} is missing: the enterprise bundle is incomplete")
    shutil.copy2(AGENTLANE_GATE_LISTENER_SOURCE, config_output / AGENTLANE_GATE_LISTENER_FILE)
    (config_output / AGENTLANE_GATE_LISTENER_FILE).chmod(0o644)

    if tiering is not None:
        # NAN-5445: the inventory `tiering:` block, rendered by the shared
        # renderer over the copied inert placeholder. Each host writes under
        # its own <prefix>/<host name>/ so replicas never share object keys.
        # A policy an earlier render made active is never dropped silently:
        # ClickHouse would refuse to start while a table still uses it.
        module = tiering["module"]
        try:
            _state, tiering["sha256"] = module.render(
                tiering["values"],
                config_output / module.OUTPUT_NAME,
                previous=tiering["previous"],
                allow_disable=tiering["allow_disable"],
                secret_env=tiering["secret_env"],
                host_subpath=host["name"],
            )
        except module.TieringError as error:
            raise InventoryError(f"tiering: {error}") from None

    users = ET.Element("clickhouse")
    _sub(_sub(users, "users"), "default", None, remove="remove")
    _write_xml(users, users_output / "zz-sovereign-disable-default.xml")
    if networks is not None:
        _write_xml(networks["xml"], users_output / "zz-sovereign-networks.xml")
        # NAN-5470: the workload identities (interactive search, dictionary
        # sources), complete users with password_sha256_hex from the shared
        # .env, over their users.d placeholder. Nothing comes from the
        # container environment, so the file is safe whenever it loads.
        _write_xml(networks["workload"], users_output / WORKLOAD_USERS_XML.name)
    _replace_managed_tree(config_output, clickhouse_output / "config.d")
    _replace_managed_tree(users_output, clickhouse_output / "users.d")
    shutil.rmtree(staging, ignore_errors=True)


def _clickhouse_workload_users_xml(
    current: dict[str, Any], hosts: list[dict[str, Any]], cluster: dict[str, Any], env: dict[str, str],
) -> ET.Element:
    """NAN-5470: the rendered workload identities (see _clickhouse_networks_xml)."""
    return _clickhouse_networks_xml(current, hosts, cluster, workload_env=env)


def _clickhouse_networks_xml(
    current: dict[str, Any],
    hosts: list[dict[str, Any]],
    cluster: dict[str, Any],
    workload_env: dict[str, str] | None = None,
) -> ET.Element:
    """NAN-5367: per-user <networks> for a role-split ClickHouse host.

    Every ClickHouse user accepts connections from:
      * loopback: the dictionaries and refreshable views that source from
        ClickHouse itself connect through localhost, and so do the operator
        tools that `docker exec` into the container;
      * every inventory host's address (and client_address): the app and
        ingest hosts reach ClickHouse through their host-local
        clickhouse-proxy, NATed to the host address; the other ClickHouse
        nodes open the remote_servers / cluster() / clusterAllReplicas()
        connections from theirs; the healthcheck connects to this host's own
        address;
      * the local Docker address pools, only when this host also runs
        bridge-network services (app, ingest, postgres, monitoring), which
        reach ClickHouse on the host address from a container address. Pools
        come from `docker info` (NANO_DOCKER_ADDRESS_POOLS_JSON, set by
        install.sh), else Docker's defaults;
      * cluster.clickhouse_allowed_networks: operator-listed extras for
        unusual NAT, for every user.
    cluster.clickhouse_ingest_allowed_networks admits external direct-OCSF
    writers as nanosiem_ingest only. Any-address entries are refused.
    """
    module = _load_clickhouse_networks()

    def entries(key: str) -> list[str]:
        raw = cluster.get(key, [])
        if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
            raise InventoryError(f"cluster.{key} must be a list of IPs, CIDRs or DNS names")
        for index, item in enumerate(raw):
            try:
                module.normalize(item, f"cluster.{key}[{index}]")
            except module.NetworkError as error:
                raise InventoryError(str(error)) from error
        return list(raw)

    networks: list[str] = []
    for node in hosts:
        networks.append(node["address"])
        if node.get("client_address"):
            networks.append(node["client_address"])
    if current["_roles"] - {"clickhouse", "keeper"}:
        try:
            networks.extend(module.docker_pools(os.environ.get("NANO_DOCKER_ADDRESS_POOLS_JSON")))
        except module.NetworkError as error:
            raise InventoryError(str(error)) from error
    networks.extend(entries("clickhouse_allowed_networks"))
    if workload_env is not None:
        # NAN-5470: the workload identities get the same list as every user.
        # Without their passwords (a render without the shared .env: tests,
        # inventory checks) nothing is defined: no user is safer than a user
        # without a password. install.sh and nano upgrade require the keys.
        if not all(workload_env.get(k, "").strip() for k in ("CLICKHOUSE_SEARCH_PASSWORD", "CLICKHOUSE_DICT_PASSWORD")):
            print(
                "WARNING: CLICKHOUSE_SEARCH_PASSWORD / CLICKHOUSE_DICT_PASSWORD are not in the .env; "
                "the ClickHouse workload identities are not rendered on this host.",
                file=sys.stderr,
            )
            return ET.Element("clickhouse")
        try:
            common = [module.normalize(n) for n in (*module.LOOPBACK, *networks)]
            # nanosiem_dict runs only the dictionary SOURCE queries, which
            # ClickHouse servers issue: loopback and the ClickHouse hosts.
            ch_only: list[str] = []
            for node in hosts:
                if "clickhouse" in node.get("_roles", ()):
                    ch_only.append(node["address"])
                    if node.get("client_address"):
                        ch_only.append(node["client_address"])
            dict_networks = [module.normalize(n) for n in (*module.LOOPBACK, *ch_only)]
            return module.workload_users(
                WORKLOAD_USERS_XML, workload_env, common, per_user={"nanosiem_dict": dict_networks},
            )
        except module.NetworkError as error:
            raise InventoryError(f"workload identities: {error}") from error
    ingest = entries("clickhouse_ingest_allowed_networks")
    users = module.users_with_networks(Path(__file__).resolve().parents[2] / "clickhouse" / "users.d" / "nanosiem-users.xml")
    try:
        return module.build(
            users,
            networks,
            ingest,
            comment="Rendered by render-inventory.py from the inventory (NAN-5367). Edit "
            "cluster.clickhouse_allowed_networks / clickhouse_ingest_allowed_networks instead.",
        )
    except module.NetworkError as error:
        raise InventoryError(str(error)) from error


def _check_listen_address(host: dict[str, Any]) -> None:
    """NAN-5913: a DNS name as a ClickHouse or Keeper host's `address`.

    A name is supported (ClickHouse recommends host names for Keeper Raft
    members, so a replaced VM keeps its identity): the renderer writes it
    as-is into listen_host, the Raft member list, the <zookeeper> nodes,
    remote_servers and distributed_ddl. Both servers resolve it when they
    start, on this host. A name that this host resolves to a loopback address
    (a Debian /etc/hosts line such as `127.0.1.1 keeper-1.example.internal`)
    makes Keeper and ClickHouse listen on loopback only: peers are refused and
    Keeper never forms a quorum. Refuse that before anything starts. A name
    that does not resolve here yet only warns: the server will not start
    until it does, and renders for other hosts never run this check.
    """
    address = host["address"]
    try:
        ipaddress.ip_address(address)
        return
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(address, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        print(
            f"WARNING: host {host['name']} address {address!r} does not resolve on this host. "
            "ClickHouse and Keeper listen on it and will not start until it resolves to this host's private address.",
            file=sys.stderr,
        )
        return
    resolved = sorted({str(info[4][0]).split("%", 1)[0] for info in infos})
    loopback = [item for item in resolved if ipaddress.ip_address(item).is_loopback]
    if loopback:
        raise InventoryError(
            f"host {host['name']} address {address!r} resolves to loopback ({', '.join(loopback)}) on this host, "
            "so ClickHouse and Keeper would listen on loopback only and other hosts could not reach them. "
            "Map the name to this host's private address (check /etc/hosts) or use the IP address."
        )


def _render_keeper(
    host: dict[str, Any],
    keeper_hosts: list[dict[str, Any]],
    output: Path,
    tls: bool,
    metrics: bool = False,
) -> None:
    current = _mapping(host.get("keeper"), f"host {host['name']} keeper")
    root = ET.Element("clickhouse")
    _sub(root, "listen_host", host["address"])
    if metrics:
        # NAN-5250: Keeper's built-in Prometheus endpoint, plain HTTP on the
        # host address, scraped only by the monitoring host (host firewall).
        prometheus = _sub(root, "prometheus")
        _sub(prometheus, "endpoint", "/metrics")
        _sub(prometheus, "port", _host_port(host, "keeper_metrics", PORT_DEFAULTS["keeper_metrics"]))
        for flag in ("metrics", "asynchronous_metrics", "events", "errors", "status_info"):
            _sub(prometheus, flag, "true")
    if tls:
        # Keeper is reachable on the VM network. Require a certificate signed
        # by the private cluster CA before the ZooKeeper protocol is accepted;
        # digest ACLs then scope the authenticated ClickHouse namespace.
        _add_openssl(root, require_client_certificate=True)
    logger = _sub(root, "logger")
    _sub(logger, "level", "information")
    _sub(logger, "console", "1")
    server = _sub(root, "keeper_server")
    if tls:
        _sub(server, "tcp_port_secure", _host_port(host, "keeper_client", 9181))
    else:
        _sub(server, "tcp_port", _host_port(host, "keeper_client", 9181))
    _sub(server, "super_digest", None, from_env="NANO_KEEPER_SUPER_DIGEST")
    _sub(server, "server_id", current["id"])
    _sub(server, "log_storage_path", "/var/lib/clickhouse-keeper/coordination/log")
    _sub(server, "snapshot_storage_path", "/var/lib/clickhouse-keeper/coordination/snapshots")
    settings = _sub(server, "coordination_settings")
    _sub(settings, "operation_timeout_ms", "10000")
    _sub(settings, "session_timeout_ms", "30000")
    _sub(settings, "raft_logs_level", "information")
    # NAN-5911: async_replication (ClickHouse's recommendation for Keeper
    # 23.9+) is deliberately not written: it is already on by default in the
    # pinned Keeper (26.10, src/Coordination/CoordinationSettings.cpp), and a
    # changed keeper.xml makes `nano upgrade` recreate Keeper on every host
    # for no change in behavior. Never render it as false.
    raft = _sub(server, "raft_configuration")
    for node in keeper_hosts:
        keeper = _mapping(node["keeper"], f"host {node['name']} keeper")
        member = _sub(raft, "server")
        _sub(member, "id", keeper["id"])
        _sub(member, "hostname", node["address"])
        _sub(member, "port", _host_port(node, "keeper_raft", 9234))
        if tls:
            _sub(member, "secure", "true")
    _write_xml(root, output / "keeper" / "keeper.xml")


def _render_ingest_edge(
    current_host: dict[str, Any],
    api_address: str,
    api_port: int,
    output: Path,
    script_dir: Path,
    scheme: str,
    tls_name: str,
    trusted_proxy_cidrs: list[str],
    trusted_lb_cidr: str | None,
) -> None:
    template = (script_dir / "config" / "nginx.ingest.conf.template").read_text(encoding="utf-8")
    rendered = (
        template.replace("@@HOST_ID@@", current_host["id"])
        .replace("@@API_ADDRESS@@", api_address)
        .replace("@@API_PORT@@", str(api_port))
        .replace("@@API_SCHEME@@", scheme)
        .replace("@@TLS_SERVER_NAME@@", tls_name)
        # When an ingest load balancer is configured, only its explicit CIDR
        # may supply the client identity.  The broader trusted-proxy list still
        # applies to the app edge, but emitting both blocks here duplicates the
        # singleton real_ip_header directive and would also let direct ingest
        # clients spoof X-Forwarded-For.
        .replace(
            "@@TRUSTED_PROXY_DIRECTIVES@@",
            "" if trusted_lb_cidr else _trusted_proxy_directives(trusted_proxy_cidrs),
        )
        .replace(
            "@@TRUSTED_LB_REAL_IP@@",
            (
                f"set_real_ip_from {trusted_lb_cidr};\n"
                "    real_ip_header X-Forwarded-For;\n"
                "    real_ip_recursive off;"
            )
            if trusted_lb_cidr
            else "",
        )
        .replace(
            "@@API_TLS_DIRECTIVES@@",
            f"""proxy_ssl_server_name on;
            proxy_ssl_name {tls_name};
            proxy_ssl_trusted_certificate /etc/nano/tls/ca.crt;
            proxy_ssl_verify on;
            proxy_ssl_verify_depth 3;""" if scheme == "https" else "",
        )
    )
    target = output / "nginx" / "ingest.conf"
    _ensure_public_dir(target.parent)
    target.write_text(rendered, encoding="utf-8")
    target.chmod(0o644)


# NAN-5015: forwarded-client headers the api/search may be told to trust
# (`cluster.trusted_client_ip_headers`). The CDN ones are also the headers the
# app edge strips unless the inventory opts in.
CLIENT_IP_HEADERS = ("cf-connecting-ip", "true-client-ip", "x-forwarded-for", "x-real-ip")
CDN_EDGE_PASS = {
    "cf-connecting-ip": "proxy_set_header CF-Connecting-IP $http_cf_connecting_ip;",
    "true-client-ip": "proxy_set_header True-Client-IP $http_true_client_ip;",
}
CDN_EDGE_STRIP_ANCHOR = '        proxy_set_header True-Client-IP "";\n'
APP_EDGE_HEALTHZ_ANCHOR = '        location = /healthz { access_log off; return 200 "ok\\n"; }\n'
# NAN-5213: the load balancer's health check for an app host. It de-pools a
# host only when THAT host is broken: 200 while this host's own api and search
# processes answer their liveness endpoints (`/livez`, no dependency checks),
# 503 while the upgrade orchestrator drains the host (`/tmp/nano-drain` inside
# this nginx container). Shared dependencies (PostgreSQL, Valkey, ClickHouse)
# are deliberately not consulted: every app host shares them, so failing on
# them would de-pool every host at once (a PostgreSQL failover took the static
# UI down for 22-26 s that way). Writes wait for the dependency instead.
APP_EDGE_READYZ = """
        location = /readyz {
            access_log off;
            if (-f /tmp/nano-drain) { return 503 "draining\\n"; }
            auth_request /_nano_search_live;
            proxy_pass $nano_api/livez;
            proxy_connect_timeout 2s;
            proxy_read_timeout 5s;
        }
        location = /_nano_search_live {
            internal;
            proxy_pass $nano_search/livez;
            proxy_pass_request_body off;
            proxy_set_header Content-Length "";
            proxy_connect_timeout 2s;
            proxy_read_timeout 5s;
        }
"""


def _cdn_edge_directives(client_ip_headers: list[str]) -> str:
    """Pass directives for the CDN headers the inventory opted in to (NAN-5015).

    Rendered right after the edge's strip lines; a later `proxy_set_header`
    for the same header wins over the empty value.
    """
    return "".join(f"        {CDN_EDGE_PASS[h]}\n" for h in client_ip_headers if h in CDN_EDGE_PASS)


def _render_app_edge(
    output: Path,
    script_dir: Path,
    trusted_proxy_cidrs: list[str],
    client_ip_headers: list[str] | None = None,
    readiness: bool = False,
) -> None:
    template = (script_dir / "config" / "nginx.app.conf").read_text(encoding="utf-8")
    if readiness:
        if APP_EDGE_HEALTHZ_ANCHOR not in template:
            raise InventoryError("nginx.app.conf lost its /healthz location")
        template = template.replace(APP_EDGE_HEALTHZ_ANCHOR, APP_EDGE_HEALTHZ_ANCHOR + APP_EDGE_READYZ, 1)
    directives = _trusted_proxy_directives(trusted_proxy_cidrs)
    rendered = template.replace("http {\n", f"http {{\n{directives}\n", 1)
    passes = _cdn_edge_directives(client_ip_headers or [])
    if passes:
        if CDN_EDGE_STRIP_ANCHOR not in rendered:
            raise InventoryError("nginx.app.conf lost its CDN header strip lines")
        rendered = rendered.replace(CDN_EDGE_STRIP_ANCHOR, CDN_EDGE_STRIP_ANCHOR + passes, 1)
    target = output / "nginx" / "app.conf"
    _ensure_public_dir(target.parent)
    target.write_text(rendered, encoding="utf-8")
    target.chmod(0o644)


# NAN-5215: every cluster-internal proxy that fronts several peers is HAProxy
# with ACTIVE health checks. nginx OSS only marks a peer down after live
# requests fail against it (passive max_fails), and with no connect timeout
# a blackholed host costs each such request the 60 s default. HAProxy probes
# every peer once a second, takes a dead one out within ~2 s, and re-dispatches
# a request whose connection failed to the next healthy peer. Only connection
# failures are retried: a request that may have reached ClickHouse or Vector
# (an INSERT, a HEC batch) is never replayed, so failover cannot duplicate data.
HAPROXY_RESOLVERS = """resolvers nano_dns
    # Docker's embedded DNS for this Compose project. Inventory addresses are
    # normally IPs (no lookup); a DNS name is re-resolved at runtime so a peer
    # that comes back on a new address is picked up without a proxy restart.
    nameserver docker 127.0.0.11:53
    accepted_payload_size 8192
    resolve_retries 3
    timeout resolve 1s
    timeout retry 1s
    hold valid 10s
    # A DNS failure keeps the last good address; the health check, not the
    # resolver, decides whether that peer is usable.
    hold nx 300s
    hold refused 300s
    hold timeout 300s
    hold other 300s
    hold obsolete 300s
"""


# NAN-5250: HAProxy's built-in Prometheus exporter (backend and server states,
# sessions, errors). The container port is fixed; Compose publishes it on the
# proxy's *_metrics port only when the inventory has a monitoring host
# (otherwise on a random loopback port). Read-only; no runtime commands.
HAPROXY_METRICS_FRONTEND = f"""
frontend nano_metrics
    bind :{HAPROXY_METRICS_PORT}
    mode http
    no log
    http-request use-service prometheus-exporter if {{ path /metrics }}
    http-request return status 404
"""


def _haproxy_preamble(*, timeout_server: str, maxconn: int) -> str:
    """Shared global/defaults for the rendered HAProxy proxies (NAN-5215)."""
    return f"""global
    maxconn {maxconn}
    log stdout format raw local0 notice
    # Runtime API for operators and the HA chaos harness (show servers state).
    stats socket /tmp/haproxy.sock mode 600 level operator
    hard-stop-after 30s

defaults
    mode http
    log global
    option dontlognull
    option http-keep-alive
    http-reuse safe
    timeout connect 2s
    timeout client {timeout_server}
    timeout server {timeout_server}
    timeout http-request 30s
    timeout http-keep-alive 60s
    timeout queue 10s
    timeout check 2s
    # A failed connection is re-dispatched to another healthy peer. Nothing
    # else is retried: the request may already have been applied.
    retries 3
    option redispatch 1
    retry-on conn-failure
    # allow-dup-ip: two peers may share an address (different ports, or one
    # NAT address); HAProxy otherwise leaves the second one with "No IP".
    default-server inter 1s fastinter 500ms downinter 2s fall 2 rise 2 resolvers nano_dns resolve-prefer ipv4 resolve-opts allow-dup-ip init-addr last,libc,none

{HAPROXY_RESOLVERS}{HAPROXY_METRICS_FRONTEND}"""


def _haproxy_server(
    name: str,
    address: str,
    port: int,
    *,
    tls_name: str | None,
    ca_file: str,
    check: str = "check",
) -> str:
    """One `server` line. `check` is the parameter part: "check" plus any
    per-server timing, or anything without `check` (e.g. "backup") for an
    unchecked server, which then gets no `check-sni` either."""
    line = f"    server {name} {address}:{port}" + (f" {check}" if check else "")
    if tls_name:
        # `sni` covers proxied traffic only; health checks need `check-sni`
        # or an SNI-routed peer (an operator LB) answers with another cert.
        line += f" ssl verify required ca-file {ca_file} sni str({tls_name})"
        if "check" in check.split():
            line += f" check-sni {tls_name}"
        line += f" verifyhost {tls_name}"
    return line


def _write_haproxy(output: Path, name: str, rendered: str) -> None:
    target = output / "haproxy" / name
    _ensure_public_dir(target.parent)
    target.write_text(rendered, encoding="utf-8")
    target.chmod(0o644)


def _render_ingest_proxy(
    ingest_hosts: list[dict[str, Any]],
    ingest_endpoint: dict[str, str] | None,
    output: Path,
    endpoint_ca: str,
) -> None:
    """Render the app-side gateway for ingest writers (HAProxy, NAN-5215).

    Public/internal ingest writes use the operator's load balancer when one is
    declared. Without one, HAProxy actively health-checks every ingest host's
    readiness (`/healthz`: Vector up and its config generation fresh) and
    sends nothing to a host that fails it. HEC requests stay sticky per
    request channel (consistent hash), so an event batch and its
    acknowledgement poll reach the same Vector while that host lives.
    """
    if ingest_endpoint is None:
        servers = [
            _haproxy_server(
                f"ingest-{host['id']}", host["address"], _host_port(host, "ingest", 80),
                tls_name=None, ca_file=endpoint_ca,
            )
            for host in ingest_hosts
        ]
        host_header = ""
    else:
        servers = [
            _haproxy_server(
                "ingest-lb", ingest_endpoint["address"], 443,
                tls_name=ingest_endpoint["tls_name"], ca_file=endpoint_ca,
            )
        ]
        host_header = f"    http-request set-header Host {ingest_endpoint['tls_name']}\n"
    server_lines = "\n".join(servers)
    # Health checks bypass the frontend's Host rewrite: an operator LB that
    # routes on Host must see the ingest hostname on the probe too.
    check_host = f" ver HTTP/1.1 hdr Host {ingest_endpoint['tls_name']}" if ingest_endpoint else ""
    check = f"""    option httpchk
    http-check send meth GET uri /healthz{check_host}
    http-check expect status 200
"""
    rendered = _haproxy_preamble(timeout_server="120s", maxconn=4096) + f"""
frontend fe_ingest
    bind :8080
    # The proxy's own liveness (operators); the Compose healthcheck probes
    # /healthz end to end instead, so "healthy" still means an ingest host answers.
    http-request return status 200 content-type text/plain string "ok" if {{ path /_nano_proxy_health }}
    http-request set-header X-Real-IP %[src]
    option forwardfor
{host_header}    acl hec path_beg /services/collector
    use_backend ingest_hec if hec
    default_backend ingest_http

backend ingest_http
    balance roundrobin
{check}{server_lines}

backend ingest_hec
    # Same canonical channel as the ingest edge and the documented customer
    # LB: a non-empty header wins over ?channel=. Without either, requests
    # are spread round robin.
    http-request set-var(txn.hec_channel,ifnotempty) urlp(channel)
    http-request set-var(txn.hec_channel,ifnotempty) req.hdr(X-Splunk-Request-Channel)
    balance hash var(txn.hec_channel)
    hash-type consistent
{check}{server_lines}
"""
    _write_haproxy(output, "ingest-proxy.cfg", rendered)


def _render_app_api_proxy(
    app_hosts: list[dict[str, Any]],
    output: Path,
    tls: bool,
    tls_name: str,
) -> None:
    """Render the ingest-side gateway to every app host's private API port.

    NAN-5213: the Vector config consumer and the ingest edge's OTLP auth
    subrequest used to name the single app host. With several app hosts they
    reach this host-local HAProxy (the NAN-5215 proxy pattern): active
    `/livez` checks of every app-internal-edge (process liveness, never a
    shared dependency, so a PostgreSQL failover cannot de-pool every app host
    at once), so a lost app host leaves the pool in about 2 s instead of
    costing each request a connect timeout, and
    only failed connections are re-dispatched. Every API serves the published
    Vector generation from the PostgreSQL pointer, so any peer can answer;
    `balance source` keeps one consumer's manifest and file downloads on one
    app host while it is up.
    """
    servers = "\n".join(
        _haproxy_server(
            f"app-{host['id']}", host["address"], _host_port(host, "api_internal", 3000),
            tls_name=tls_name if tls else None, ca_file="/etc/nano/tls/ca.crt",
        )
        for host in app_hosts
    )
    rendered = _haproxy_preamble(timeout_server="120s", maxconn=1024) + f"""
frontend fe_app_api
    bind :3000
    http-request return status 200 content-type text/plain string "ok" if {{ path /_nano_proxy_health }}
    default_backend app_api

backend app_api
    balance source
    hash-type consistent
    option httpchk
    http-check send meth GET uri /livez
    http-check expect status 200
    # NAN-5269: the ingest edge's OTLP auth and ingest-admission subrequests
    # carry no body and change nothing, so they (only they) are also retried
    # on another app host when one is draining or restarting: a 502/503/504,
    # an empty reply, or no answer within 5 s. Without this an OTLP sender
    # saw a 500 or a stall while one app host was upgraded, where HEC (which
    # admits from a cached answer) saw none. Every other request keeps the
    # connection-failure-only retry of the defaults.
    acl nano_readonly_check path /api/internal/otlp-auth /api/internal/ingest-admission
    retry-on conn-failure empty-response response-timeout 502 503 504
    http-request disable-l7-retry unless nano_readonly_check
    http-request set-timeout server 5s if nano_readonly_check
{servers}
"""
    _write_haproxy(output, "app-api-proxy.cfg", rendered)


def _render_valkey_edge(output: Path) -> None:
    """Publish the shared Valkey on the PostgreSQL host's private address.

    NAN-5213: with several app hosts, every api, search and jobs process must
    see one Valkey, or a logout (JWT revocation) or a search job created
    through one app host is invisible to the others. Valkey stays on the
    host-local network; this stream edge is its only published listener and
    admits a peer only after mutual TLS with the private cluster CA, the same
    client-certificate contract as Keeper. No shared password exists to leak
    or rotate.
    """
    rendered = f"""worker_processes 1;
events {{ worker_connections 4096; }}
stream {{
    server {{
        listen 6379 ssl;
        ssl_certificate /etc/nano/tls/server.crt;
        ssl_certificate_key /etc/nano/tls/server.key;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_client_certificate /etc/nano/tls/ca.crt;
        ssl_verify_client on;
        ssl_verify_depth 3;
        # Re-resolve the Valkey container on each connection so a recreated
        # Valkey (new bridge address) never leaves the edge on a stale peer.
        resolver 127.0.0.11 valid=10s ipv6=off;
        set $nano_valkey valkey:6379;
        proxy_connect_timeout 3s;
        proxy_timeout 24h;
        proxy_pass $nano_valkey;
    }}
}}
"""
    target = output / "nginx" / "valkey-edge.conf"
    _ensure_public_dir(target.parent)
    target.write_text(rendered, encoding="utf-8")
    target.chmod(0o644)


def _render_valkey_proxy(valkey_hosts: list[dict[str, Any]], output: Path, tls_name: str) -> None:
    """Render the app host's local `dragonfly` endpoint for the shared Valkey.

    Mutual TLS to valkey-edge. The backends are every postgres-role host (one
    today); the services only ever see `dragonfly:6379` on this host.
    """
    servers = "\n".join(
        f"        server {host['address']}:{_host_port(host, 'valkey', PORT_DEFAULTS['valkey'])} max_fails=2 fail_timeout=10s;"
        for host in valkey_hosts
    )
    tls_options = f"""
        proxy_ssl on;
        proxy_ssl_certificate /etc/nano/tls/server.crt;
        proxy_ssl_certificate_key /etc/nano/tls/server.key;
        proxy_ssl_server_name on;
        proxy_ssl_name {tls_name};
        proxy_ssl_trusted_certificate /etc/nano/tls/ca.crt;
        proxy_ssl_verify on;
        proxy_ssl_verify_depth 3;
        proxy_ssl_session_reuse on;"""
    rendered = f"""worker_processes 1;
events {{ worker_connections 4096; }}
stream {{
    upstream nano_valkey {{
{servers}
    }}
    server {{
        listen 6379;
        proxy_connect_timeout 3s;
        proxy_timeout 24h;
        proxy_pass nano_valkey;{tls_options}
    }}
}}
"""
    target = output / "nginx" / "valkey-proxy.conf"
    _ensure_public_dir(target.parent)
    target.write_text(rendered, encoding="utf-8")
    target.chmod(0o644)


# NAN-5250: with a monitoring host, the app host's private API port also
# serves search's and jobs' /metrics (each still demands NANO_SERVICE_TOKEN),
# so the monitoring host scrapes api, search and jobs over the one TLS port
# the cluster already uses. Upstream names resolve per request (the server's
# Docker DNS resolver), so the edge starts even while search or jobs is still
# starting.
INTERNAL_EDGE_METRICS = """
        location = /metrics/search {
            set $nano_search_metrics nano-search:3002;
            proxy_pass http://$nano_search_metrics/metrics;
            proxy_http_version 1.1;
        }
        location = /metrics/jobs {
            set $nano_jobs_metrics nano-jobs:3003;
            proxy_pass http://$nano_jobs_metrics/metrics;
            proxy_http_version 1.1;
        }
"""


def _render_internal_edge(output: Path, tls: bool, metrics: bool = False) -> None:
    listen = "listen 3000 ssl;" if tls else "listen 3000;"
    ssl = """
        ssl_certificate /etc/nano/tls/server.crt;
        ssl_certificate_key /etc/nano/tls/server.key;
        ssl_protocols TLSv1.2 TLSv1.3;
""" if tls else ""
    rendered = f"""worker_processes auto;
events {{ worker_connections 1024; }}
http {{
    server {{
        {listen}
{ssl}
        # NAN-5279: resolve container names through Docker's embedded DNS at
        # request time (re-checked every 10 s). A literal `proxy_pass
        # http://nano-api:3000` is resolved once when nginx starts: after a
        # host reboot or a recreated nano-api the edge kept proxying to the
        # API's OLD bridge address (then owned by nano-jobs), every /livez
        # through it was a 502, and the ingest hosts' app-api-proxy marked
        # this app host DOWN. A variable upstream is looked up per request, so
        # the edge follows the container's current address and starts even
        # while nano-api is not up yet.
        resolver 127.0.0.11 valid=10s ipv6=off;
        set $nano_api_upstream nano-api:3000;
{INTERNAL_EDGE_METRICS if metrics else ""}
        location / {{
            # No URI part: the client's request URI is passed unchanged, as
            # with the literal form.
            proxy_pass http://$nano_api_upstream;
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            # NAN-5151: nano-api trusts this hop, so the client-IP headers it
            # sees must come from the real peer, never from the sender. Same
            # overwrite-and-strip set as the app edge (nginx.app.conf); no CDN
            # fronts this cluster-internal port, so there is no opt-in here.
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header CF-Connecting-IP "";
            proxy_set_header True-Client-IP "";
            proxy_set_header X-Forwarded-Proto $scheme;
        }}
    }}
}}
"""
    target = output / "nginx" / "internal.conf"
    _ensure_public_dir(target.parent)
    target.write_text(rendered, encoding="utf-8")
    target.chmod(0o644)


# NAN-5519: ClickHouse proxy health checks. Three consecutive failures
# (`fall 3`) every 3 s, 1 s apart once one fails, before a server is marked
# DOWN; two passes to come back. A check's connect + TLS handshake is bounded
# by min(`timeout connect` 2 s, `inter`): 2 s now, 1 s before (the observed
# "Layer6 timeout, check duration: 1000ms"). `timeout check` then gives a
# busy server 5 s to answer /ping. `fall 3` and the single-server backup twin
# carry the rest; real traffic keeps the 2 s connect timeout.
CLICKHOUSE_PROXY_CHECK = "check inter 3s fastinter 1s downinter 3s fall 3 rise 2"
CLICKHOUSE_PROXY_CHECK_TIMEOUT = "5s"
# Suffix of the unchecked `backup` twin a single-server backend carries.
CLICKHOUSE_PROXY_FALLBACK_SUFFIX = "-unchecked"


def _render_clickhouse_proxy(ch_hosts: list[dict[str, Any]], output: Path, tls: bool, tls_name: str) -> list[int]:
    """Render the host-local ClickHouse gateway (HAProxy, NAN-5215).

    :8123 spans every replica of every shard (queries go through Distributed
    tables, so any healthy server can coordinate them). 18100+N spans only
    shard N's replicas: Vector's shard-local writes and jobs' node-local
    SYSTEM commands land on a surviving replica of the same shard, which then
    replicates through Keeper. ClickHouse's unauthenticated /ping is the
    active check (NAN-5519 timing: CLICKHOUSE_PROXY_CHECK), so a dead or
    restarting replica is out within ~5 s, while one slow answer from a busy
    one is not. A backend with a single server also carries an unchecked
    `backup` twin of it, so it never answers 503 on a check flap alone.
    """
    shards = sorted({host["clickhouse"]["shard"] for host in ch_hosts})
    ca_file = "/etc/nano/tls/ca.crt"
    # NAN-5519: the shared preamble's 1 s / fall 2 marked a busy ClickHouse
    # (first-boot migrations, dictionary loads) DOWN after one slow TLS
    # handshake, and a backend whose only server is DOWN answers 503 to
    # every request. A dead replica (connection refused) still fails three
    # checks within ~5 s and leaves a multi-server backend; requests in
    # flight are re-dispatched (`retry-on conn-failure`) meanwhile.
    #
    # NAN-5909: /ping, not /replicas_status, on every backend. Replica lag is
    # handled inside ClickHouse: reads go through Distributed tables, and the
    # default / search / realtime / analytics / rawsql profiles (and Agent
    # Lane's) set max_replica_delay_for_distributed_queries = 30, so the
    # coordinator skips a replica more than 30 s behind (its local one too),
    # per shard and per query, and still answers from the freshest one when
    # all are behind. /replicas_status (ClickHouse 26.10
    # ReplicasStatusHandler) cannot express that cap: it takes no delay
    # parameter, skips read-only tables, and returns 503 for the whole node
    # once any replicated table is min_relative_delay_to_close (300 s) behind
    # the freshest replica of that table (min_absolute_delay_to_close is 0,
    # off). Lowering those to 30 s to make it meaningful would mark every
    # server of clickhouse_all DOWN whenever different tables lag on
    # different replicas, taking the app's and jobs' reads and writes on
    # :8123 with it (a multi-server backend has no unchecked twin). The
    # shard backends (18100+N, Vector's writes) would keep /ping either way.
    check = f"""    option httpchk
    http-check send meth GET uri /ping
    http-check expect status 200
    timeout check {CLICKHOUSE_PROXY_CHECK_TIMEOUT}
"""

    def servers(hosts: list[dict[str, Any]]) -> str:
        ordered = sorted(hosts, key=lambda item: (item["clickhouse"]["shard"], item["clickhouse"]["replica"]))
        lines = []
        for host in ordered:
            name = f"ch-s{host['clickhouse']['shard']}-r{host['clickhouse']['replica']}"
            address = host["address"]
            port = _host_port(host, "clickhouse_http", 8123)
            server_tls = tls_name if tls else None
            lines.append(
                _haproxy_server(name, address, port, tls_name=server_tls, ca_file=ca_file, check=CLICKHOUSE_PROXY_CHECK)
            )
            if len(ordered) == 1:
                # Nothing to fail over to: an unchecked backup of the same
                # node takes the traffic whenever the checked server is DOWN,
                # so a check flap never turns into proxy 503s. A really dead
                # node still fails, with its own connection error (502/503
                # after the connection retries), and the checked server keeps
                # reporting DOWN to monitoring and nano-cluster-health.
                lines.append(
                    _haproxy_server(
                        f"{name}{CLICKHOUSE_PROXY_FALLBACK_SUFFIX}",
                        address,
                        port,
                        tls_name=server_tls,
                        ca_file=ca_file,
                        check="backup",
                    )
                )
        return "\n".join(lines)

    # Long analyst searches stream nothing until they finish; the app edge
    # allows 300 s, so the hop below it must not cut them first.
    parts = [_haproxy_preamble(timeout_server="330s", maxconn=8192)]
    parts.append(f"""
frontend fe_clickhouse_all
    bind :8123
    default_backend clickhouse_all

backend clickhouse_all
    balance leastconn
{check}{servers(ch_hosts)}
""")
    for shard in shards:
        parts.append(f"""
frontend fe_clickhouse_shard_{shard}
    bind :{18100 + shard}
    default_backend clickhouse_shard_{shard}

backend clickhouse_shard_{shard}
    balance leastconn
{check}{servers([host for host in ch_hosts if host["clickhouse"]["shard"] == shard])}
""")
    # 18200+i pins exactly one replica (sorted by shard, replica) for the
    # node-local commands that must reach every replica, e.g. SYSTEM REFRESH
    # VIEW of a view whose target is a per-node table. No failover here: a
    # caller skips an unreachable replica and that replica refreshes itself.
    # (The unchecked backup twin is the same node: it only stops a check
    # flap from refusing requests the node would answer.)
    for index, host in enumerate(_replica_order(ch_hosts)):
        parts.append(f"""
frontend fe_clickhouse_replica_{index}
    bind :{18200 + index}
    default_backend clickhouse_replica_{index}

backend clickhouse_replica_{index}
{check}{servers([host])}
""")
    _write_haproxy(output, "clickhouse-proxy.cfg", "".join(parts))
    return shards


MONITORING_TLS_DIR = "/etc/nano/tls"
MONITORING_TOKEN_FILE = "/run/nano-monitoring/service-token"


def _render_monitoring(
    hosts: list[dict[str, Any]],
    by_role: dict[str, list[dict[str, Any]]],
    ha_plan: Any,
    cluster_name: str,
    output: Path,
    tls: bool,
    tls_name: str,
) -> None:
    """NAN-5250: the monitoring host's Prometheus configuration.

    One Prometheus scrapes every host over the private network. Every target
    carries `host` (inventory name) and `nano_role` labels (not `role`: exporters such as redis_exporter emit their own `role`), and every job name is
    the same on Compose and Helm (nano-api, nano-search, nano-jobs,
    nano-vector, clickhouse, keeper, node, haproxy, patroni, etcd, valkey,
    valkey-sentinel), so the shipped dashboards and alert rules work on both.

    * api, search and jobs: the app host's private API port (app-internal-edge,
      TLS with the cluster CA), bearer NANO_SERVICE_TOKEN from a tmpfs file
      the Prometheus entrypoint writes.
    * Vector, ClickHouse, Keeper, node-exporter, HAProxy: plain HTTP exporter
      ports opened by the host firewall to the monitoring host only.
    * Patroni and etcd (PostgreSQL HA): their own TLS listeners; etcd also
      wants the cluster client certificate.
    * Valkey and Sentinel (shared Valkey HA): redis_exporter beside
      Prometheus connects to each member with the cluster client certificate.
    JSON is valid YAML; Prometheus reads it unchanged.
    """

    def target(host: dict[str, Any], key: str, role: str, **labels: str) -> dict[str, Any]:
        address = f"{host['address']}:{_host_port(host, key, PORT_DEFAULTS[key])}"
        return {"targets": [address], "labels": {"host": host["name"], "nano_role": role, **labels}}

    scheme = "https" if tls else "http"
    private_tls: dict[str, Any] = (
        {"ca_file": f"{MONITORING_TLS_DIR}/ca.crt", "server_name": tls_name} if tls else {}
    )
    service_auth = {"type": "Bearer", "credentials_file": MONITORING_TOKEN_FILE}
    app_hosts = by_role["app"]
    jobs: list[dict[str, Any]] = [
        {"job_name": "prometheus", "static_configs": [{"targets": ["localhost:9090"]}]},
        {"job_name": "alertmanager", "static_configs": [{
            "targets": ["alertmanager:9093"],
            "labels": {"host": by_role["monitoring"][0]["name"], "nano_role": "monitoring"},
        }]},
    ]
    for job, path in (("nano-api", "/metrics"), ("nano-search", "/metrics/search"), ("nano-jobs", "/metrics/jobs")):
        config: dict[str, Any] = {
            "job_name": job,
            "scheme": scheme,
            "metrics_path": path,
            "authorization": service_auth,
            "static_configs": [target(host, "api_internal", "app") for host in app_hosts],
        }
        if private_tls:
            config["tls_config"] = private_tls
        jobs.append(config)
    jobs.append({
        "job_name": "nano-vector",
        "static_configs": [target(host, "vector_metrics", "ingest") for host in by_role["ingest"]],
    })
    jobs.append({
        "job_name": "clickhouse",
        "scrape_timeout": "10s",
        "static_configs": [
            target(
                host, "clickhouse_metrics", "clickhouse",
                shard=str(host["clickhouse"]["shard"]), replica=str(host["clickhouse"]["replica"]),
            )
            for host in _replica_order(by_role["clickhouse"])
        ],
    })
    jobs.append({
        "job_name": "keeper",
        "static_configs": [
            target(host, "keeper_metrics", "keeper")
            for host in sorted(by_role["keeper"], key=lambda item: item["keeper"]["id"])
        ],
    })
    jobs.append({
        "job_name": "node",
        "static_configs": [
            target(host, "node_exporter", ",".join(sorted(host["_roles"]))) for host in hosts
        ],
    })
    multi_app = len(app_hosts) > 1
    valkey_ha = ha_plan is not None and ha_plan.valkey_ha
    proxies: list[dict[str, Any]] = []
    for host in hosts:
        roles = host["_roles"]
        names: list[tuple[str, str]] = []
        if roles & {"app", "ingest"}:
            names.append(("clickhouse-proxy", "clickhouse_proxy_metrics"))
        if "app" in roles:
            names.append(("ingest-proxy", "ingest_proxy_metrics"))
            if ha_plan is not None:
                names.append(("postgres-router", "postgres_router_metrics"))
            if valkey_ha:
                names.append(("valkey-router", "valkey_router_metrics"))
        if "ingest" in roles and multi_app:
            names.append(("app-api-proxy", "app_api_proxy_metrics"))
        role = ",".join(sorted(roles & {"app", "ingest"}))
        proxies.extend(target(host, key, role, router=proxy) for proxy, key in names)
    jobs.append({"job_name": "haproxy", "static_configs": proxies})
    if ha_plan is not None:
        member_tls = {"ca_file": f"{MONITORING_TLS_DIR}/ca.crt"}
        jobs.append({
            "job_name": "patroni",
            "scheme": "https",
            "tls_config": member_tls,
            "static_configs": [target(host, "patroni_api", "postgres") for host in ha_plan.postgres_hosts],
        })
        jobs.append({
            "job_name": "etcd",
            "scheme": "https",
            "tls_config": {
                **member_tls,
                "cert_file": f"{MONITORING_TLS_DIR}/server.crt",
                "key_file": f"{MONITORING_TLS_DIR}/server.key",
            },
            "static_configs": [
                target(host, "etcd_client", ",".join(sorted(host["_roles"]))) for host in ha_plan.dcs_hosts
            ],
        })
    if valkey_ha:
        # redis_exporter's multi-target endpoint: the target is the member,
        # the scrape goes to the exporter beside Prometheus.
        for job, key, members in (
            ("valkey", "valkey", ha_plan.postgres_hosts),
            ("valkey-sentinel", "sentinel", ha_plan.dcs_hosts),
        ):
            jobs.append({
                "job_name": job,
                "metrics_path": "/scrape",
                "static_configs": [
                    {
                        "targets": [f"rediss://{host['address']}:{_host_port(host, key, PORT_DEFAULTS[key])}"],
                        "labels": {"host": host["name"], "nano_role": ",".join(sorted(host["_roles"]))},
                    }
                    for host in members
                ],
                "relabel_configs": [
                    {"source_labels": ["__address__"], "target_label": "__param_target"},
                    {"source_labels": ["__param_target"], "target_label": "instance"},
                    {"target_label": "__address__", "replacement": "redis-exporter:9121"},
                ],
            })
    config = {
        "global": {
            "scrape_interval": "15s",
            "scrape_timeout": "10s",
            "evaluation_interval": "15s",
            "external_labels": {"cluster": cluster_name},
        },
        "rule_files": ["/etc/prometheus/rules/*.yml"],
        "alerting": {"alertmanagers": [{"static_configs": [{"targets": ["alertmanager:9093"]}]}]},
        "scrape_configs": jobs,
    }
    target_path = output / "monitoring" / "prometheus.yml"
    _ensure_public_dir(target_path.parent)
    target_path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    target_path.chmod(0o644)


def _replica_order(ch_hosts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(ch_hosts, key=lambda item: (item["clickhouse"]["shard"], item["clickhouse"]["replica"]))


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return False
    return True


def _resolve_internal_names(names: list[str]) -> list[str]:
    """NAN-5913: every address each DNS name resolves to on this host, as a
    single-address network. A name that does not resolve here is refused: the
    Agent Lane gate must never treat a cluster host as an outside agent."""
    found: list[str] = []
    for name in dict.fromkeys(item for item in names if item):
        try:
            infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
        except (OSError, UnicodeError) as error:
            raise InventoryError(
                f"cluster host name {name!r} does not resolve on this host, so the Agent Lane gate cannot "
                "keep it out of agent networks. Fix DNS (or /etc/hosts) for it, or use its IP address in the inventory."
            ) from error
        for info in infos:
            address = ipaddress.ip_address(str(info[4][0]).split("%", 1)[0])
            entry = f"{address}/{address.max_prefixlen}"
            if entry not in found:
                found.append(entry)
    return found


def _agentlane_internal_cidrs(
    agentlane: Any, current: dict[str, Any], hosts: list[dict[str, Any]], cluster: dict[str, Any],
) -> str:
    """NAN-5880 (D1): networks this host's gate never admits and the API never
    accepts as an allowed network: every inventory address, the NAN-5367
    networks this host's ClickHouse users accept (cluster extras included),
    the local Docker address pools, and this host's own addresses
    (NANO_AGENTLANE_HOST_ADDRESSES, set by install.sh from `ip -o addr`)."""
    module = _load_clickhouse_networks()
    try:
        pools = module.docker_pools(os.environ.get("NANO_DOCKER_ADDRESS_POOLS_JSON"))
    except module.NetworkError as error:
        raise InventoryError(str(error)) from error
    addresses = []
    for node in hosts:
        for key in ("address", "client_address"):
            if node.get(key):
                addresses.append(str(node[key]))
    locked = agentlane.networks_xml_entries(_clickhouse_networks_xml(current, hosts, cluster))
    # NAN-5913: internal_cidrs keeps IPs and CIDRs only, so an inventory host
    # named by DNS must be resolved here, or it silently stops being internal:
    # the API would accept an allow-list covering it and the gate would admit
    # it. (DNS names among the operator's extra ClickHouse networks, such as
    # external ingest writers, are not cluster hosts and stay skipped, as
    # before.)
    resolved = _resolve_internal_names([item for item in addresses if not _is_ip_literal(item)])
    own = [item for item in re.split(r"[\s,]+", os.environ.get("NANO_AGENTLANE_HOST_ADDRESSES", "")) if item]
    try:
        merged = agentlane.internal_cidrs(addresses, locked, resolved, pools, own)
    except agentlane.AgentLaneError as error:
        raise InventoryError(str(error)) from error
    if not merged:
        raise InventoryError("no internal networks for the Agent Lane gate (no inventory addresses or Docker pools)")
    return ",".join(merged)


def _agentlane_values(
    agentlane: Any,
    settings: dict[str, Any],
    current: dict[str, Any],
    hosts: list[dict[str, Any]],
    cluster: dict[str, Any],
    app_hosts: list[dict[str, Any]],
    allow_plaintext: bool,
    tls_name: str,
) -> dict[str, str]:
    """NAN-5880: the Agent Lane values of this host's .nano-role.env.

    App hosts (nano-api, nano-jobs): the published port, the internal
    networks and the import-only values from an older inventory block.
    ClickHouse hosts: whether the gate runs here, where it listens and how it
    reaches nano-api, plus the imported-certificate copier while the old
    host setup is still on this host. Nothing here turns Agent Lane on.

    How the gate reaches nano-api (review P1-1, P2-4): EVERY app host's
    private API endpoint, in inventory order, as one comma-separated
    NANO_AGENTLANE_GATE_API_URL; the gate fails over in order, so one app
    host down for maintenance or a rolling upgrade does not expire the gate's
    lease. With the cluster's private TLS the URLs are https and the gate
    trusts only the cluster CA and verifies the one cluster-wide
    `cluster.tls.server_name` (every host's private certificate carries it;
    app-api-proxy verifies app hosts the same way). With
    `allow_plaintext_private_network: true` the URLs are http and the CA file
    and server name are EMPTY: the gate refuses TLS settings on an http URL,
    so a CA path there would keep it closed forever.
    """
    values: dict[str, str] = {"NANO_AGENTLANE_PORT": str(settings["port"])}
    internal = ""
    if current["_roles"] & {"app", "clickhouse"}:
        internal = _agentlane_internal_cidrs(agentlane, current, hosts, cluster)
        values["NANO_AGENTLANE_INTERNAL_CIDRS"] = internal
    imported = settings["imported"]
    if "app" in current["_roles"]:
        # Import-only (the one-time copy into Settings after an upgrade), to
        # nano-api and nano-jobs through the one x-agentlane-env anchor.
        values["NANO_AGENTLANE_RENDERED_LISTENER"] = imported.get("listener", "off")
        values["NANO_AGENTLANE_RENDERED_PUBLIC_URL"] = imported.get("public_url", "")
        values["NANO_AGENTLANE_RENDERED_ALLOW_CIDRS"] = imported.get("allow_cidrs", "")
        values["NANO_AGENTLANE_IMPORT_CERT"] = imported.get("certificate", "")
        # The old listener needed the root firewall on its hosts.
        values["NANO_AGENTLANE_HOST_FIREWALL"] = "applied" if imported.get("listener") == "on" else ""
    if "clickhouse" in current["_roles"]:
        gate = current["name"] in settings["hosts"]
        values["NANO_AGENTLANE_GATE_REPLICAS"] = "1" if gate else "0"
        values["NANO_AGENTLANE_GATE_LISTEN"] = f"{settings['bind_address']}:{settings['port']}"
        values["NANO_AGENTLANE_GATE_NODE"] = current["name"]
        if not app_hosts:
            raise InventoryError("the Agent Lane gate needs at least one app host to reach nano-api")
        scheme = "http" if allow_plaintext else "https"
        values["NANO_AGENTLANE_GATE_API_URL"] = ",".join(
            f"{scheme}://{host['address']}:{_host_port(host, 'api_internal', 3000)}" for host in app_hosts
        )
        values["NANO_AGENTLANE_GATE_API_CA_FILE"] = "" if allow_plaintext else AGENTLANE_GATE_API_CA_FILE
        values["NANO_AGENTLANE_GATE_API_SERVER_NAME"] = "" if allow_plaintext else tls_name
        old = agentlane.old_host_setup()
        values["NANO_AGENTLANE_IMPORTED_TLS_REPLICAS"] = "1" if gate and old["certificate"] else "0"
    return values


def _agentlane_node_urls(ch_hosts: list[dict[str, Any]]) -> str:
    """NAN-5451: `NANO_AGENTLANE_NODE_URLS` for the app host's Agent Lane control plane.

    The control plane reads and kills on EVERY ClickHouse node directly, as
    the admin identity (nanosiem-enterprise agentlane/nodes.rs). It keys
    nodes by `system.clusters.host_name`, which is the inventory `address`
    rendered into remote_servers. Without an entry it swaps that host into
    CLICKHOUSE_URL (`http://clickhouse-proxy:8123`), giving
    `http://<address>:8123`: plain HTTP to a port that speaks TLS only on a
    private-TLS role split, so enabling Agent Lane and minting tokens failed.

    Each node goes through its pinned clickhouse-proxy listener instead
    (18200+i, the same `_replica_order` index as
    VECTOR_CLICKHOUSE_REPLICA_ENDPOINTS). The proxy owns the private hop: TLS
    with the private CA and server name when TLS is on, plain HTTP when
    `allow_plaintext_private_network` is set. So the app needs no CA and the
    URL is the same in both modes. The inventory owns this value: a `.env`
    NANO_AGENTLANE_NODE_URLS (the pre-fix single-node workaround) is
    superseded, because the role env wins over `.env` in Compose.
    """
    return ",".join(
        f"{host['address']}=http://clickhouse-proxy:{18200 + index}"
        for index, host in enumerate(_replica_order(ch_hosts))
    )


def _env_quote(value: Any) -> str:
    return json.dumps(str(value), ensure_ascii=True)


def _write_env(path: Path, values: dict[str, Any]) -> None:
    path.write_text("".join(f"{key}={_env_quote(value)}\n" for key, value in values.items()), encoding="utf-8")
    path.chmod(0o600)


def _dotenv_values(path: Path | None) -> dict[str, str]:
    """Read KEY=VALUE lines from the operator .env; the last assignment wins,
    as it does for Compose (install.sh appends overrides)."""
    if path is None or not path.is_file():
        return {}
    result: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        key = key.strip()
        if key.startswith("export "):
            key = key[len("export "):].strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        result[key] = value
    return result


def _license_deployment_id(deployment_id: str, override_env: Path | None) -> str:
    """Deployment id nano-api and nano-jobs use for the online license check-in.

    NAN-5120: the role env pins NANO_DEPLOYMENT_ID to cluster.deployment_id for
    volume and project identity, and the role env wins over .env in Compose
    interpolation. An install enrolled at app.nano.rs carries its issued
    NANO_DEPLOYMENT_ID in the shared .env together with LICENSE_URL and
    LICENSE_TOKEN; that issued id is the only one the license server matches,
    so it is carried through under a separate key. Without an online tuple the
    inventory id stays the container identity, as before.
    """
    env = _dotenv_values(override_env)
    online = any(
        env.get(key, "").strip()
        for key in ("LICENSE_URL", "LICENSE_TOKEN", "DEPLOYMENT_TOKEN")
    )
    issued = env.get("NANO_DEPLOYMENT_ID", "").strip()
    if not online or not issued:
        return deployment_id
    if not LICENSE_DEPLOYMENT_ID_RE.fullmatch(issued):
        raise InventoryError(
            "NANO_DEPLOYMENT_ID in .env must be the deployment id issued by app.nano.rs "
            "(letters, digits, '.', '_', ':' or '-', at most 128 characters)"
        )
    if issued != deployment_id:
        print(
            f"License check-in uses the app.nano.rs deployment id {issued} from .env; "
            f"cluster.deployment_id {deployment_id} remains the volume and project identity.",
            file=sys.stderr,
        )
    return issued


def _render_host(
    inventory_path: Path,
    role_text: str,
    output: Path,
    env_output: Path,
    host_name: str | None,
    override_env: Path | None,
    *,
    identity_only: bool = False,
    check_cluster_auth: bool = False,
    published_output: Path | None = None,
) -> dict[str, Any]:
    inventory = _mapping(_parse_yaml_subset(inventory_path.read_text(encoding="utf-8")), "inventory")
    if inventory.get("version") != 1:
        raise InventoryError("inventory version must be 1")
    cluster = _mapping(inventory.get("cluster"), "cluster")
    cluster_name = _project_name(cluster.get("name", "nano"), "cluster.name")
    deployment_id = _project_name(cluster.get("deployment_id"), "cluster.deployment_id")
    allow_plaintext = cluster.get("allow_plaintext_private_network", False)
    if not isinstance(allow_plaintext, bool):
        raise InventoryError("cluster.allow_plaintext_private_network must be true or false")
    tls_config: dict[str, Any] = {}
    if allow_plaintext:
        print(
            "WARNING: allow_plaintext_private_network=true disables TLS for private cluster traffic; credentials and events cross the inventory network in plaintext.",
            file=sys.stderr,
        )
        tls_name = ""
    else:
        tls_config = _mapping(cluster.get("tls"), "cluster.tls (required unless allow_plaintext_private_network is true)")
        tls_config["cert"] = _absolute_path(tls_config.get("cert"), "cluster.tls.cert")
        tls_config["key"] = _absolute_path(tls_config.get("key"), "cluster.tls.key")
        tls_config["ca"] = _absolute_path(tls_config.get("ca"), "cluster.tls.ca")
        tls_name = _name(tls_config.get("server_name"), "cluster.tls.server_name")
    load_balancer = _mapping(inventory.get("load_balancer", {}), "load_balancer")
    unknown_load_balancer = set(load_balancer) - {"ingest_endpoint"}
    if unknown_load_balancer:
        raise InventoryError(
            f"load_balancer has unsupported key(s): {', '.join(sorted(unknown_load_balancer))}"
        )
    ingest_endpoint: dict[str, str] | None = None
    if "ingest_endpoint" in load_balancer:
        raw_ingest_endpoint = _mapping(
            load_balancer["ingest_endpoint"], "load_balancer.ingest_endpoint"
        )
        unknown_ingest_endpoint = set(raw_ingest_endpoint) - {"address", "tls_name", "trusted_cidr"}
        if unknown_ingest_endpoint:
            raise InventoryError(
                "load_balancer.ingest_endpoint has unsupported key(s): "
                + ", ".join(sorted(unknown_ingest_endpoint))
            )
        ingest_endpoint = {
            "address": _private_address(
                raw_ingest_endpoint.get("address"),
                "load_balancer.ingest_endpoint.address",
            ),
            "tls_name": _name(
                raw_ingest_endpoint.get("tls_name"),
                "load_balancer.ingest_endpoint.tls_name",
            ),
            "trusted_cidr": _private_cidr(
                raw_ingest_endpoint.get("trusted_cidr"),
                "load_balancer.ingest_endpoint.trusted_cidr",
            ),
        }
    app_hostname = _name(cluster.get("app_hostname"), "cluster.app_hostname")
    ingest_hostname = _name(cluster.get("ingest_hostname"), "cluster.ingest_hostname")
    if app_hostname == ingest_hostname:
        raise InventoryError("cluster.app_hostname and cluster.ingest_hostname must be different")
    raw_trusted_proxy_cidrs = cluster.get("trusted_proxy_cidrs", [])
    if not isinstance(raw_trusted_proxy_cidrs, list) or not all(
        isinstance(cidr, str) for cidr in raw_trusted_proxy_cidrs
    ):
        raise InventoryError("cluster.trusted_proxy_cidrs must be a list of IPv4/IPv6 CIDRs")
    trusted_proxy_cidrs: list[str] = []
    for index, raw_cidr in enumerate(raw_trusted_proxy_cidrs):
        try:
            network = ipaddress.ip_network(raw_cidr, strict=True)
        except ValueError as error:
            raise InventoryError(
                f"cluster.trusted_proxy_cidrs[{index}] is not a canonical CIDR: {raw_cidr!r}"
            ) from error
        trusted_proxy_cidrs.append(str(network))
    # NAN-5015: opt-in CDN client-IP headers. Default: X-Forwarded-For only.
    raw_client_ip_headers = cluster.get("trusted_client_ip_headers", [])
    if not isinstance(raw_client_ip_headers, list) or not all(
        isinstance(h, str) and h.strip().lower() in CLIENT_IP_HEADERS for h in raw_client_ip_headers
    ):
        raise InventoryError(
            "cluster.trusted_client_ip_headers must be a list drawn from "
            + ", ".join(CLIENT_IP_HEADERS)
        )
    client_ip_headers = [h.strip().lower() for h in raw_client_ip_headers]

    raw_hosts = inventory.get("hosts")
    if not isinstance(raw_hosts, list) or not raw_hosts:
        raise InventoryError("hosts must be a non-empty list")
    # NAN-5250: exporters publish their ports only when a monitoring host exists.
    monitoring_enabled = any(
        isinstance(raw, dict) and isinstance(raw.get("roles"), list) and "monitoring" in raw["roles"]
        for raw in raw_hosts
    )
    hosts: list[dict[str, Any]] = []
    names: set[str] = set()
    host_ids: set[str] = set()
    for raw_host in raw_hosts:
        host = _mapping(raw_host, "each hosts item")
        name = _project_name(host.get("name"), "host.name")
        if name in names:
            raise InventoryError(f"duplicate host name {name}")
        names.add(name)
        host_id = _project_name(host.get("id"), f"host {name} id")
        if host_id in host_ids:
            raise InventoryError(f"duplicate host id {host_id}")
        host_ids.add(host_id)
        host["id"] = host_id
        host["name"] = name
        host["address"] = _private_address(host.get("address"), f"host {name} address")
        if "client_address" in host:
            host["client_address"] = _name(host["client_address"], f"host {name} client_address")
        host["_roles"] = _host_roles(host)
        ports = _mapping(host.get("ports", {}), f"host {name} ports")
        unknown_ports = set(ports) - set(PORT_DEFAULTS)
        if unknown_ports:
            raise InventoryError(
                f"host {name} has unsupported port key(s): {', '.join(sorted(unknown_ports))}"
            )
        for key, value in ports.items():
            _positive_int(value, f"host {name} ports.{key}")
        for topology_role in ("clickhouse", "keeper"):
            if topology_role in host and topology_role not in host["_roles"]:
                raise InventoryError(
                    f"host {name} has {topology_role} settings but is not assigned the {topology_role} role"
                )
        claimed_ports: dict[int, str] = {}
        for role in sorted(host["_roles"]):
            keys = ROLE_PORTS[role] + (METRICS_ROLE_PORTS[role] if monitoring_enabled else ())
            for key in keys:
                port = _host_port(host, key, PORT_DEFAULTS[key])
                if claimed_ports.get(port) == key:
                    continue
                if port in claimed_ports:
                    raise InventoryError(
                        f"host {name} roles use port {port} for both {claimed_ports[port]} and {key}; override one in ports"
                    )
                claimed_ports[port] = key
        bind_address = host.get("bind_address", "0.0.0.0")
        if not isinstance(bind_address, str) or not re.fullmatch(r"[A-Za-z0-9.:-]+", bind_address):
            raise InventoryError(f"host {name} bind_address is invalid")
        host["bind_address"] = bind_address
        host["_resources"] = _host_resources(host)
        hosts.append(host)

    by_role = {role: [host for host in hosts if role in host["_roles"]] for role in ROLES}
    # NAN-5880: the Agent Lane gate (enterprise) runs on every ClickHouse host
    # (`agentlane: false` opts one out), closed until Agent Lane is turned on in
    # Settings > Agent Lane. The inventory block only places it and carries
    # import-only values; it never enters the durable topology identity.
    agentlane = _load_agentlane()
    try:
        agentlane_settings = agentlane.inventory_settings(inventory.get("agentlane"), hosts)
    except agentlane.AgentLaneError as error:
        raise InventoryError(str(error)) from error
    for host in hosts:
        if "clickhouse" not in host["_roles"]:
            continue
        checks = [(agentlane.GATE_UPSTREAM_PORT, "the Agent Lane gate upstream (127.0.0.1:18444)")]
        if host["name"] in agentlane_settings["hosts"]:
            checks.append((agentlane_settings["port"], "agentlane.port"))
        for role in sorted(host["_roles"]):
            for key in ROLE_PORTS[role] + (METRICS_ROLE_PORTS[role] if monitoring_enabled else ()):
                for port, label in checks:
                    if _host_port(host, key, PORT_DEFAULTS[key]) == port:
                        raise InventoryError(
                            f"host {host['name']} uses port {port} for both {key} and {label}; change one"
                        )
    if not by_role["postgres"]:
        raise InventoryError("inventory must contain at least one postgres host")
    # NAN-5213: app hosts are stateless (shared state lives in PostgreSQL,
    # ClickHouse and the one Valkey beside PostgreSQL; nano-jobs elects one
    # leader through a PostgreSQL lease), so any number may sit behind a load
    # balancer. Two or more is the highly available shape.
    if not by_role["app"]:
        raise InventoryError("inventory must contain at least one app host")
    multi_app = len(by_role["app"]) > 1
    if multi_app and allow_plaintext:
        raise InventoryError(
            "more than one app host requires private TLS: the shared Valkey on the postgres host "
            "admits app hosts only by cluster client certificate"
        )
    if multi_app:
        for valkey_host in by_role["postgres"]:
            valkey_port = _host_port(valkey_host, "valkey", PORT_DEFAULTS["valkey"])
            for role in valkey_host["_roles"]:
                for key in ROLE_PORTS[role]:
                    if _host_port(valkey_host, key, PORT_DEFAULTS[key]) == valkey_port:
                        raise InventoryError(
                            f"host {valkey_host['name']} uses port {valkey_port} for both {key} and the shared valkey; override one in ports"
                        )
    if not by_role["ingest"]:
        raise InventoryError("inventory must contain at least one ingest host")
    if not by_role["clickhouse"]:
        raise InventoryError("inventory must contain at least one clickhouse host")
    if len(by_role["monitoring"]) > 1:
        raise InventoryError(
            "at most one host may carry the monitoring role (Prometheus and Grafana hold metrics only; "
            "losing that host loses dashboards, never ingest or search)"
        )

    ch_coordinates: set[tuple[int, int]] = set()
    replicas_by_shard: dict[int, set[int]] = {}
    for host in by_role["clickhouse"]:
        spec = _mapping(host.get("clickhouse"), f"host {host['name']} clickhouse")
        spec["shard"] = _positive_int(spec.get("shard"), f"host {host['name']} clickhouse.shard", 999)
        spec["replica"] = _positive_int(spec.get("replica"), f"host {host['name']} clickhouse.replica", 999)
        coordinate = (spec["shard"], spec["replica"])
        if coordinate in ch_coordinates:
            raise InventoryError(f"duplicate ClickHouse shard/replica {coordinate[0]}/{coordinate[1]}")
        ch_coordinates.add(coordinate)
        replicas_by_shard.setdefault(spec["shard"], set()).add(spec["replica"])
        host["clickhouse"] = spec
    expected_shards = set(range(1, max(replicas_by_shard) + 1))
    if set(replicas_by_shard) != expected_shards:
        raise InventoryError("ClickHouse shard numbers must be contiguous starting at 1")
    replica_shapes = {tuple(sorted(replicas)) for replicas in replicas_by_shard.values()}
    if len(replica_shapes) != 1 or next(iter(replica_shapes)) != tuple(range(1, len(next(iter(replica_shapes))) + 1)):
        raise InventoryError("every ClickHouse shard must have the same contiguous replica numbers starting at 1")
    native_ports = {
        _host_port(host, "clickhouse_native", PORT_DEFAULTS["clickhouse_native"])
        for host in by_role["clickhouse"]
    }
    if len(native_ports) != 1:
        raise InventoryError(
            "all ClickHouse hosts must use the same clickhouse_native port so each ON CLUSTER dictionary can read its local server"
        )

    keeper_ids: set[int] = set()
    for host in by_role["keeper"]:
        spec = _mapping(host.get("keeper"), f"host {host['name']} keeper")
        spec["id"] = _positive_int(spec.get("id"), f"host {host['name']} keeper.id", 999)
        if spec["id"] in keeper_ids:
            raise InventoryError(f"duplicate Keeper id {spec['id']}")
        keeper_ids.add(spec["id"])
        host["keeper"] = spec
    multi_clickhouse = len(replicas_by_shard) > 1 or len(next(iter(replica_shapes))) > 1
    if multi_clickhouse and len(by_role["keeper"]) != 3:
        raise InventoryError("multi-shard or replicated ClickHouse requires exactly three Keeper hosts")
    if not multi_clickhouse and len(by_role["keeper"]) not in {1, 3}:
        raise InventoryError("single-shard/single-replica ClickHouse requires one or three Keeper hosts")
    if keeper_ids != set(range(1, len(keeper_ids) + 1)):
        raise InventoryError("Keeper ids must be contiguous starting at 1")
    # NAN-5214: two or three postgres hosts turn on Patroni/etcd (and, with
    # several app hosts, Sentinel-managed Valkey). One renders as before.
    render_ha = (
        _load_render_ha()
        if len(by_role["postgres"]) > 1 or "postgres_ha" in cluster
        else None
    )
    ha_plan = None if render_ha is None else render_ha.plan(
        by_role,
        cluster,
        deployment_id,
        allow_plaintext,
        _host_port,
        ROLE_PORTS,
        PORT_DEFAULTS,
        InventoryError,
    )

    requested_roles = {role.strip() for role in role_text.split(",") if role.strip()}
    if not requested_roles or requested_roles - ROLES:
        raise InventoryError("--roles must contain one or more of app,ingest,clickhouse,keeper,postgres,monitoring")
    selected_name = host_name or os.environ.get("NANO_HOST_NAME") or socket.gethostname().split(".", 1)[0]
    matches = [host for host in hosts if host["name"] == selected_name]
    if len(matches) != 1:
        raise InventoryError(
            f"current host {selected_name!r} is not a unique inventory host; set NANO_HOST_NAME to its hosts[].name"
        )
    current = matches[0]
    if not requested_roles <= current["_roles"]:
        extra = ",".join(sorted(requested_roles - current["_roles"]))
        raise InventoryError(f"host {current['name']} is not assigned requested role(s): {extra}")

    identity_document = {
        "deployment_id": deployment_id,
        "cluster_name": cluster_name,
        "hosts": [
            {
                "id": host["id"],
                "name": host["name"],
                "durable_roles": sorted(host["_roles"] & DURABLE_ROLES),
                "clickhouse": (
                    {
                        "shard": host["clickhouse"]["shard"],
                        "replica": host["clickhouse"]["replica"],
                    }
                    if "clickhouse" in host["_roles"]
                    else None
                ),
                "keeper_id": host["keeper"]["id"] if "keeper" in host["_roles"] else None,
            }
            for host in sorted(hosts, key=lambda item: item["id"])
            # NAN-5250: a monitoring-only host is not durable topology.
            if host["_roles"] & DURABLE_ROLES
        ],
    }
    # NAN-5241: the opt-in Keeper-hosted DCS moves etcd (which starts empty)
    # off the postgres hosts, so it is durable topology. Added only when set:
    # every existing identity hash stays unchanged, and switching an existing
    # cluster is refused by the installer and by `nano upgrade`.
    pg_ha = cluster.get("postgres_ha")
    if (
        isinstance(pg_ha, dict) and pg_ha.get("dcs_hosts") == "keeper"
        and len(by_role["postgres"]) == 3
    ):
        identity_document["postgres_dcs"] = "keeper"
    identity = {
        "deployment_id": deployment_id,
        "host_id": current["id"],
        "allow_plaintext_private_network": allow_plaintext,
        "sha256": hashlib.sha256(
            json.dumps(identity_document, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
    }
    if multi_app:
        # NAN-5213: only the first app host may create the shared .env (and
        # its secrets). Not part of the durable hash.
        identity["app_primary"] = "app" in current["_roles"] and current["name"] == by_role["app"][0]["name"]
    license_deployment_id = _license_deployment_id(deployment_id, override_env)
    if identity_only:
        return identity
    if check_cluster_auth:
        return _check_cluster_auth(
            current,
            by_role["clickhouse"],
            _dotenv_values(override_env),
            None if allow_plaintext else tls_config.get("ca"),
            tls_name,
        )

    output.mkdir(parents=True, exist_ok=True)
    runtime_output = published_output or output
    tls_gid = os.getgid()
    if not allow_plaintext:
        tls_config, tls_gid = _stage_tls(tls_config, output, runtime_output)
    app_hosts = by_role["app"]
    app_host = app_hosts[0]
    ingest_hosts = by_role["ingest"]
    ingest_host = ingest_hosts[0]
    postgres_host = by_role["postgres"][0]
    clickhouse_host = sorted(by_role["clickhouse"], key=lambda item: (item["clickhouse"]["shard"], item["clickhouse"]["replica"]))[0]
    tiering = None
    if "tiering" in inventory or "clickhouse" in current["_roles"]:
        # NAN-5445: validated on every host so a bad block fails on the first
        # host installed, rendered only on ClickHouse hosts. Secrets come from
        # the shared .env (byte-identical on every host); the inventory holds
        # only non-secret fields.
        tiering_module = _load_clickhouse_tiering()
        try:
            tiering_values = tiering_module.inventory_values(inventory.get("tiering"))
            tiering_module.parse(tiering_values)
        except tiering_module.TieringError as error:
            raise InventoryError(f"tiering: {error}") from None
        previous_tiering = None
        if published_output is not None:
            previous_tiering = published_output / "clickhouse" / "config.d" / tiering_module.OUTPUT_NAME
        tiering = {
            "module": tiering_module,
            "values": tiering_values,
            "secret_env": _dotenv_values(override_env),
            "previous": previous_tiering,
            "allow_disable": os.environ.get("NANO_TIERING_ALLOW_DISABLE", "").strip().lower() in {"1", "true", "yes", "on"},
        }
    if current["_roles"] & {"clickhouse", "keeper"}:
        _check_listen_address(current)
    if "clickhouse" in current["_roles"]:
        _render_clickhouse(
            current,
            by_role["clickhouse"],
            sorted(by_role["keeper"], key=lambda item: item["keeper"]["id"]),
            output,
            not allow_plaintext,
            networks={
                "xml": _clickhouse_networks_xml(current, hosts, cluster),
                "workload": _clickhouse_workload_users_xml(current, hosts, cluster, _dotenv_values(override_env)),
            },
            tiering=tiering,
            cluster_auth=cluster_auth_mode(_dotenv_values(override_env)),
            cluster_secret_fp=cluster_secret_fingerprint(_dotenv_values(override_env)),
        )
    if "keeper" in current["_roles"]:
        _render_keeper(
            current,
            sorted(by_role["keeper"], key=lambda item: item["keeper"]["id"]),
            output,
            not allow_plaintext,
            metrics=monitoring_enabled,
        )
    if "ingest" in current["_roles"]:
        _render_ingest_edge(
            current,
            "app-api-proxy" if multi_app else app_host["address"],
            3000 if multi_app else _host_port(app_host, "api_internal", 3000),
            output,
            Path(__file__).resolve().parent,
            "http" if allow_plaintext or multi_app else "https",
            tls_name,
            trusted_proxy_cidrs,
            ingest_endpoint["trusted_cidr"] if ingest_endpoint else None,
        )
    if "app" in current["_roles"]:
        _render_app_edge(
            output, Path(__file__).resolve().parent, trusted_proxy_cidrs, client_ip_headers,
            readiness=multi_app,
        )
        _render_internal_edge(output, not allow_plaintext, metrics=monitoring_enabled)
    # NAN-5213: the shared-state plumbing exists only with several app hosts,
    # so a one-app-host inventory renders exactly as before.
    extra_profiles: list[str] = []
    valkey_ha = ha_plan is not None and ha_plan.valkey_ha
    if multi_app:
        # NAN-5214: with Sentinel-managed Valkey the HA renderer owns both
        # sides (valkey-router on app hosts, native-TLS members).
        if "app" in current["_roles"] and not valkey_ha:
            _render_valkey_proxy(by_role["postgres"], output, tls_name)
            extra_profiles.append("valkey-proxy")
        if "postgres" in current["_roles"] and not valkey_ha:
            _render_valkey_edge(output)
            extra_profiles.append("valkey-shared")
        if "ingest" in current["_roles"]:
            _render_app_api_proxy(app_hosts, output, not allow_plaintext, tls_name)
            extra_profiles.append("app-api-proxy")
    _render_ingest_proxy(
        ingest_hosts,
        ingest_endpoint,
        output,
        "/etc/nano/tls/ca.crt"
        if not allow_plaintext
        else "/etc/ssl/certs/ca-certificates.crt",
    )
    shard_numbers = _render_clickhouse_proxy(by_role["clickhouse"], output, not allow_plaintext, tls_name)
    # NAN-5250: a monitoring-only host runs no nano service, so it is not
    # sized (and may be smaller than the 4 GiB nano minimum). Co-located, the
    # monitoring role reserves its fixed limits before the nano roles split
    # the rest.
    app_host_count = len(by_role["app"])
    # Every app host sizes its pools for the smallest postgres member: an
    # app-only host always, a co-located one when other members could lead.
    postgres_budget = (
        _postgres_budget_mib(by_role["postgres"], len(replicas_by_shard), override_env, app_host_count)
        if "app" in current["_roles"]
        and ("postgres" not in current["_roles"] or len(by_role["postgres"]) > 1)
        else None
    )
    sizing_values = (
        _render_resource_sizing(
            current,
            current["_roles"],
            len(replicas_by_shard),
            output,
            override_env,
            len(by_role["ingest"]),
            app_host_count,
            postgres_budget,
        )
        if current["_roles"] & DURABLE_ROLES
        else {}
    )
    if "clickhouse" in current["_roles"]:
        _place_clickhouse_sizing(output)
    preflight_output = output / "preflight"
    _ensure_public_dir(preflight_output)
    preflight_config = preflight_output / "config.d"
    _ensure_public_dir(preflight_config)
    # NAN-6000: an empty users.d beside preflight/config.d for hosts without
    # the clickhouse role; the preflight mounts <config dir>/../users.d.
    _ensure_public_dir(preflight_output / "users.d")
    # A file, so `nano upgrade`'s render diff (regular files only) publishes
    # the new directory to hosts rendered before NAN-6000.
    keep = preflight_output / "users.d" / ".keep"
    keep.write_text("NAN-6000: users.d the clickhouse-preflight mounts on non-ClickHouse roles.\n", encoding="utf-8")
    keep.chmod(0o644)

    values: dict[str, Any] = {
        "COMPOSE_PROJECT_NAME": f"nano-{deployment_id}-{current['id']}",
        "COMPOSE_PROFILES": ",".join(sorted(requested_roles)),
        "NANO_ROLE_PROFILES": ",".join(sorted(requested_roles)),
        "NANO_HOST_NAME": current["name"],
        "NANO_HOST_ID": current["id"],
        "NANO_DEPLOYMENT_ID": deployment_id,
        "NANO_DEPLOYMENT_IDENTITY_SHA256": identity["sha256"],
        # NAN-5120: what nano-api/nano-jobs see as NANO_DEPLOYMENT_ID.
        "NANO_LICENSE_DEPLOYMENT_ID": license_deployment_id,
        "NANO_CLICKHOUSE_SHARD": str(current.get("clickhouse", {}).get("shard", "")),
        "NANO_CLICKHOUSE_REPLICA": str(current.get("clickhouse", {}).get("replica", "")),
        "NANO_KEEPER_ID": str(current.get("keeper", {}).get("id", "")),
        "NANO_SOURCE_DIR": str(Path(__file__).resolve().parents[2]),
        "NANO_HOST_ADDRESS": current["address"],
        "NANO_CLUSTER_BIND_ADDRESS": current["bind_address"],
        "NANO_GENERATED_DIR": str(runtime_output.absolute()),
        "NANO_PREFLIGHT_CONFIG_DIR": str(
            (runtime_output / "clickhouse" / "config.d").absolute()
            if "clickhouse" in current["_roles"]
            else (runtime_output / "preflight" / "config.d").absolute()
        ),
        "NANO_APP_HOSTNAME": app_hostname,
        "NANO_INGEST_HOSTNAME": ingest_hostname,
        "NANO_APP_ADDRESS": app_host["address"],
        "NANO_APP_PORT": _host_port(current, "app", 80),
        "NANO_API_INTERNAL_PORT": _host_port(current, "api_internal", 3000),
        "NANO_APP_API_ADDRESS": app_host["address"],
        "NANO_APP_API_PORT": _host_port(app_host, "api_internal", 3000),
        "NANO_INGEST_ADDRESS": ingest_host["address"],
        "NANO_INGEST_PORT": _host_port(current, "ingest", 80),
        "NANO_INGEST_REMOTE_PORT": _host_port(ingest_host, "ingest", 80),
        "NANO_VECTOR_TAP_PORT": _host_port(current, "vector_tap", 8687),
        "NANO_VECTOR_TAP_REMOTE_PORT": _host_port(ingest_host, "vector_tap", 8687),
        "NANO_VECTOR_TAP_URLS": ",".join(
            f"http://{host['address']}:{_host_port(host, 'vector_tap', 8687)}"
            for host in ingest_hosts
        ),
        "NANO_POSTGRES_ADDRESS": postgres_host["address"],
        "NANO_POSTGRES_PORT": _host_port(postgres_host, "postgres", 5432),
        "NANO_POSTGRES_PUBLISH_PORT": _host_port(current, "postgres", 5432),
        "NANO_CLICKHOUSE_ADDRESS": "clickhouse-proxy",
        "NANO_CLICKHOUSE_REMOTE_ADDRESS": (
            current.get("client_address", current["address"])
            if "clickhouse" in current["_roles"]
            else clickhouse_host.get("client_address", clickhouse_host["address"])
        ),
        "NANO_CLICKHOUSE_HTTP_PORT": _host_port(clickhouse_host, "clickhouse_http", 8123),
        "NANO_CLICKHOUSE_NATIVE_PORT": _host_port(clickhouse_host, "clickhouse_native", 9000),
        "NANO_CLICKHOUSE_PUBLISH_HTTP_PORT": _host_port(current, "clickhouse_http", 8123),
        "NANO_CLICKHOUSE_PUBLISH_NATIVE_PORT": _host_port(current, "clickhouse_native", 9000),
        "NANO_CLICKHOUSE_INTERSERVER_PORT": _host_port(current, "clickhouse_interserver", 9009),
        "NANO_CLICKHOUSE_METRICS_PORT": _host_port(current, "clickhouse_metrics", 9363),
        "NANO_KEEPER_CLIENT_PORT": _host_port(current, "keeper_client", 9181),
        "NANO_KEEPER_RAFT_PORT": _host_port(current, "keeper_raft", 9234),
        "NANO_KEEPER_ENDPOINTS": ",".join(
            f"{host['address']}:{_host_port(host, 'keeper_client', 9181)}"
            for host in sorted(by_role["keeper"], key=lambda item: item["keeper"]["id"])
        ),
        "CLICKHOUSE_CLUSTER": "default",
        "NANO_PRIVATE_SCHEME": "http" if allow_plaintext else "https",
        "NANO_PRIVATE_TLS": "false" if allow_plaintext else "true",
        "NANO_TLS_CERT": tls_config.get("cert", ""),
        "NANO_TLS_KEY": tls_config.get("key", ""),
        "NANO_TLS_CA": tls_config.get("ca", ""),
        "NANO_TLS_SERVER_NAME": tls_name,
        "NANO_TLS_KEY_GID": tls_gid,
        "NANO_TRUSTED_PROXY_CIDRS": ",".join(trusted_proxy_cidrs),
        # NAN-5015: what api and search believe from the app edge.
        "TRUSTED_CLIENT_IP_HEADERS": ",".join(client_ip_headers or ["x-forwarded-for"]),
        "VECTOR_CLICKHOUSE_SHARD_ENDPOINTS": ",".join(
            f"http://clickhouse-proxy:{18100 + shard}" for shard in shard_numbers
        ),
        # NAN-5215: one pinned endpoint per replica, same order as
        # _replica_order (shard, replica), for node-local SYSTEM commands.
        "VECTOR_CLICKHOUSE_REPLICA_ENDPOINTS": ",".join(
            f"http://clickhouse-proxy:{18200 + index}"
            for index in range(len(by_role["clickhouse"]))
        ),
        # NAN-5203: the static OTLP sinks have one endpoint, so on more than
        # one shard they write the write-only Distributed wrappers, which split
        # each batch by a content key. One shard keeps the direct local table.
        "CLICKHOUSE_OTEL_SPANS_TABLE": (
            "otel_spans_raw_distributed" if len(shard_numbers) > 1 else "otel_spans_raw"
        ),
        "CLICKHOUSE_OTEL_METRICS_TABLE": (
            "otel_metrics_raw_distributed" if len(shard_numbers) > 1 else "otel_metrics_raw"
        ),
        # NAN-5345: the shard count, for the shipped Tenzir pipeline
        # (tenzir/pipeline.tql), which writes ocsf_logs_raw_distributed on
        # more than one shard.
        "NANO_CH_SHARDS": str(len(shard_numbers)),
        "NANO_CLICKHOUSE_NATIVE_ENDPOINTS": ",".join(
            f"{'tcp-secure' if not allow_plaintext else 'tcp'}://{host.get('client_address', host['address'])}:{_host_port(host, 'clickhouse_native', 9000)}"
            for host in by_role["clickhouse"]
        ),
        "NANO_CLICKHOUSE_HTTP_TARGETS": ",".join(
            f"{host.get('client_address', host['address'])}@{_host_port(host, 'clickhouse_http', 8123)}"
            for host in by_role["clickhouse"]
        ),
    }
    ha_values: dict[str, Any] = {}
    if ha_plan is not None and render_ha is not None:
        ha_profiles, ha_values = render_ha.render(
            ha_plan, current, tls_name, output, _host_port, _ensure_public_dir,
            globals().get("_haproxy_preamble"),
        )
        extra_profiles.extend(ha_profiles)
    if multi_app or ha_plan is not None:
        values["COMPOSE_PROFILES"] = ",".join(sorted(requested_roles) + extra_profiles)
    if multi_app:
        values.update({
            # Every app host's private API endpoint (the app-api-proxy upstreams).
            "NANO_APP_HOST_COUNT": str(len(app_hosts)),
            "NANO_APP_API_TARGETS": ",".join(
                f"{host['address']}@{_host_port(host, 'api_internal', 3000)}" for host in app_hosts
            ),
            # The ingest-side consumer reaches the API through the host-local
            # app-api-proxy, which owns the TLS hop to every app host.
            "NANO_APP_API_SCHEME": "http",
            "NANO_APP_API_ADDRESS": "app-api-proxy",
            "NANO_APP_API_PORT": "3000",
            # One shared Valkey beside PostgreSQL; the app host's local
            # Valkey is scaled to zero and its clients use valkey-proxy.
            "NANO_LOCAL_VALKEY_REPLICAS": "0",
            "NANO_VALKEY_TARGETS": ",".join(
                f"{host['address']}@{_host_port(host, 'valkey', PORT_DEFAULTS['valkey'])}"
                for host in by_role["postgres"]
            ),
            "NANO_VALKEY_PUBLISH_PORT": _host_port(current, "valkey", PORT_DEFAULTS["valkey"]),
        })
    values.update(ha_values)
    if "app" in current["_roles"]:
        # NAN-5451: per-node admin URLs for the Agent Lane control plane and
        # query audit (nano-api, nano-jobs), whether or not the listener is on.
        values["NANO_AGENTLANE_NODE_URLS"] = _agentlane_node_urls(by_role["clickhouse"])
    values.update(_agentlane_values(
        agentlane, agentlane_settings, current, hosts, cluster, app_hosts, allow_plaintext, tls_name,
    ))
    if monitoring_enabled:
        values.update(_monitoring_values(current, override_env, ingest_host))
        profiles = [item for item in values["COMPOSE_PROFILES"].split(",") if item]
        profiles.append("metrics-exporters")
        if "monitoring" in current["_roles"]:
            _render_monitoring(
                hosts, by_role, ha_plan, cluster_name, output, not allow_plaintext, tls_name,
            )
            if ha_plan is not None and ha_plan.valkey_ha:
                profiles.append("monitoring-valkey")
            if ha_plan is not None:
                # etcd wants the cluster client certificate; nothing else does.
                values["NANO_MONITORING_CLIENT_CERT"] = values["NANO_TLS_CERT"]
                values["NANO_MONITORING_CLIENT_KEY"] = values["NANO_TLS_KEY"]
        values["COMPOSE_PROFILES"] = ",".join(profiles)
    values["COMPOSE_PROFILES"] = _with_app_duty_profiles(
        values["COMPOSE_PROFILES"], current["_roles"], requested_roles, override_env
    )
    values.update(sizing_values)
    if tiering is not None and tiering.get("sha256"):
        # NAN-5445: the rendered tiering file's digest. The clickhouse service
        # carries it in its environment, so a changed tiering config changes
        # the service definition and `up` recreates ClickHouse (config.d is a
        # directory bind, so the file change alone would not) before
        # clickhouse-migrate switches the event tables to the policy.
        values["NANO_TIERING_CONFIG_SHA256"] = tiering["sha256"]
    _write_env(env_output, values)
    return identity


def _monitoring_values(
    current: dict[str, Any], override_env: Path | None, ingest_host: dict[str, Any]
) -> dict[str, Any]:
    """NAN-5250: per-host exporter publication when a monitoring host exists.

    Without one, every exporter port stays on a random loopback port (the
    Compose defaults) and the jobs listener stays on loopback.
    """
    port = lambda key: _host_port(current, key, PORT_DEFAULTS[key])  # noqa: E731
    values: dict[str, Any] = {
        "NANO_MONITORING_ENABLED": "true",
        "NANO_METRICS_BIND_ADDRESS": current["bind_address"],
        "NANO_NODE_EXPORTER_PORT": port("node_exporter"),
        "NANO_VECTOR_METRICS_PUBLISH_PORT": port("vector_metrics"),
        "NANO_CLICKHOUSE_PROXY_METRICS_PORT": port("clickhouse_proxy_metrics"),
        "NANO_INGEST_PROXY_METRICS_PORT": port("ingest_proxy_metrics"),
        "NANO_APP_API_PROXY_METRICS_PORT": port("app_api_proxy_metrics"),
        "NANO_POSTGRES_ROUTER_METRICS_PORT": port("postgres_router_metrics"),
        "NANO_VALKEY_ROUTER_METRICS_PORT": port("valkey_router_metrics"),
    }
    if "app" in current["_roles"]:
        # search's and jobs' /metrics reach the private API port through
        # app-internal-edge; jobs must leave loopback for that hop. /metrics
        # still demands NANO_SERVICE_TOKEN from every non-loopback caller.
        values["NANO_JOBS_BIND_ADDR"] = "0.0.0.0"
    if "monitoring" in current["_roles"]:
        values["NANO_GRAFANA_PORT"] = port("grafana")
        values["NANO_PROMETHEUS_PORT"] = port("prometheus")
        # Self-ingest (off by default): with NANO_SELF_INGEST_TOKEN in .env,
        # Alertmanager posts the alerts to nano's HTTP ingest. Its URL is the
        # first ingest host's edge (private network). NANO_SELF_INGEST_URL
        # in .env overrides it, e.g. with the ingest load balancer.
        values["NANO_SELF_INGEST_DEFAULT_URL"] = (
            f"http://{ingest_host['address']}:{_host_port(ingest_host, 'ingest', PORT_DEFAULTS['ingest'])}/ingest"
        )
    return values


def _with_app_duty_profiles(
    profiles: str, host_roles: set[str], requested_roles: set[str], override_env: Path | None
) -> str:
    """NAN-5215: opt-in background duties run on EVERY app host, so any one survives.

    Operators opt in through the shared `.env` exactly as on a single node
    (`COMPOSE_PROFILES=...,pull-feeds`, and `backup-schedule --configure`
    adds `backup`). The role env's COMPOSE_PROFILES wins over `.env` in
    Compose, so before NAN-5215 neither opt-in ever started on a role-split
    host: connector-runner and nano-backup silently never ran.

    * `pull-feeds` (connector-runner): claims each feed under a PostgreSQL
      lease with SKIP LOCKED, so one runner per app host is safe and a dead
      host's feeds are re-claimed when the lease expires.
    * `backup` (nano-backup): every app host runs the scheduler; a PostgreSQL
      session lock plus the slot check in nano-backup-scheduler.py make
      exactly one host take each slot.
    """
    if "app" not in requested_roles or "app" not in host_roles:
        return profiles
    operator_env = _dotenv_values(override_env)
    opted_in = {item.strip() for item in operator_env.get("COMPOSE_PROFILES", "").split(",")}
    if operator_env.get("NANO_BACKUP_ENABLED", "").strip().lower() == "true":
        opted_in.add("backup")
    selected = [item for item in profiles.split(",") if item]
    for duty in ("backup", "pull-feeds"):
        if duty in opted_in and duty not in selected:
            selected.append(duty)
    return ",".join(selected)


def inspect_identity(
    inventory_path: Path,
    role_text: str,
    host_name: str | None,
    override_env: Path | None,
) -> dict[str, Any]:
    """Validate inventory and compute its durable topology identity without writes."""
    return _render_host(
        inventory_path,
        role_text,
        Path("."),
        Path(".nano-role.env"),
        host_name,
        override_env,
        identity_only=True,
    )


def check_cluster_auth(
    inventory_path: Path,
    role_text: str,
    host_name: str | None,
    override_env: Path | None,
) -> dict[str, Any]:
    """NAN-5472: before a ClickHouse host switches to `secret` mode, prove no
    peer still runs `password` mode (it would reject this host's hops)."""
    return _render_host(
        inventory_path,
        role_text,
        Path("."),
        Path(".nano-role.env"),
        host_name,
        override_env,
        check_cluster_auth=True,
    )


class PeerUnreachable(Exception):
    """The peer did not answer: connection refused or timed out."""


class PeerCheckFailed(Exception):
    """The peer answered, but not with its mode: an HTTP error (a refused
    login is 516), a TLS / certificate / SNI failure, a malformed reply."""


def _peer_cluster_auth(node: dict[str, Any], password: str, ca: str | None, tls_name: str) -> str:
    """A peer's `nano_cluster_auth`, `nano_cluster_secret_fp` and
    `nano_interserver_insert` macros over its HTTP(S) port as nanosiem, as
    `<mode>|<fingerprint>|<insert>` (each "" when the server predates it: the
    mode on v2.0.27 or older, the insert flag before NAN-5477). Raises
    PeerUnreachable only for a refused connection or a timeout; every other
    failure is PeerCheckFailed."""
    import base64
    import http.client
    import ssl
    import urllib.parse

    port = _host_port(node, "clickhouse_http", 8123)
    query = urllib.parse.quote(
        f"SELECT concat(ifNull((SELECT any(substitution) FROM system.macros WHERE macro = '{CLUSTER_AUTH_MACRO}'), ''), "
        f"'|', ifNull((SELECT any(substitution) FROM system.macros WHERE macro = '{CLUSTER_SECRET_FP_MACRO}'), ''), "
        f"'|', ifNull((SELECT any(substitution) FROM system.macros WHERE macro = '{INTERSERVER_INSERT_MACRO}'), '')) "
        "FORMAT TSVRaw"
    )
    headers = {"Authorization": "Basic " + base64.b64encode(f"nanosiem:{password}".encode()).decode()}
    try:
        if ca:
            context = ssl.create_default_context(cafile=ca)

            class _Conn(http.client.HTTPSConnection):
                def connect(self) -> None:  # SNI / verification by the cluster TLS name
                    sock = socket.create_connection((self.host, self.port), self.timeout)
                    self.sock = context.wrap_socket(sock, server_hostname=tls_name)

            conn: http.client.HTTPConnection = _Conn(node["address"], port, timeout=5, context=context)
        else:
            conn = http.client.HTTPConnection(node["address"], port, timeout=5)
        try:
            conn.request("GET", f"/?query={query}", headers=headers)
            response = conn.getresponse()
            body = response.read().decode(errors="replace").strip()
        finally:
            conn.close()
    except (ConnectionRefusedError, TimeoutError, socket.timeout) as error:
        raise PeerUnreachable(type(error).__name__) from error
    except (OSError, ValueError, http.client.HTTPException) as error:  # ssl.SSLError is an OSError
        raise PeerCheckFailed(f"{type(error).__name__}: {error}") from error
    if response.status != 200:
        raise PeerCheckFailed(f"HTTP {response.status}: {body[:200]}")
    return body


def _check_cluster_auth(
    current: dict[str, Any],
    ch_hosts: list[dict[str, Any]],
    env: dict[str, str],
    ca: str | None,
    tls_name: str,
) -> dict[str, Any]:
    """Secret mode needs EVERY other ClickHouse host to answer `staged` or
    `secret`. A refused login, a TLS error or any HTTP error refuses (it proves
    nothing); a peer that does not answer at all refuses too, unless the
    cluster was born in secret mode or the operator overrides it."""
    mode = cluster_auth_mode(env)
    result: dict[str, Any] = {"mode": mode, "peers": {}}
    if "clickhouse" not in current["_roles"] or mode != CLUSTER_AUTH_SECRET:
        return result
    multi_shard = _shard_count(ch_hosts) > 1

    def flag(key: str) -> bool:
        return (env.get(key) or os.environ.get(key) or "").strip().lower() in ("1", "true", "yes", CLUSTER_AUTH_SECRET)

    born_secret = flag(CLUSTER_AUTH_INITIAL_ENV)
    allow_unreachable = born_secret or flag(CLUSTER_AUTH_ALLOW_UNREACHABLE_ENV)
    password = env.get("CLICKHOUSE_PASSWORD", "")
    own_fp = cluster_secret_fingerprint(env)
    problems = []
    for node in ch_hosts:
        if node["name"] == current["name"]:
            continue
        try:
            answer = _peer_cluster_auth(node, password, ca, tls_name)
            peer, peer_fp, peer_insert = (answer.split("|") + ["", ""])[:3]
            peer = peer or CLUSTER_AUTH_PASSWORD
        except PeerUnreachable as error:
            result["peers"][node["name"]] = f"unreachable ({error})"
            if not allow_unreachable:
                problems.append(f"{node['name']} did not answer ({error})")
            continue
        except PeerCheckFailed as error:
            result["peers"][node["name"]] = f"check failed ({error})"
            problems.append(f"{node['name']} could not be checked ({error})")
            continue
        result["peers"][node["name"]] = peer
        if peer not in (CLUSTER_AUTH_STAGED, CLUSTER_AUTH_SECRET):
            problems.append(f"{node['name']} reports {peer!r} (no cluster secret yet: v2.0.27 or older, or a copied .env without {CLUSTER_SECRET_ENV})")
        elif peer_fp != own_fp:
            problems.append(
                f"{node['name']} holds a different {CLUSTER_SECRET_ENV} (fingerprint "
                f"{peer_fp or 'none'}, this host {own_fp}): copy the same .env to every host"
            )
        elif multi_shard and peer_insert != "1":
            # NAN-5477: its users would refuse the INSERTs this host forwards
            # through the *_distributed tables once it sends secret hops.
            problems.append(
                f"{node['name']} does not admit forwarded INSERTs on a cluster-secret hop yet (rendered by a "
                "release without NAN-5477): re-run `install.sh --role clickhouse` there with this release "
                f"and {CLUSTER_AUTH_ENV} unset first"
            )
    if problems:
        raise InventoryError(
            f"{CLUSTER_AUTH_ENV}=secret needs every other ClickHouse host to report `staged` or `secret` "
            f"(a host without the secret rejects this host's cluster hops): {'; '.join(problems)}. "
            f"Upgrade every ClickHouse host to v2.0.28 with {CLUSTER_AUTH_ENV} unset first (each then reports "
            f"`staged`), check that this host can reach each one's HTTP port as nanosiem, then set "
            f"{CLUSTER_AUTH_ENV}=secret and re-run the ClickHouse hosts back to back. Only a host that does not "
            f"answer at all can be overridden ({CLUSTER_AUTH_ALLOW_UNREACHABLE_ENV}=1). Nothing was changed."
        )
    return result


def render(
    inventory_path: Path,
    role_text: str,
    output: Path,
    env_output: Path,
    host_name: str | None,
    override_env: Path | None,
) -> None:
    """Render into siblings, then transactionally replace both published outputs."""
    output = output.absolute()
    env_output = env_output.absolute()
    output.parent.mkdir(parents=True, exist_ok=True)
    env_output.parent.mkdir(parents=True, exist_ok=True)
    staged_output = Path(tempfile.mkdtemp(prefix=f".{output.name}-staging-", dir=output.parent))
    # The published tree holds non-secret container configuration.  The TLS
    # subtree and key files set their own stricter 0750/0640 modes.
    staged_output.chmod(0o755)
    descriptor, raw_staged_env = tempfile.mkstemp(prefix=f".{env_output.name}-staging-", dir=env_output.parent)
    os.close(descriptor)
    staged_env = Path(raw_staged_env)
    try:
        _render_host(
            inventory_path,
            role_text,
            staged_output,
            staged_env,
            host_name,
            override_env,
            published_output=output,
        )
        _publish_render(staged_output, output, staged_env, env_output)
    finally:
        if staged_output.exists():
            shutil.rmtree(staged_output, ignore_errors=True)
        if staged_env.exists():
            staged_env.unlink()


def main() -> int:
    # Default every newly created path to private. Renderer-owned non-secret
    # bind trees opt into 0755/0644 explicitly, while TLS keys and env files
    # can never be briefly exposed before their final restrictive chmod.
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True, type=Path)
    parser.add_argument("--roles", required=True)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--env-output", type=Path)
    parser.add_argument("--host", help="inventory host name (default: NANO_HOST_NAME or hostname -s)")
    parser.add_argument("--override-env", type=Path, help="operator .env whose explicit sizing keys take precedence")
    parser.add_argument(
        "--check-cluster-auth",
        action="store_true",
        help="NAN-5472: refuse cluster secret mode while a ClickHouse peer runs password mode (no writes)",
    )
    parser.add_argument(
        "--identity-only",
        action="store_true",
        help="validate and print durable topology identity JSON without writing generated files",
    )
    args = parser.parse_args()
    try:
        if args.check_cluster_auth:
            print(json.dumps(check_cluster_auth(args.inventory, args.roles, args.host, args.override_env), sort_keys=True))
        elif args.identity_only:
            print(json.dumps(inspect_identity(args.inventory, args.roles, args.host, args.override_env), sort_keys=True))
        else:
            if args.output_dir is None or args.env_output is None:
                parser.error("--output-dir and --env-output are required unless --identity-only is used")
            render(args.inventory, args.roles, args.output_dir, args.env_output, args.host, args.override_env)
    except (InventoryError, OSError) as error:
        print(f"inventory error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
