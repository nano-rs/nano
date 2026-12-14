#!/usr/bin/env python3
"""Agent Lane gate wiring for Compose installs (enterprise, NAN-5361, NAN-5880).

Agent Lane (NAN-5357) lets AI agents run read-only ClickHouse SQL. Since
v2.0.36 (NAN-5880) agents connect to the Agent Lane GATE (`nanosiem-api
--agentlane-gate`), which runs in ClickHouse's network namespace, owns the
public port, and takes everything it enforces (the switch, allowed networks,
certificate, tokens) from Settings > Agent Lane through nano-api. Nothing in
.env or the inventory turns it on any more; this module only wires it in:

* single host (`prepare-single`, run by install.sh and `nano upgrade`): copies
  the enterprise overlay that publishes the port on the clickhouse-netns
  anchor and runs the gate, and computes the gate's internal networks (the
  NAN-5367 Docker pools plus this host's own addresses, spike delta D1);
* role split (imported by render-inventory.py): the inventory `agentlane:`
  block, which now only places the gate (every ClickHouse host unless
  `agentlane: false`) and carries the import-only values;
* the OPTIONAL outer host firewall (`render-host-firewall`, then the root
  helper agentlane/nano-agentlane-host): a static nftables allow-list in front
  of the gate, for defense in depth. Never needed for correctness.

ClickHouse facts this depends on (NAN-5358, NAN-5880 spike):

* ClickHouse cannot confine a user to a listener, and it treats every address
  its own network namespace owns as LOCAL. The gate therefore rebuilds every
  request with only the approved token's credentials, and ClickHouse's own
  listener for it is loopback only (clickhouse-gate-listener.xml).
* `auth_use_forwarded_address` must stay off: it is global, and would let any
  8123 client claim an address with X-Forwarded-For.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

DEFAULT_PORT = 8444
# The gate's port inside the clickhouse-netns namespace (single host). Role-split
# gates use host networking and bind the configured port directly.
CONTAINER_PORT = 8444
# ClickHouse's loopback-only listener the gate forwards to (static, every
# enterprise node: clickhouse-gate-listener.xml).
GATE_UPSTREAM_PORT = 18444
DEFAULT_RATE_PER_MINUTE = 120
DEFAULT_MAX_CONNECTIONS_PER_SOURCE = 32
MAX_ALLOW_CIDRS = 256
LISTENER_FILE = "zz-agentlane-listener.xml"
# v2.0.23-v2.0.35: the generated single-host overlay that published
# ClickHouse's own TLS listener. Removed on upgrade (NAN-5880).
OLD_OVERLAY_FILE = "docker-compose.agentlane.yml"
OVERLAY_FILE = OLD_OVERLAY_FILE
# NAN-5880: the enterprise single-host overlays (sources under
# deploy/compose/agentlane/, copied to the install directory, managed in
# NANO_COMPOSE_OVERLAYS by install.sh and `nano upgrade`).
GATE_OVERLAY_FILE = "docker-compose.agentlane-gate.yml"
IMPORTED_TLS_OVERLAY_FILE = "docker-compose.agentlane-imported-tls.yml"
OVERLAY_SOURCE_DIR = "deploy/compose/agentlane"
SINGLE_HOST_RENDER_DIR = ".nano-agentlane"
# Where the root helper stages a certificate on the host (root-only) and
# records what it applied (world-readable). A v2.0.23-v2.0.35 host setup that
# was never removed has both; install.sh (no root) can read the record only.
HOST_TLS_DIR = "/var/lib/nano/agentlane/tls"
APPLIED_RECORD = "/etc/nano/agentlane/applied.json"
SOURCE_TLS_DIR = "/etc/nano/agentlane-tls-source"
# Test rig only (the Agent Lane e2e attack rig stages its listener
# certificate here); no install renders a ClickHouse TLS listener any more.
RUNTIME_TLS_DIR = "/run/nano-agentlane-tls"
TLS_ENTRYPOINT = "/usr/local/bin/nano-agentlane-tls-entrypoint"
# The gate's default user when the web certificate's key is root-owned.
GATE_DEFAULT_USER = "65534:65534"
# TLS 1.2+ with ECDHE AEAD suites only (TLS 1.3 suites are AEAD by design).
CIPHER_LIST = ":".join((
    "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305",
))
DISABLED_PROTOCOLS = "sslv2,sslv3,tlsv1,tlsv1_1"
NFT_TABLE = "nano_agentlane"
# Ports a ClickHouse node or nano already uses; the listener never takes one.
RESERVED_PORTS = {
    80, 443, 3000, 3002, 5432, 6379, 8008, 8080, 8123, 8443, 8687, 9000, 9004,
    9005, 9009, 9181, 9234, 9363, 9440, GATE_UPSTREAM_PORT,
}
TRUE_VALUES = {"1", "true", "yes", "on"}
FALSE_VALUES = {"", "0", "false", "no", "off"}


class AgentLaneError(ValueError):
    pass


def parse_bool(value: Any, label: str) -> bool:
    if isinstance(value, bool):
        return value
    text = str(value if value is not None else "").strip().lower()
    if text in TRUE_VALUES:
        return True
    if text in FALSE_VALUES:
        return False
    raise AgentLaneError(f"{label} must be true or false")


def parse_port(value: Any, label: str) -> int:
    if value is None or value == "":
        return DEFAULT_PORT
    if isinstance(value, bool):
        raise AgentLaneError(f"{label} must be a TCP port")
    try:
        port = int(str(value).strip(), 10)
    except ValueError as error:
        raise AgentLaneError(f"{label} must be a TCP port") from error
    if port < 1024 or port > 65535:
        raise AgentLaneError(f"{label} must be from 1024 to 65535")
    if port in RESERVED_PORTS:
        raise AgentLaneError(f"{label} {port} is used by ClickHouse or nano; pick another port (default {DEFAULT_PORT})")
    return port


def parse_positive(value: Any, label: str, default: int, maximum: int) -> int:
    if value is None or value == "":
        return default
    try:
        number = int(str(value).strip(), 10)
    except ValueError as error:
        raise AgentLaneError(f"{label} must be a whole number") from error
    if number < 1 or number > maximum:
        raise AgentLaneError(f"{label} must be from 1 to {maximum}")
    return number


def parse_allow_cidrs(value: Any, label: str) -> list[str]:
    """Canonical allow-list. Empty, /0 and non-network entries are refused."""
    if isinstance(value, list):
        items = [str(item).strip() for item in value]
    else:
        items = [item for item in re.split(r"[\s,]+", str(value or "").strip()) if item]
    if not items:
        raise AgentLaneError(
            f"{label} is empty. Agent Lane opens nothing without an allow-list: list the agent source networks (CIDRs)"
        )
    if len(items) > MAX_ALLOW_CIDRS:
        raise AgentLaneError(f"{label} lists more than {MAX_ALLOW_CIDRS} networks")
    networks: list[str] = []
    for item in items:
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError as error:
            raise AgentLaneError(f"{label} entry {item!r} is not an IPv4/IPv6 address or CIDR") from error
        if network.prefixlen == 0:
            raise AgentLaneError(
                f"{label} entry {item!r} admits every address. Agent Lane has no open-to-all mode: list the agent source networks"
            )
        if network.is_unspecified or network.is_multicast or network.is_loopback:
            raise AgentLaneError(f"{label} entry {item!r} is not a client network")
        if str(network) not in networks:
            networks.append(str(network))
    return networks


def parse_bind_address(value: Any, label: str) -> str:
    text = str(value or "0.0.0.0").strip()
    try:
        address = ipaddress.ip_address(text)
    except ValueError as error:
        raise AgentLaneError(f"{label} must be an IPv4 address") from error
    # IPv4 only: Docker hands an IPv6 client of an IPv4 container to its
    # userland proxy, which replaces the client address with the bridge
    # gateway, an internal address (NAN-5361).
    if address.version != 4 or address.is_loopback or address.is_multicast:
        raise AgentLaneError(f"{label} must be a non-loopback IPv4 address (0.0.0.0 = every IPv4 interface)")
    return text


def parse_public_url(value: Any, label: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    parts = urlsplit(text)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise AgentLaneError(f"{label} must be an https:// URL without credentials")
    if parts.query or parts.fragment or parts.path not in {"", "/"}:
        raise AgentLaneError(f"{label} must be the listener's base URL (https://host:port)")
    return text.rstrip("/")


def default_public_url(host: str, port: int) -> str:
    if not host:
        return ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"https://{host}:{port}"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def listener_xml(*, listen_host: str, port: int, set_openssl_server: bool) -> str:
    """ClickHouse config.d for a TLS listener ON CLICKHOUSE ITSELF.

    TEST RIG ONLY (the Agent Lane e2e attack rig probes the profile
    guardrails through it). Since v2.0.36 no install renders it: agents reach
    ClickHouse only through the gate (NAN-5880), and
    the Agent Lane release gate refuses an install path that does."""
    root = ET.Element("clickhouse")
    root.append(ET.Comment(
        " Agent Lane HTTPS listener (enterprise, NAN-5361). Generated: do not edit. "
    ))
    protocols = ET.SubElement(root, "protocols")
    inner = ET.SubElement(protocols, "agentlane_http")
    ET.SubElement(inner, "type").text = "http"
    ET.SubElement(inner, "description").text = "Agent Lane HTTP handler (TLS only, via agentlane_https)"
    outer = ET.SubElement(protocols, "agentlane_https")
    ET.SubElement(outer, "type").text = "tls"
    ET.SubElement(outer, "impl").text = "agentlane_http"
    ET.SubElement(outer, "host").text = listen_host
    ET.SubElement(outer, "port").text = str(port)
    ET.SubElement(outer, "certificateFile").text = f"{RUNTIME_TLS_DIR}/server.crt"
    ET.SubElement(outer, "privateKeyFile").text = f"{RUNTIME_TLS_DIR}/server.key"
    # Per-listener policy: it applies to this port only, never to a private
    # cluster TLS port on the same node.
    ET.SubElement(outer, "cipherList").text = CIPHER_LIST
    ET.SubElement(outer, "preferServerCiphers").text = "true"
    ET.SubElement(outer, "disableProtocols").text = DISABLED_PROTOCOLS
    ET.SubElement(outer, "description").text = "Agent Lane HTTPS"
    if set_openssl_server:
        # Without a server certificate the tls layer passes plaintext through.
        server = ET.SubElement(ET.SubElement(root, "openSSL"), "server")
        ET.SubElement(server, "certificateFile").text = f"{RUNTIME_TLS_DIR}/server.crt"
        ET.SubElement(server, "privateKeyFile").text = f"{RUNTIME_TLS_DIR}/server.key"
    ET.indent(root, space="  ")
    return '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"


def nft_ruleset(
    *, port: int, allow_cidrs: list[str], rate_per_minute: int, max_connections: int,
    extra_ports: tuple[int, ...] = (),
) -> str:
    """One nftables table that guards the listener port on this host.

    The chain hooks prerouting after conntrack and before Docker's DNAT, so it
    sees the published host port on a single host and the listener port on a
    host-network role-split host alike, and (with br_netfilter, or routed
    between Docker bridges) container traffic to the listener's container port.
    There is NO interface exemption: loopback, docker0, Docker bridges and
    veths get the same allow-list and limits as the internet. A container on
    the host is never an agent source (its Docker-pool address is also one
    nano's own ClickHouse users accept). Every packet that is not TCP to these
    ports is accepted unchanged. (No `fib` match: some kernels ship without
    nft_fib.)
    """
    ports = sorted({port, *extra_ports})
    dport = str(ports[0]) if len(ports) == 1 else "{ " + ", ".join(str(item) for item in ports) + " }"
    v4 = [cidr for cidr in allow_cidrs if ipaddress.ip_network(cidr).version == 4]
    v6 = [cidr for cidr in allow_cidrs if ipaddress.ip_network(cidr).version == 6]
    burst = max(1, rate_per_minute // 2)

    def elements(items: list[str]) -> str:
        return f"\n\t\telements = {{ {', '.join(items)} }}" if items else ""

    return f"""#!/usr/sbin/nft -f
# nano Agent Lane listener firewall (enterprise, NAN-5361). Generated: do not edit.
# Admits TCP/{dport} only from the allow-list (every interface), at most {rate_per_minute} new
# connections per minute (burst {burst}) and {max_connections} open connections
# per source address. Loaded by nano-agentlane-host and at boot by
# nano-agentlane-firewall.service; remove with `nano-agentlane-host remove`.
table inet {NFT_TABLE}
delete table inet {NFT_TABLE}
table inet {NFT_TABLE} {{
	set allow4 {{
		type ipv4_addr
		flags interval{elements(v4)}
	}}
	set allow6 {{
		type ipv6_addr
		flags interval{elements(v6)}
	}}
	set rate4 {{
		type ipv4_addr
		size 65535
		flags dynamic,timeout
		timeout 2m
	}}
	set rate6 {{
		type ipv6_addr
		size 65535
		flags dynamic,timeout
		timeout 2m
	}}
	set conn4 {{
		type ipv4_addr
		size 65535
		flags dynamic
	}}
	set conn6 {{
		type ipv6_addr
		size 65535
		flags dynamic
	}}
	chain prerouting {{
		type filter hook prerouting priority -150; policy accept;
		tcp dport {dport} jump agentlane
	}}
	chain agentlane {{
		# No interface exemptions (lo, docker0, bridges, veths included).
		meta nfproto ipv4 ip saddr != @allow4 counter drop
		meta nfproto ipv6 ip6 saddr != @allow6 counter drop
		ct state new update @rate4 {{ ip saddr limit rate over {rate_per_minute}/minute burst {burst} packets }} counter drop
		ct state new update @rate6 {{ ip6 saddr limit rate over {rate_per_minute}/minute burst {burst} packets }} counter drop
		ct state new add @conn4 {{ ip saddr ct count over {max_connections} }} counter reject with tcp reset
		ct state new add @conn6 {{ ip6 saddr ct count over {max_connections} }} counter reject with tcp reset
		accept
	}}
}}
"""


# Every Compose service that runs Agent Lane code and so needs the Agent Lane
# env (NAN-5402). The overlays and the consistency tests both read this.
AGENTLANE_ENV_SERVICES = ("nano-api", "nano-jobs")


def internal_overlaps(allow_cidrs: list[str], networks_root: ET.Element) -> list[str]:
    """Allow-list entries that overlap a ClickHouse user's internal <networks>.

    NAN-5367 locks every nano ClickHouse user (app, ingest, admin, raw SQL) to
    internal networks. Since NAN-5880 the gate and the API refuse any allowed
    network that overlaps them (D1); here it only explains why an import-only
    .env allow-list will not be imported. Returns "<allow> overlaps <network>
    (<user>)" lines.
    """
    found: list[str] = []
    users = networks_root.find("users")
    for user in list(users) if users is not None else []:
        nets = user.find("networks")
        for ip in nets.findall("ip") if nets is not None else []:
            try:
                internal = ipaddress.ip_network((ip.text or "").strip(), strict=False)
            except ValueError:
                continue
            if internal.is_loopback:
                continue
            for cidr in allow_cidrs:
                allowed = ipaddress.ip_network(cidr)
                if allowed.version == internal.version and allowed.overlaps(internal):
                    line = f"{cidr} overlaps {internal} ({user.tag})"
                    if line not in found:
                        found.append(line)
    return found


def overlap_error(found: list[str], label: str) -> AgentLaneError:
    return AgentLaneError(
        f"{label} overlaps the internal networks nano's own ClickHouse users accept (NAN-5367): "
        + "; ".join(found[:6])
        + ". Agents can never connect from those networks. List only external agent networks."
    )


def check_networks_file(env_file: Path, networks_xml: Path) -> list[str]:
    """NAN-5880: the .env allow-list is import-only. Returns the overlaps that
    make the one-time import refuse it (the caller warns; nothing fails)."""
    env = read_env_file(env_file)
    if not parse_bool(env.get("NANO_AGENTLANE_LISTENER", "") or "", "NANO_AGENTLANE_LISTENER"):
        return []
    try:
        allow = parse_allow_cidrs(env.get("NANO_AGENTLANE_ALLOW_CIDRS", ""), "NANO_AGENTLANE_ALLOW_CIDRS")
    except AgentLaneError as error:
        return [str(error)]
    try:
        root = ET.parse(networks_xml).getroot()
    except (OSError, ET.ParseError) as error:
        return [f"cannot read the ClickHouse network allow-list {networks_xml}: {error}"]
    return internal_overlaps(allow, root)


def host_manifest(
    *,
    port: int,
    allow_cidrs: list[str],
    nft_text: str,
    public_url: str,
    rate_per_minute: int,
    max_connections: int,
    tls_cert: str = "",
    tls_key: str = "",
) -> dict[str, Any]:
    """host.json for agentlane/nano-agentlane-host. NAN-5880: the outer
    firewall stages no certificate (the gate serves TLS), so the TLS fields
    are empty; nano-agentlane-host skips staging then."""
    return {
        "version": 1,
        "port": port,
        "allow_cidrs": allow_cidrs,
        "rate_per_minute": rate_per_minute,
        "max_connections_per_source": max_connections,
        "nft_table": NFT_TABLE,
        "nft_sha256": hashlib.sha256(nft_text.encode()).hexdigest(),
        "tls_cert_source": tls_cert,
        "tls_key_source": tls_key,
        "tls_dir": HOST_TLS_DIR,
        "public_url": public_url,
    }


def write_text(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def read_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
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
        values[key] = value
    return values


# --------------------------------------------------------------------------
# NAN-5880: internal networks (spike delta D1)
# --------------------------------------------------------------------------

def _canonical_network(text: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        network = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return None
    if network.version == 6 and network.network_address.ipv4_mapped is not None and network.prefixlen >= 96:
        network = ipaddress.ip_network(f"{network.network_address.ipv4_mapped}/{network.prefixlen - 96}")
    return network


def _is_gate_internal_anyway(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Ranges the gate refuses no matter what (loopback, link-local, ...):
    listing them again adds nothing."""
    return bool(address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified)


def parse_host_addresses(ip_output: str) -> list[str]:
    """Global addresses from `ip -o addr show` output, as /32 or /128.

    Lines look like `2: eth0    inet 192.0.2.10/24 brd ... scope global eth0`.
    Only `scope global` addresses count (link-local and host scope are
    always internal for the gate anyway).
    """
    found: list[str] = []
    for line in ip_output.splitlines():
        parts = line.split()
        for family in ("inet", "inet6"):
            if family in parts:
                index = parts.index(family)
                if index + 1 >= len(parts) or "global" not in parts[index + 1:]:
                    continue
                try:
                    address = ipaddress.ip_interface(parts[index + 1]).ip
                except ValueError:
                    continue
                if _is_gate_internal_anyway(address):
                    continue
                entry = f"{address}/{address.max_prefixlen}"
                if entry not in found:
                    found.append(entry)
    return found


def host_own_networks() -> list[str]:
    """This host's own global addresses (IPv4 and IPv6), as /32 or /128.

    spike D1: a process on the nano host that connects to the host's own
    address reaches the gate with that address as its source. Listing every
    such address as internal makes the gate refuse it and the API refuse an
    allow-list that contains it. No root needed. `ip -o addr show` first;
    without iproute2, `hostname -I` (Linux) and finally name resolution of the
    host name. Best effort: the Docker pools are always internal as well.
    """
    try:
        result = subprocess.run(
            ["ip", "-o", "addr", "show", "scope", "global"], capture_output=True, text=True,
            timeout=10, check=False, stdin=subprocess.DEVNULL,
        )
        if result.returncode == 0 and result.stdout.strip():
            return parse_host_addresses(result.stdout)
    except (OSError, subprocess.SubprocessError):
        pass
    found: list[str] = []
    candidates: list[str] = []
    try:
        result = subprocess.run(
            ["hostname", "-I"], capture_output=True, text=True, timeout=10, check=False,
            stdin=subprocess.DEVNULL,
        )
        if result.returncode == 0:
            candidates.extend(result.stdout.split())
    except (OSError, subprocess.SubprocessError):
        pass
    if not candidates:
        import socket
        try:
            candidates.extend(info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None))
        except OSError:
            pass
    for text in candidates:
        try:
            address = ipaddress.ip_address(text.split("%", 1)[0])
        except ValueError:
            continue
        if _is_gate_internal_anyway(address):
            continue
        entry = f"{address}/{address.max_prefixlen}"
        if entry not in found:
            found.append(entry)
    return found


def networks_xml_entries(root: ET.Element) -> list[str]:
    """Every IP/CIDR any ClickHouse user's <networks> admits (the NAN-5367
    lock: Docker pools or inventory addresses, plus any configured external
    ingest writers), without loopback. DNS names are skipped."""
    found: list[str] = []
    users = root.find("users")
    for user in list(users) if users is not None else []:
        nets = user.find("networks")
        for ip in nets.findall("ip") if nets is not None else []:
            network = _canonical_network(ip.text or "")
            if network is None or network.is_loopback:
                continue
            if str(network) not in found:
                found.append(str(network))
    return found


def internal_cidrs(*groups: list[str]) -> list[str]:
    """Union of the groups, canonical, de-duplicated, broad networks first
    (entries inside an earlier, wider entry are dropped). Never empty when any
    group has a usable entry; a group entry that admits every address is
    refused (it would make every agent internal: closed, but useless)."""
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for group in groups:
        for entry in group:
            network = _canonical_network(entry)
            if network is None:
                continue
            if network.prefixlen == 0:
                raise AgentLaneError(f"internal network {entry!r} covers every address")
            if network.num_addresses == 1 and _is_gate_internal_anyway(network.network_address):
                continue
            if network.is_loopback or network.is_link_local or network.is_multicast:
                continue
            networks.append(network)
    networks.sort(key=lambda net: (net.version, net.prefixlen, int(net.network_address)))
    kept: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for network in networks:
        if any(network.version == wider.version and network.subnet_of(wider) for wider in kept):
            continue
        kept.append(network)
    return [str(network) for network in kept]


# --------------------------------------------------------------------------
# NAN-5880: single host
# --------------------------------------------------------------------------

def old_host_setup(applied_record: Path = Path(APPLIED_RECORD)) -> dict[str, Any]:
    """What the v2.0.23-v2.0.35 root helper left on this host, read without
    root: {"firewall": bool, "certificate": bool}.

    /etc/nano/agentlane/applied.json is world-readable; it exists while the
    nftables table and its boot units are installed. Its tls_cert_source is
    non-empty when a certificate was staged (the old listener always did;
    the NAN-5880 outer firewall never does).
    """
    if not applied_record.is_file():
        return {"firewall": False, "certificate": False}
    try:
        record = json.loads(applied_record.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        # Unreadable, but present: the firewall is there. Assume a cert too
        # (the old listener always staged one); a missing one stages nothing.
        return {"firewall": True, "certificate": True}
    return {"firewall": True, "certificate": bool(str(record.get("tls_cert_source") or "").strip())}


def gate_user(install_dir: Path) -> str:
    """The gate's uid:gid: the owner of the web certificate's key when that is
    not root (so "Use the web certificate" can read it without widening the
    file's mode), else nobody. Never root."""
    key = install_dir / "config/nginx/ssl/privkey.pem"
    try:
        info = key.stat()
    except OSError:
        return GATE_DEFAULT_USER
    if info.st_uid == 0 or info.st_gid == 0:
        return GATE_DEFAULT_USER
    return f"{info.st_uid}:{info.st_gid}"


def _install_overlay(install_dir: Path, name: str) -> bool:
    """Copy deploy/compose/agentlane/<name> to the install directory when it
    differs. Returns True when written."""
    source = install_dir / OVERLAY_SOURCE_DIR / name
    if not source.is_file():
        raise AgentLaneError(
            f"{OVERLAY_SOURCE_DIR}/{name} is missing: this enterprise bundle is incomplete. "
            "Extract the full enterprise bundle and rerun."
        )
    target = install_dir / name
    if target.is_symlink():
        raise AgentLaneError(f"{target} is a symbolic link; remove it and rerun")
    text = source.read_text(encoding="utf-8")
    if target.is_file() and target.read_text(encoding="utf-8") == text:
        return False
    write_text(target, text)
    return True


def legacy_env_removal_command(keys: list[str]) -> str:
    """NAN-6133: delete KEYS from .env (indented and `export` lines too, as
    the .env readers accept them), run in the install folder. Works the same
    with GNU sed (Linux) and BSD sed (macOS): no `sed -i`; the edited copy is
    written next to .env with mode 600, then replaces it."""
    for key in keys:
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise AgentLaneError(f"unexpected .env key name: {key!r}")
    program = f"/^[[:space:]]*(export[[:space:]]+)?({'|'.join(keys)})=/d"
    return (
        f"(umask 077 && sed -E {shlex.quote(program)} .env > .env.nano-edit "
        "&& chmod 600 .env.nano-edit && mv .env.nano-edit .env)"
    )


def prepare_single(
    install_dir: Path,
    env_file: Path,
    networks_xml: Path | None,
    *,
    applied_record: Path = Path(APPLIED_RECORD),
    host_addresses: list[str] | None = None,
) -> dict[str, Any]:
    """Wire the gate into an ENTERPRISE single host. Returns a summary for
    install.sh / `nano upgrade`:

    * overlays_add / overlays_remove: NANO_COMPOSE_OVERLAYS changes (the gate
      overlay is always added; the old v2.0.35 overlay is always removed; the
      imported-certificate overlay follows the old host setup);
    * env: the NON-SECRET .env values to record (the caller generates
      NANO_AGENTLANE_GATE_TOKEN itself, so no secret passes through stdout);
    * notices: plain-English lines to print once.

    Refuses (AgentLaneError) only when the gate cannot be wired at all: not
    the enterprise edition, a broken bundle, no internal networks.
    """
    install_dir = install_dir.absolute()
    env = read_env_file(env_file)
    if env.get("NANO_EDITION", "") != "enterprise":
        raise AgentLaneError("the Agent Lane gate is an enterprise feature; this install is not the enterprise edition")
    port = parse_port(env.get("NANO_AGENTLANE_PORT"), "NANO_AGENTLANE_PORT")
    internal: list[str] | None = None
    if networks_xml is not None and networks_xml.exists():
        # A fresh install renders the allow-list after the overlays are
        # chosen: the caller runs this again once it exists.
        try:
            root = ET.parse(networks_xml).getroot()
        except (OSError, ET.ParseError) as error:
            raise AgentLaneError(f"cannot read the ClickHouse network allow-list {networks_xml}: {error}") from error
        pools = networks_xml_entries(root)
        own = host_own_networks() if host_addresses is None else list(host_addresses)
        internal = internal_cidrs(pools, own)
        if not internal:
            # The gate treats an empty list as invalid and stays closed; say so here.
            raise AgentLaneError(
                "found no internal networks for the Agent Lane gate (no Docker pools in the ClickHouse "
                "network allow-list and no host addresses). Rerun install.sh; the gate stays closed until then."
            )
    old = old_host_setup(applied_record)
    add = [GATE_OVERLAY_FILE]
    remove = [OLD_OVERLAY_FILE]
    _install_overlay(install_dir, GATE_OVERLAY_FILE)
    if old["certificate"]:
        _install_overlay(install_dir, IMPORTED_TLS_OVERLAY_FILE)
        add.append(IMPORTED_TLS_OVERLAY_FILE)
    else:
        remove.append(IMPORTED_TLS_OVERLAY_FILE)
    for name in remove:
        target = install_dir / name
        if target.is_file() and not target.is_symlink():
            target.unlink()
    shutil.rmtree(install_dir / SINGLE_HOST_RENDER_DIR / "clickhouse", ignore_errors=True)
    values = {
        "NANO_AGENTLANE_HOST_FIREWALL": "applied" if old["firewall"] else "",
        "NANO_AGENTLANE_IMPORT_CERT": "imported_host" if old["certificate"] else "",
        "NANO_AGENTLANE_GATE_USER": gate_user(install_dir),
    }
    if internal is not None:
        values["NANO_AGENTLANE_INTERNAL_CIDRS"] = ",".join(internal)
    if not env.get("NANO_AGENTLANE_PORT"):
        values["NANO_AGENTLANE_PORT"] = str(port)
    notices: list[str] = []
    legacy = [key for key in ("NANO_AGENTLANE_LISTENER", "NANO_AGENTLANE_ALLOW_CIDRS", "NANO_AGENTLANE_PUBLIC_URL",
                              "NANO_AGENTLANE_TLS_CERT", "NANO_AGENTLANE_TLS_KEY", "NANO_AGENTLANE_BIND_ADDRESS",
                              "NANO_AGENTLANE_RATE_PER_MINUTE", "NANO_AGENTLANE_MAX_CONN_PER_SOURCE")
              if (env.get(key) or "").strip()]
    if legacy:
        # NAN-6133: say what to do, with the command, so no doc is needed.
        # The values are copied into Settings > Agent Lane once, by nano-api
        # on its first start with the gate; after that the lines do nothing,
        # but this notice repeats on every install.sh run and upgrade until
        # they are removed. Removing them before that first start would lose
        # them, so the check in the app comes first.
        notices.append(
            "Agent Lane settings in .env are no longer used: "
            f"{', '.join(legacy)}. nano copies them into Settings > Agent Lane once, the first time it "
            "starts with the Agent Lane gate (v2.0.36 or later), and ignores them after that. Nothing "
            "is broken. To stop this note: once nano is running, open Settings > Agent Lane and check "
            "the allowed networks and address there, then remove the old lines on this host: "
            f"cd {shlex.quote(str(install_dir))} && {legacy_env_removal_command(legacy)}"
        )
        overlaps = check_networks_file(env_file, networks_xml) if internal is not None else []
        if overlaps:
            notices.append(
                "The Agent Lane allowed networks in .env will not be imported: "
                + "; ".join(overlaps[:6])
                + ". Agents can never connect from nano's own networks. Set them again in Settings > Agent Lane."
            )
    if old["firewall"]:
        notices.append(
            "An older Agent Lane host firewall is still on (/etc/nano/agentlane/applied.json). It keeps "
            "blocking any network you add in Settings > Agent Lane that it does not list. Keep it as an "
            f"extra layer, or remove it once: sudo bash {install_dir}/{OVERLAY_SOURCE_DIR}/nano-agentlane-host remove"
        )
    return {
        "overlays_add": add,
        "overlays_remove": remove,
        "env": values,
        "port": port,
        "internal_cidrs": internal or [],
        "notices": notices,
    }


def render_host_firewall(
    install_dir: Path, *, allow_cidrs: Any, port: Any = None, rate_per_minute: Any = None,
    max_connections: Any = None,
) -> dict[str, Any]:
    """The OPTIONAL outer host firewall (Q9): write .nano-agentlane/agentlane.nft
    and host.json for `sudo nano-agentlane-host apply <install dir>`.

    Static and broad on purpose (for example the office egress range): the
    gate still enforces Settings > Agent Lane behind it. Staging no
    certificate."""
    install_dir = install_dir.absolute()
    allow = parse_allow_cidrs(allow_cidrs, "--allow-cidrs")
    listen_port = parse_port(port, "--port")
    rate = parse_positive(rate_per_minute, "--rate-per-minute", DEFAULT_RATE_PER_MINUTE, 6000)
    limit = parse_positive(max_connections, "--max-connections-per-source", DEFAULT_MAX_CONNECTIONS_PER_SOURCE, 1024)
    output = install_dir / SINGLE_HOST_RENDER_DIR
    nft_text = nft_ruleset(
        port=listen_port, allow_cidrs=allow, rate_per_minute=rate, max_connections=limit,
        extra_ports=(CONTAINER_PORT,),
    )
    write_text(output / "agentlane.nft", nft_text)
    manifest = host_manifest(
        port=listen_port, allow_cidrs=allow, nft_text=nft_text, public_url="",
        rate_per_minute=rate, max_connections=limit,
    )
    write_text(output / "host.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return {"render_dir": str(output), "port": listen_port, "allow_cidrs": allow,
            "nft_sha256": manifest["nft_sha256"]}


# --------------------------------------------------------------------------
# NAN-5880: role split
# --------------------------------------------------------------------------

def inventory_settings(raw: Any, hosts: list[dict[str, Any]]) -> dict[str, Any]:
    """The inventory `agentlane:` block and the per-host `agentlane:` flags.

    Since NAN-5880 the gate runs on EVERY ClickHouse host (Q5), closed until
    Agent Lane is turned on in Settings; `agentlane: false` on a host opts it
    out, `agentlane: true` on a host without ClickHouse is refused. The block
    keeps `port` and `bind_address` (where the gates listen). `enabled`,
    `allow_cidrs` and `public_url` are IMPORT-ONLY (copied into Settings once
    after an upgrade); `tls`, `rate_per_minute` and `max_connections_per_source`
    are accepted and ignored (Settings owns them).
    """
    block = raw if raw is not None else {}
    if not isinstance(block, dict):
        raise AgentLaneError("agentlane must be a mapping")
    unknown = set(block) - {
        "enabled", "port", "allow_cidrs", "public_url", "tls", "bind_address",
        "rate_per_minute", "max_connections_per_source",
    }
    if unknown:
        raise AgentLaneError(f"agentlane has unsupported key(s): {', '.join(sorted(unknown))}")
    gate_hosts: set[str] = set()
    for host in hosts:
        wanted = parse_bool(host["agentlane"], f"host {host['name']} agentlane") if "agentlane" in host else None
        runs_clickhouse = "clickhouse" in host["_roles"]
        if wanted and not runs_clickhouse:
            raise AgentLaneError(
                f"host {host['name']} sets agentlane: true but does not run ClickHouse; the Agent Lane gate runs "
                "only on ClickHouse (query) hosts, never on ingest-only or app-only hosts"
            )
        if runs_clickhouse and wanted is not False:
            gate_hosts.add(host["name"])
    port = parse_port(block.get("port"), "agentlane.port")
    bind_address = parse_bind_address(block.get("bind_address"), "agentlane.bind_address")
    imported: dict[str, str] = {}
    if parse_bool(block.get("enabled", False), "agentlane.enabled"):
        # Import-only: an invalid value is not imported (the API says why),
        # so it never blocks the render.
        imported["listener"] = "on"
        try:
            imported["allow_cidrs"] = ",".join(parse_allow_cidrs(block.get("allow_cidrs", []), "agentlane.allow_cidrs"))
        except AgentLaneError:
            imported["allow_cidrs"] = ""
        try:
            imported["public_url"] = parse_public_url(block.get("public_url"), "agentlane.public_url")
        except AgentLaneError:
            imported["public_url"] = ""
        if not imported["public_url"]:
            # What v2.0.35 showed: the first listener host's address.
            flagged = [host for host in hosts if host.get("agentlane") is True and "clickhouse" in host["_roles"]]
            first = (flagged or [host for host in hosts if host["name"] in gate_hosts] or [None])[0]
            if first is not None:
                imported["public_url"] = default_public_url(str(first.get("client_address", first["address"])), port)
        tls = block.get("tls")
        imported["certificate"] = "imported_host" if isinstance(tls, dict) and tls.get("cert") and tls.get("key") else ""
    return {
        "port": port,
        "bind_address": bind_address,
        "hosts": gate_hosts,
        "imported": imported,
    }


# NAN-5404: a token user the control plane creates (`agentlane_<typeid suffix>`).
TOKEN_USER_RE = re.compile(r"^agentlane_[0-7][0-9a-hjkmnp-tv-z]{25}$")
_IPV4_MAPPED = ipaddress.IPv6Network("::ffff:0.0.0.0/96")


def _as_v6(entry: str) -> ipaddress.IPv6Network | None:
    """A host_ip / allow-list entry in ClickHouse's matching space (IPv4 as
    IPv4-mapped IPv6: a ``::/0`` user admits IPv4 clients too)."""
    try:
        network = ipaddress.ip_network(entry.strip(), strict=False)
    except ValueError:
        return None
    if network.version == 4:
        return ipaddress.IPv6Network(f"::ffff:{network.network_address}/{96 + network.prefixlen}")
    return network


def user_exposures(users: list[dict[str, Any]], allow_cidrs: list[str]) -> list[str]:
    """NAN-5404: every ClickHouse user except Agent Lane token users that could
    sign in on the Agent Lane port, from ``system.users`` rows.

    Exposed: an any-address entry (or an IPv6 range holding every IPv4
    client), a ``host_ip`` entry overlapping the allow-list, an unreadable
    entry (fail closed), or reverse-DNS matching (``host_names_regexp`` /
    ``host_names_like``: the agent network's PTR records decide). Same rules
    as the control plane's check (nanosiem-enterprise agentlane/exposure.rs).
    """
    allow = [(cidr, _as_v6(cidr)) for cidr in allow_cidrs]
    bad = [cidr for cidr, net in allow if net is None]
    if bad:
        # Fail closed: nothing can be checked against an unreadable entry.
        return [f"the Agent Lane allow-list entry {bad[0]!r} does not parse, so no user can be checked"]
    found: list[str] = []
    for user in users:
        name = str(user.get("name", ""))
        if TOKEN_USER_RE.fullmatch(name):
            continue
        why: list[str] = []
        for ip in user.get("host_ip") or []:
            net = _as_v6(str(ip))
            if net is None:
                why.append(f"unreadable host entry {ip!r}")
            elif net.prefixlen == 0 or (net.prefixlen <= 96 and net.overlaps(_IPV4_MAPPED)):
                why.append(f"accepts any address ({ip})")
            else:
                why.extend(
                    f"accepts {ip}, which overlaps the Agent Lane allow-list entry {cidr}"
                    for cidr, a in allow if net.overlaps(a)
                )
        if user.get("host_names_regexp") or user.get("host_names_like"):
            why.append("matches clients by reverse DNS (host_regexp / host_like)")
        if why:
            found.append(f"{name} ({user.get('storage', '?')}): " + "; ".join(why))
    return found


# NAN-5404: SQL users nano itself creates. They accept exactly the networks
# of the app user `nanosiem` (the backup scheduler and the migrator keep them
# in line); install.sh aligns them before check-users, so the check only fires
# on users nano did not create.
NANO_SQL_USERS = ("nano_backup", "nanosiem_rawsql", "nanosiem_rawsql_noaudit")
APP_USER = "nanosiem"
_HOST_TOKEN_RE = re.compile(r"^[0-9A-Za-z.:/_-]{1,253}$")


def align_statements(users: list[dict[str, Any]]) -> list[str]:
    """``ALTER USER .. HOST`` statements that give each SQL-created nano user
    the app user's networks. None while the app user accepts any address,
    matches by reverse DNS or holds a value that is not a plain address/name
    (an install before NAN-5367: nothing to copy)."""
    app = next((u for u in users if u.get("name") == APP_USER), None)
    if app is None or app.get("host_names_regexp") or app.get("host_names_like"):
        return []
    ips = sorted(str(v) for v in app.get("host_ip") or [])
    names = sorted(str(v) for v in app.get("host_names") or [])
    if not (ips or names) or any(v.endswith("/0") or not _HOST_TOKEN_RE.fullmatch(v) for v in ips + names):
        return []
    clause = ", ".join([f"IP '{ip}'" for ip in ips] + ["LOCAL" if n == "localhost" else f"NAME '{n}'" for n in names])
    out = []
    for user in users:
        if user.get("name") not in NANO_SQL_USERS or user.get("storage") == "users_xml":
            continue
        # Narrow only: a list already inside the app user's is left alone.
        u_ips = {str(v) for v in user.get("host_ip") or []}
        u_names = {str(v) for v in user.get("host_names") or []}
        inside = ((u_ips or u_names) and u_ips <= set(ips) and u_names <= set(names)
                  and not user.get("host_names_regexp") and not user.get("host_names_like"))
        if not inside:
            out.append(f"ALTER USER {user['name']} HOST {clause}")
    return out


def _read_rows(rows_text: str) -> list[dict[str, Any]]:
    users: list[dict[str, Any]] = []
    for line in rows_text.splitlines():
        if line.strip():
            try:
                users.append(json.loads(line))
            except json.JSONDecodeError as error:
                raise AgentLaneError(f"cannot read ClickHouse's system.users: {error}") from error
    return users


USERS_QUERY = (
    "SELECT name, storage, host_ip, host_names, host_names_regexp, host_names_like "
    "FROM system.users ORDER BY name FORMAT JSONEachRow"
)


def check_live_users(env_file: Path, rows_text: str) -> None:
    """Report every non-token user in ``system.users`` (JSONEachRow,
    ``USERS_QUERY``) that admits any address or matches by reverse DNS, or
    (while the import-only .env allow-list is set) an allowed network
    (NAN-5404). Since NAN-5880 the control plane runs the same check before it
    opens the gate (409 clickhouse_users_exposed); install.sh only warns."""
    env = read_env_file(env_file)
    allow: list[str] = []
    try:
        if parse_bool(env.get("NANO_AGENTLANE_LISTENER", "") or "", "NANO_AGENTLANE_LISTENER"):
            allow = parse_allow_cidrs(env.get("NANO_AGENTLANE_ALLOW_CIDRS", ""), "NANO_AGENTLANE_ALLOW_CIDRS")
    except AgentLaneError:
        allow = []
    users = _read_rows(rows_text)
    if not users:
        raise AgentLaneError("ClickHouse returned no users from system.users; cannot check them")
    found = user_exposures(users, allow)
    if found:
        raise AgentLaneError(
            "ClickHouse users other than Agent Lane tokens accept agent addresses (NAN-5404): "
            + "; ".join(found[:10])
            + ". Settings > Agent Lane stays closed until each is restricted to loopback and the internal "
            "networks (ALTER USER <name> HOST IP '127.0.0.1', IP '::1', IP '<docker pool>' ...; or its "
            "users.d <networks>) or dropped."
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    prepare = sub.add_parser("prepare-single", help="wire the Agent Lane gate into an enterprise single host (JSON summary)")
    prepare.add_argument("--install-dir", type=Path, required=True)
    prepare.add_argument("--env-file", type=Path, required=True)
    prepare.add_argument("--networks-xml", type=Path, required=True,
                         help="the rendered NAN-5367 allow-list (.nano-generated/clickhouse/networks.xml)")
    prepare.add_argument("--applied-record", type=Path, default=Path(APPLIED_RECORD), help=argparse.SUPPRESS)
    prepare.add_argument("--host-addresses", default=None, help=argparse.SUPPRESS)
    host_ips = sub.add_parser("host-addresses", help="print this host's own global addresses (/32, /128)")
    del host_ips
    firewall = sub.add_parser("render-host-firewall",
                              help="render the OPTIONAL outer nftables layer for nano-agentlane-host apply")
    firewall.add_argument("--install-dir", type=Path, required=True)
    firewall.add_argument("--allow-cidrs", required=True, help="the source networks the outer layer admits")
    firewall.add_argument("--port", default=None, help=f"the published Agent Lane port (default {DEFAULT_PORT})")
    firewall.add_argument("--rate-per-minute", default=None)
    firewall.add_argument("--max-connections-per-source", default=None)
    check = sub.add_parser("check-networks", help="warn when the import-only .env allow-list overlaps nano's internal networks")
    check.add_argument("--env-file", type=Path, required=True)
    check.add_argument("--networks-xml", type=Path, required=True)
    users = sub.add_parser("check-users", help="report non-token ClickHouse users that accept agent addresses")
    users.add_argument("--env-file", type=Path, required=True)
    users.add_argument("--users-json", type=Path, required=True, help="system.users as JSONEachRow (USERS_QUERY)")
    sub.add_parser("users-query", help="print the system.users query check-users reads")
    align = sub.add_parser("align-sql", help="print ALTER USER statements giving nano's SQL users the app user's networks")
    align.add_argument("--users-json", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "prepare-single":
            addresses = None
            if args.host_addresses is not None:
                addresses = [item for item in re.split(r"[\s,]+", args.host_addresses) if item]
            print(json.dumps(prepare_single(
                args.install_dir, args.env_file, args.networks_xml,
                applied_record=args.applied_record, host_addresses=addresses,
            ), sort_keys=True))
        elif args.command == "host-addresses":
            for entry in host_own_networks():
                print(entry)
        elif args.command == "render-host-firewall":
            print(json.dumps(render_host_firewall(
                args.install_dir, allow_cidrs=args.allow_cidrs, port=args.port,
                rate_per_minute=args.rate_per_minute, max_connections=args.max_connections_per_source,
            ), sort_keys=True))
        elif args.command == "check-networks":
            for line in check_networks_file(args.env_file, args.networks_xml):
                print(f"Agent Lane: not imported: {line}", file=sys.stderr)
        elif args.command == "check-users":
            try:
                rows = args.users_json.read_text(encoding="utf-8")
            except OSError as error:
                raise AgentLaneError(f"cannot read {args.users_json}: {error}") from error
            check_live_users(args.env_file, rows)
        elif args.command == "users-query":
            print(USERS_QUERY)
        elif args.command == "align-sql":
            try:
                rows = args.users_json.read_text(encoding="utf-8")
            except OSError as error:
                raise AgentLaneError(f"cannot read {args.users_json}: {error}") from error
            for statement in align_statements(_read_rows(rows)):
                print(statement)
    except AgentLaneError as error:
        print(f"Agent Lane: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
