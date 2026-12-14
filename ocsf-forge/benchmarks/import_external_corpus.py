#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reproducible MIT/Apache-2.0 External Log Corpus Importer for `ocsf-forge`.

Fetches raw vendor telemetry samples from strictly license-verified, commit-pinned
MIT and Apache-2.0 upstream repositories, applies deterministic PII and secret
sanitization (RFC 5737 IPs, RFC 3849 IPv6, RFC 2606 domains, synthetic token
redaction), and emits `torture_benchmark.rs`-compatible JSON corpus fixtures.

Zero third-party Python dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import argparse
import csv
import dataclasses
import hashlib
import io
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

# ---------------------------------------------------------------------------
# Strict License Allowlist & Pinned Upstream Manifest
# ---------------------------------------------------------------------------

ALLOWED_LICENSES: frozenset[str] = frozenset({"MIT", "Apache-2.0"})
HEX_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SAFE_FEED_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,79}$")

SUPPORTED_FORMATS: frozenset[str] = frozenset(
    {
        "json",
        "xml",
        "apache_combined",
        "apache_common",
        "apache_error",
        "nginx_combined",
        "syslog",
        "cef",
        "leef",
        "key_value",
        "section_kv",
        "json_or_kv",
        "csv",
        "unstructured_text",
    }
)

CANONICAL_CATEGORIES: frozenset[str] = frozenset(
    {
        "cat1_syslog_network",
        "cat2_nasty_xml",
        "cat3_nested_polymorphic_json",
        "cat4_web_cloud_tabular",
        "cat5_hostile_dirty_drift",
    }
)


@dataclasses.dataclass(frozen=True)
class UpstreamSource:
    key: str
    repo: str
    url: str
    commit: str
    license: str
    license_file: str
    copyright_notice: str
    extractor: str
    sparse_paths: tuple[str, ...] = ()


AZURE_SENTINEL_SPARSE_PATHS: tuple[str, ...] = (
    "/LICENSE",
    "/Sample Data/Custom/**",
    "/Sample Data/ASIM/**",
    "/Sample Data/Syslog/**",
    "/Sample Data/CEF/**",
    "/Sample Data/Corelight/**",
    "/Sample Data/Vectra AI Stream/**",
    "/Sample Data/VMwareSASE_SDWAN/**",
    "/Sample Data/Fortinet FortiNDR Cloud/**",
    "/DataConnectors/**/Sample Data/**",
    "/Solutions/**/Sample Data/**",
    "/Playbooks/**/Samples/**",
    "/Tools/**/Sample Data/**",
    # Exclude oversized multi-tens-of-MB CSVs and binary archives from shallow checkout.
    "!/Sample Data/CEF/Apache_HTTPServer_WebSession.csv",
    "!/Sample Data/CEF/PaloAltoNetworksPANOSURLFilter.csv",
    "!/Sample Data/CEF/FortinetFortiGate.csv",
    "!/Sample Data/**/*.zip",
    "!/Sample Data/**/*.png",
    "!/Solutions/**/*.zip",
    "!/Solutions/**/*.png",
)


PINNED_SOURCES: dict[str, UpstreamSource] = {
    "crowdsec": UpstreamSource(
        key="crowdsec",
        repo="crowdsecurity/hub",
        url="https://github.com/crowdsecurity/hub.git",
        commit="b4d67079d79e589603eae9728685750d358fe365",
        license="MIT",
        license_file="LICENSE",
        copyright_notice="Copyright (c) 2025 CrowdSecurity",
        extractor="crowdsec",
    ),
    "panther": UpstreamSource(
        key="panther",
        repo="panther-labs/panther-analysis",
        url="https://github.com/panther-labs/panther-analysis.git",
        commit="e9c67b0820fda3031778b116b58bc660bf7f2d03",
        license="Apache-2.0",
        license_file="LICENSE.txt",
        copyright_notice="Copyright Panther Labs, Inc. (Apache License 2.0)",
        extractor="panther",
    ),
    "tenzir": UpstreamSource(
        key="tenzir",
        repo="tenzir/library",
        url="https://github.com/tenzir/library.git",
        commit="1833cd32bc6d530eded3e7ef25f3f85db9cf1f5d",
        license="Apache-2.0",
        license_file="LICENSE",
        copyright_notice="Copyright Tenzir GmbH (Apache License 2.0)",
        extractor="tenzir",
    ),
    "splunk": UpstreamSource(
        key="splunk",
        repo="splunk/attack_data",
        url="https://github.com/splunk/attack_data.git",
        commit="dee658ae32f156770a85f1b50395158a961738de",
        license="Apache-2.0",
        license_file="LICENSE",
        copyright_notice="Copyright Splunk Inc. (Apache License 2.0)",
        extractor="splunk",
    ),
    "azure_sentinel": UpstreamSource(
        key="azure_sentinel",
        repo="Azure/Azure-Sentinel",
        url="https://github.com/Azure/Azure-Sentinel.git",
        commit="6b8de9db21bbfa9d43094403b2b603b2d21b6b96",
        license="MIT",
        license_file="LICENSE",
        copyright_notice="Copyright (c) Microsoft Corporation (MIT License)",
        extractor="azure_sentinel",
        sparse_paths=AZURE_SENTINEL_SPARSE_PATHS,
    ),
}

# Explicitly rejected non-compliant upstream repositories (never imported).
EXCLUDED_SOURCES: dict[str, str] = {
    "elastic/integrations": "Elastic License 2.0 / SSPL (non-OSI / incompatible)",
    "logpai/loghub": "Academic/research-only terms (no MIT/Apache-2.0 license)",
    "SEKOIA-IO/intake-formats": (
        "No LICENSE file present in repository at 27cb44791696a7690d8bbba031c23c7a3c8d9e11"
    ),
    "ocsf/examples": (
        "No LICENSE file present in repository at ce0589ece917e9b9c018b795c8979ffb42072cad"
    ),
}

DISALLOWED_LICENSE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ELv2", re.compile(r"Elastic\s+License\s+2\.0", re.I)),
    ("SSPL", re.compile(r"Server\s+Side\s+Public\s+License|\bSSPL\b", re.I)),
    ("GPL", re.compile(r"GNU\s+General\s+Public\s+License|GNU\s+Affero", re.I)),
    ("CC-NC", re.compile(r"NonCommercial|CC-BY-NC", re.I)),
    (
        "Academic-Only",
        re.compile(r"academic\s+research\s+only|non-commercial\s+use\s+only", re.I),
    ),
)


class LicenseComplianceError(RuntimeError):
    """Raised when an upstream source fails license allowlist or pinning checks."""


class SecretHygieneError(RuntimeError):
    """Raised when a sample or corpus file fails post-sanitization secret checks."""


def validate_source_manifest(source: UpstreamSource) -> None:
    """Validate that a source declaration is allowlisted, MIT/Apache-2.0, and SHA-pinned."""
    if source.repo in EXCLUDED_SOURCES:
        raise LicenseComplianceError(
            f"source {source.repo!r} is explicitly excluded: {EXCLUDED_SOURCES[source.repo]}"
        )
    if source.license not in ALLOWED_LICENSES:
        raise LicenseComplianceError(
            f"source {source.repo!r} declares disallowed license {source.license!r}; "
            f"allowed={sorted(ALLOWED_LICENSES)}"
        )
    if not HEX_SHA_RE.match(source.commit):
        raise LicenseComplianceError(
            f"source {source.repo!r} is not pinned to a full 40-char lowercase commit SHA: "
            f"{source.commit!r}"
        )
    if not source.url.startswith("https://github.com/"):
        raise LicenseComplianceError(
            f"source {source.repo!r} must use an https://github.com/ URL, got {source.url!r}"
        )


def detect_license_text(text: str) -> str:
    """Classify license text strictly into MIT, Apache-2.0, or raise LicenseComplianceError."""
    for label, pattern in DISALLOWED_LICENSE_PATTERNS:
        if pattern.search(text):
            raise LicenseComplianceError(f"disallowed license text detected: {label}")

    has_mit = bool(
        re.search(r"\bMIT\s+License\b", text, re.I)
        and re.search(
            r"Permission\s+is\s+hereby\s+granted,\s+free\s+of\s+charge", text, re.I
        )
    )
    has_apache2 = bool(
        re.search(r"Apache\s+License", text, re.I)
        and re.search(r"Version\s+2\.0,\s+January\s+2004", text, re.I)
    )
    if has_apache2 and not has_mit:
        return "Apache-2.0"
    if has_mit and not has_apache2:
        return "MIT"
    if has_mit and has_apache2:
        raise LicenseComplianceError("ambiguous dual license text requires explicit review")
    raise LicenseComplianceError("unrecognized or non-MIT/Apache-2.0 LICENSE file content")


def verify_repo_license(repo_dir: Path, source: UpstreamSource) -> str:
    """Verify the actual LICENSE file in `repo_dir` matches the allowlisted expected license."""
    validate_source_manifest(source)
    candidate_names = [source.license_file, "LICENSE", "LICENSE.txt", "LICENSE.md"]
    license_path: Path | None = None
    for name in candidate_names:
        p = repo_dir / name
        if p.is_file():
            license_path = p
            break
    if license_path is None:
        raise LicenseComplianceError(
            f"missing LICENSE file in {source.repo} ({repo_dir}); refusing import"
        )
    text = license_path.read_text(encoding="utf-8", errors="replace")
    detected = detect_license_text(text)
    if detected != source.license:
        raise LicenseComplianceError(
            f"license mismatch for {source.repo}: expected {source.license}, "
            f"detected {detected} in {license_path.name}"
        )
    return detected


# ---------------------------------------------------------------------------
# Deterministic PII & Secret Sanitizer
# ---------------------------------------------------------------------------

MAX_SAMPLE_CHARS = 12_000
MIN_SAMPLE_CHARS = 20

# Strict post-sanitization secret gate (strict superset of torture_benchmark.rs).
FORBIDDEN_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    ("openai_or_stripe_sk", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    (
        "private_key_pem",
        re.compile(r"BEGIN\s+(?:RSA|EC|DSA|OPENSSH|PGP)?\s*PRIVATE\s+KEY"),
    ),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
)

PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
AWS_KEY_ANY_RE = re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")
AWS_PRINCIPAL_ID_RE = re.compile(r"\b(AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b")
SK_KEY_RE = re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b")
GH_TOKEN_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
GOOGLE_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")
SLACK_TOKEN_RE = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
BEARER_RE = re.compile(r"\b(Bearer)\s+[A-Za-z0-9._~+/=-]{12,}", re.I)
BASIC_AUTH_RE = re.compile(r"\b(Basic)\s+[A-Za-z0-9+/=]{12,}")
AWS_ACCOUNT_ARN_RE = re.compile(r"(arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:)(\d{12})(:)")
SENSITIVE_KV_RE = re.compile(
    r'("?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|secret[_-]?key|client[_-]?secret|session[_-]?token|password|passwd|pwd|private[_-]?key)"?\s*[:=]\s*"?)([A-Za-z0-9+/=._-]{16,})("?)',
    re.I,
)

IPV4_RE = re.compile(
    r"(?<![\w/-])(?<!\d\.)((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\w.-])"
)
# Match full/compressed IPv6 literals with at least two colons and hex groups.
IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:])((?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{1,4})?)(?![0-9A-Fa-f:])"
)
EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24})(?![A-Za-z0-9-])"
)
DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9_@.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+([A-Za-z]{2,16}))(?![A-Za-z0-9_-])"
)

# RFC 5737 TEST-NET ranges for deterministic public IPv4 rewriting.
RFC5737_PREFIXES: tuple[str, ...] = ("192.0.2", "198.51.100", "203.0.113")

# Safe RFC 2606 / protocol / cloud-namespace domains kept intact so parser semantics remain authentic.
PRESERVED_DOMAIN_SUFFIXES: tuple[str, ...] = (
    "example.com",
    "example.net",
    "example.org",
    "example.edu",
    "example",
    "invalid",
    "test",
    "localhost",
    "local",
    "internal",
    "localdomain",
    "arpa",
    "amazonaws.com",
    "googleapis.com",
    "google.com",
    "microsoft.com",
    "microsoftonline.com",
    "windows.net",
    "office365.com",
    "azure.com",
    "w3.org",
    "xmlsoap.org",
    "okta.com",
    "oktapreview.com",
    "github.com",
    "githubusercontent.com",
    "cloudflare.com",
    "crowdstrike.com",
    "duo.com",
    "duosecurity.com",
    "snowflakecomputing.com",
    "databricks.com",
    "slack.com",
    "auth0.com",
    "onelogin.com",
    "salesforce.com",
    "zendesk.com",
    "zoom.us",
    "dropbox.com",
    "box.com",
    "docusign.com",
    "docusign.net",
    "notion.so",
    "asana.com",
    "atlassian.com",
    "mongodb.com",
    "snyk.io",
    "openai.com",
    "anthropic.com",
    "tailscale.com",
    "wiz.io",
    "zscaler.net",
    "zscaler.com",
    "sentinelone.net",
    "ubuntu.com",
    "debian.org",
    "redhat.com",
    "kernel.org",
    "k8s.io",
    "kubernetes.io",
)

# Common file/code extensions and non-TLD identifiers that look like `foo.ext` but are NOT domains.
NON_DOMAIN_TLDS: frozenset[str] = frozenset(
    {
        "exe", "dll", "sys", "drv", "msi", "bat", "cmd", "ps1", "vbs", "wsf", "scr",
        "sh", "bash", "zsh", "py", "pyc", "go", "rs", "js", "ts", "mjs", "cjs", "jsx", "tsx",
        "java", "class", "jar", "war", "php", "phtml", "asp", "aspx", "jsp", "cgi", "pl", "rb",
        "c", "h", "cpp", "hpp", "cs", "swift", "kt", "lua", "sql",
        "json", "jsonl", "ndjson", "xml", "xsl", "xsd", "html", "htm", "xhtml", "css", "scss",
        "yaml", "yml", "toml", "ini", "cfg", "conf", "cnf", "env", "properties",
        "log", "logs", "txt", "md", "rst", "csv", "tsv", "out", "err", "tmp", "bak", "old",
        "pid", "sock", "lock", "db", "sqlite", "mdb", "ldf", "mdf",
        "zip", "gz", "tgz", "bz2", "xz", "tar", "rar", "7z", "iso", "dmg", "pkg", "deb", "rpm",
        "png", "jpg", "jpeg", "gif", "bmp", "ico", "svg", "webp", "pdf", "doc", "docx", "xls", "xlsx", "ppt",
        "woff", "woff2", "ttf", "otf", "eot", "mp3", "mp4", "avi", "mov", "wav",
        "pem", "crt", "cer", "key", "pub", "pfx", "p12", "jks", "sig", "asc",
        "so", "dylib", "bin", "elf", "o", "a", "ko", "service", "socket", "target", "timer",
        "evtx", "etl", "reg", "lnk", "inf", "cat", "dmp", "pcap", "pcapng",
        "name", "type", "id", "uid", "ip", "port", "path", "url", "uri", "host", "user",
        "event", "events", "audit", "alert", "alerts", "activity", "logs", "flow", "dns",
        "http", "https", "tcp", "udp", "ssh", "tls", "ssl", "smb", "ftp", "smtp", "imap",
        "v1", "v2", "v3", "v4", "v5", "min", "map", "src", "dst", "req", "res", "resp",
        "get", "post", "put", "delete", "patch", "head", "options",
    }
)

REAL_TLDS: frozenset[str] = frozenset(
    {
        "com", "net", "org", "io", "co", "ai", "dev", "app", "cloud", "tech", "info", "biz",
        "edu", "gov", "mil", "int", "me", "tv", "cc", "xyz", "online", "site", "store",
        "us", "uk", "de", "fr", "nl", "es", "it", "ca", "au", "jp", "cn", "ru", "br", "in",
        "ch", "se", "no", "fi", "dk", "be", "at", "pl", "cz", "ie", "nz", "sg", "kr", "tw",
        "hk", "il", "za", "mx", "ar", "cl", "pt", "gr", "tr", "ua", "ro", "hu", "sk", "bg",
        "eu", "pro", "top", "club", "life", "world", "agency", "digital", "security", "systems",
        "network", "solutions", "services", "consulting", "group", "inc", "ltd",
    }
)


def _short_hash(value: str, length: int = 8) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()[:length]


def _is_safe_ipv4(addr: ipaddress.IPv4Address) -> bool:
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_unspecified:
        return True
    if addr.is_multicast:
        return True
    # RFC 5737 TEST-NET-1/2/3
    for net in (
        ipaddress.IPv4Network("192.0.2.0/24"),
        ipaddress.IPv4Network("198.51.100.0/24"),
        ipaddress.IPv4Network("203.0.113.0/24"),
    ):
        if addr in net:
            return True
    return False


def _rewrite_ipv4(match: re.Match[str]) -> str:
    raw = match.group(1)
    try:
        addr = ipaddress.IPv4Address(raw)
    except ValueError:
        return raw
    if _is_safe_ipv4(addr):
        return raw
    digest = hashlib.sha256(raw.encode("ascii")).digest()
    prefix = RFC5737_PREFIXES[digest[0] % len(RFC5737_PREFIXES)]
    host = (digest[1] % 253) + 1  # .1 .. .253
    return f"{prefix}.{host}"


def _is_safe_ipv6(addr: ipaddress.IPv6Address) -> bool:
    if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_private:
        return True
    if addr in ipaddress.IPv6Network("2001:db8::/32"):
        return True
    return False


def _rewrite_ipv6(match: re.Match[str]) -> str:
    raw = match.group(1)
    # Skip timestamps like 12:34:56 or MAC addresses (6 colon-separated 2-char hex pairs)
    if re.fullmatch(r"\d{2}:\d{2}:\d{2}", raw):
        return raw
    if re.fullmatch(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}", raw):
        return raw
    try:
        addr = ipaddress.IPv6Address(raw)
    except ValueError:
        return raw
    if _is_safe_ipv6(addr):
        return raw
    h = _short_hash(raw, 16)
    return f"2001:db8:{h[0:4]}:{h[4:8]}::{h[8:12]}"


def _is_preserved_domain(domain: str) -> bool:
    low = domain.lower().rstrip(".")
    for suffix in PRESERVED_DOMAIN_SUFFIXES:
        if low == suffix or low.endswith("." + suffix):
            return True
    return False


def _rewrite_email(match: re.Match[str]) -> str:
    local, domain = match.group(1), match.group(2)
    low_domain = domain.lower()
    if low_domain in ("example.com", "example.net", "example.org"):
        if re.fullmatch(r"(?:alice|bob|charlie|diana|eve|admin|root|test\d*|user-[0-9a-f]+|svc-[a-z0-9-]+)", local.lower()):
            return f"{local}@{low_domain}"
        return f"user-{_short_hash(local.lower(), 6)}@{low_domain}"
    return f"user-{_short_hash(f'{local}@{low_domain}'.lower(), 6)}@corp-{_short_hash(low_domain, 4)}.example.com"


def _rewrite_domain(match: re.Match[str]) -> str:
    domain = match.group(1)
    tld = match.group(2).lower()
    if tld in NON_DOMAIN_TLDS or tld not in REAL_TLDS:
        return domain
    if _is_preserved_domain(domain):
        return domain
    # Avoid rewriting Java/Python/XML dotted package namespaces like `com.foo.bar`
    first_label = domain.split(".", 1)[0].lower()
    if first_label in ("com", "org", "net", "io", "java", "javax", "sun", "system", "microsoft"):
        return domain
    return f"host-{_short_hash(domain.lower(), 6)}.example.net"


def sanitize_sample(raw: str) -> str:
    """Deterministically sanitize a raw log sample (zero real secrets, zero public IPs/PII)."""
    text = raw.replace("\x00", "").strip()
    if not text:
        return ""
    if len(text) > MAX_SAMPLE_CHARS:
        text = text[:MAX_SAMPLE_CHARS]

    # 1. Secrets and credentials first.
    text = PEM_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    text = AWS_KEY_ANY_RE.sub(
        lambda m: f"SYNTHKEY{_short_hash(m.group(0), 12).upper()}", text
    )
    text = AWS_PRINCIPAL_ID_RE.sub(
        lambda m: f"{m.group(1)}0000{_short_hash(m.group(0), 12).upper()}", text
    )
    text = SK_KEY_RE.sub(lambda m: f"synth_key_{_short_hash(m.group(0), 10)}", text)
    text = GH_TOKEN_RE.sub(lambda m: f"synth_gh_{_short_hash(m.group(0), 10)}", text)
    text = GOOGLE_KEY_RE.sub(lambda m: f"synth_gapi_{_short_hash(m.group(0), 10)}", text)
    text = SLACK_TOKEN_RE.sub(lambda m: f"synth_slack_{_short_hash(m.group(0), 10)}", text)
    text = JWT_RE.sub(lambda m: f"synth_jwt_{_short_hash(m.group(0), 10)}", text)
    text = BEARER_RE.sub(r"\1 synth_bearer_token", text)
    text = BASIC_AUTH_RE.sub(r"\1 synth_basic_token", text)
    text = AWS_ACCOUNT_ARN_RE.sub(r"\g<1>000011112222\g<3>", text)
    text = SENSITIVE_KV_RE.sub(
        lambda m: f"{m.group(1)}synth_secret_{_short_hash(m.group(2), 8)}{m.group(3)}",
        text,
    )

    # 2. Emails before bare domains.
    text = EMAIL_RE.sub(_rewrite_email, text)

    # 3. Public IPv4 & IPv6 -> RFC 5737 / RFC 3849.
    text = IPV4_RE.sub(_rewrite_ipv4, text)
    text = IPV6_RE.sub(_rewrite_ipv6, text)

    # 4. Non-allowlisted public domains -> RFC 2606 *.example.net.
    text = DOMAIN_RE.sub(_rewrite_domain, text)

    return text


def find_secret_violations(text: str) -> list[str]:
    """Return names of any forbidden secret patterns still present in `text`."""
    hits: list[str] = []
    for name, pattern in FORBIDDEN_SECRET_PATTERNS:
        if pattern.search(text):
            hits.append(name)
    return hits


def assert_no_secrets(text: str, context: str = "") -> None:
    hits = find_secret_violations(text)
    if hits:
        raise SecretHygieneError(
            f"secret hygiene violation ({', '.join(hits)}) in {context or 'sample'}"
        )


# ---------------------------------------------------------------------------
# Format, Category, and OCSF Taxonomy Inference
# ---------------------------------------------------------------------------

APACHE_COMBINED_RE = re.compile(
    r'^\S+\s+\S+\s+\S+\s+\[[^\]]+\]\s+"[A-Z]+\s+[^"]+"\s+\d{3}\s+(?:\d+|-)\s+"[^"]*"\s+"[^"]*"'
)
APACHE_COMMON_RE = re.compile(
    r'^\S+\s+\S+\s+\S+\s+\[[^\]]+\]\s+"[A-Z]+\s+[^"]+"\s+\d{3}\s+(?:\d+|-)\s*$'
)
APACHE_ERROR_RE = re.compile(
    r"^\[(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
)
SYSLOG_RE = re.compile(
    r"^(?:<\d{1,3}>)?(?:(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|1?\s*\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
)
KV_PAIR_RE = re.compile(r'(?:^|\s)[A-Za-z_][A-Za-z0-9_.-]*=(?:"[^"]*"|\S+)')


def infer_expected_format(samples: Sequence[str], hint: str | None = None) -> str:
    """Infer `ocsf-forge` `DetectedFormat` tag from sanitized raw samples."""
    if hint in SUPPORTED_FORMATS:
        return hint
    if not samples:
        return "unstructured_text"

    n = len(samples)
    json_ok = 0
    xml_ok = 0
    cef_ok = 0
    leef_ok = 0
    apache_comb = 0
    apache_comm = 0
    apache_err = 0
    syslog_ok = 0
    kv_ok = 0
    section_kv_ok = 0
    csv_ok = 0

    for s in samples:
        st = s.strip()
        if "\n" in st and len(re.findall(r"(?m)^[ \t]*[A-Za-z][A-Za-z0-9 _.-]{1,40}(?:=|:[\t ]+)\S+", st)) >= 4:
            section_kv_ok += 1
            continue
        if st.startswith("{") and st.endswith("}"):
            try:
                obj = json.loads(st)
                if isinstance(obj, dict):
                    json_ok += 1
                    continue
            except ValueError:
                pass
        if st.startswith("<") and st.endswith(">") and ("</" in st or "/>" in st):
            xml_ok += 1
            continue
        if "CEF:" in st[:80]:
            cef_ok += 1
            continue
        if "LEEF:" in st[:80]:
            leef_ok += 1
            continue
        if APACHE_COMBINED_RE.match(st):
            apache_comb += 1
            continue
        if APACHE_COMMON_RE.match(st):
            apache_comm += 1
            continue
        if APACHE_ERROR_RE.match(st):
            apache_err += 1
            continue
        if len(KV_PAIR_RE.findall(st)) >= 4 and not SYSLOG_RE.match(st):
            kv_ok += 1
            continue
        if SYSLOG_RE.match(st):
            syslog_ok += 1
            continue
        if st.count(",") >= 5 and "=" not in st[:40]:
            csv_ok += 1

    threshold = max(1, int(n * 0.7))
    if section_kv_ok >= threshold:
        return "section_kv"
    if json_ok >= threshold:
        return "json"
    if xml_ok >= threshold:
        return "xml"
    if cef_ok >= threshold:
        return "cef"
    if leef_ok >= threshold:
        return "leef"
    if apache_comb >= threshold:
        return "apache_combined"
    if apache_comm >= threshold:
        return "apache_common"
    if apache_err >= threshold:
        return "apache_error"
    if kv_ok >= threshold:
        return "key_value"
    if syslog_ok >= threshold:
        return "syslog"
    if csv_ok >= threshold:
        return "csv"
    return "unstructured_text"


def infer_category(fmt: str, text_hint: str) -> str:
    """Assign one of the 5 canonical torture benchmark categories."""
    low = text_hint.lower()
    if fmt == "xml":
        return "cat2_nasty_xml"
    if fmt == "json":
        return "cat3_nested_polymorphic_json"
    if fmt in ("syslog", "cef", "leef"):
        return "cat1_syslog_network"
    if fmt == "key_value":
        if any(k in low for k in ("nginx", "apache", "http", "web", "proxy", "alb", "s3")):
            return "cat4_web_cloud_tabular"
        return "cat1_syslog_network"
    if fmt in ("apache_combined", "apache_common", "apache_error", "nginx_combined", "csv"):
        return "cat4_web_cloud_tabular"
    if any(k in low for k in ("nginx", "apache", "iis", "http", "proxy", "cloudfront", "waf", "vpc", "flow")):
        return "cat4_web_cloud_tabular"
    if any(k in low for k in ("firewall", "iptables", "mikrotik", "cisco", "forti", "pfsense", "ssh", "syslog", "ipsec", "dns", "bind")):
        return "cat1_syslog_network"
    return "cat5_hostile_dirty_drift"


def infer_ocsf_classes_and_fields(
    name_hint: str, samples: Sequence[str]
) -> tuple[list[int], list[str]]:
    """Map vendor/log-type semantics to realistic OCSF 1.x class_uids and required fields."""
    low = re.sub(r"[:/\-.]+", "_", name_hint.lower())
    sample_blob = "\n".join(samples[:4]).lower()

    # Detection / security finding feeds
    if any(
        k in low
        for k in (
            "guardduty",
            "securityfinding",
            "detection",
            "alert",
            "incident",
            "canary",
            "orca",
            "upwind",
            "socradar",
            "suricata_alert",
            "modsecurity",
            "coraza",
            "waf",
        )
    ):
        if "waf" in low or "coraza" in low or "modsecurity" in low:
            return [4002], ["time", "src_endpoint.ip", "http_request.http_method"]
        return [2004], ["time", "finding_info.title"]

    # DNS feeds
    if any(k in low for k in ("dns", "bind9", "umbrella", "adguard", "named", "route53")):
        return [4003], ["time", "query.hostname", "src_endpoint.ip"]

    # Network / Firewall / VPN / Flow / Zeek / Suricata (check before generic host names like proxmox)
    if any(
        k in low
        for k in (
            "firewall",
            "iptables",
            "mikrotik",
            "cisco_asa",
            "cisco_sfw",
            "cisco_nvm",
            "cisco_cloud_security",
            "cisco_sdwan",
            "pfsense",
            "opnsense",
            "forti",
            "charon",
            "ipsec",
            "vpc",
            "flow",
            "zeek",
            "bro_conn",
            "suricata",
            "netflow",
            "tailscale",
        )
    ):
        return [4001], ["time", "src_endpoint.ip", "dst_endpoint.ip"]

    # Process / EDR / Sysmon / Auditd / Osquery / Kunai
    if any(
        k in low
        for k in (
            "sysmon",
            "auditd",
            "laurel",
            "kunai",
            "crowdstrike",
            "carbonblack",
            "sentinelone",
            "defender",
            "osquery",
            "isovalent",
            "process",
        )
    ):
        if "crowdstrike" in low or "sysmon" in low:
            return [1007, 4001], ["time", "process.name"]
        return [1007], ["time", "process.name"]

    # Windows Event XML (Security + Process / Auth)
    if any(k in low for k in ("windows_xml", "xmlwineventlog", "microsoft_windows")):
        return [3002, 1007], ["time", "device.hostname"]

    # Authentication / SSO / SSH / Identity / Mail auth / Password managers
    if any(
        k in low
        for k in (
            "signin",
            "login",
            "auth",
            "okta",
            "onelogin",
            "duo",
            "sshd",
            "dropbear",
            "endlessh",
            "cowrie",
            "dovecot",
            "exim",
            "postfix",
            "vaultwarden",
            "onepassword",
            "authelia",
            "authentik",
            "teleport",
            "proxmox",
            "webmin",
            "mariadb",
            "mysql",
            "pgsql",
            "postgres",
            "supavisor",
            "gitea",
            "grafana",
            "paperless",
            "mealie",
            "calibre",
            "jellyseerr",
            "ispconfig",
            "pureftpd",
            "sftpgo",
            "vsftpd",
            "crushftp",
            "linux_secure",
            "windows_security",
        )
    ):
        if "okta" in low or "duo_admin" in low or "aad" in low:
            return [3002, 6003], ["time", "user.name", "src_endpoint.ip"]
        return [3002], ["time", "user.name", "src_endpoint.ip"]

    # HTTP / Web / Proxy / CDN / Load Balancer
    if any(
        k in low
        for k in (
            "apache",
            "nginx",
            "caddy",
            "traefik",
            "haproxy",
            "iis",
            "http",
            "web",
            "proxy",
            "zscaler",
            "cloudflare_http",
            "cloudfront",
            "alb",
            "s3",
            "npmplus",
            "cpanel",
            "romm",
            "ntfy",
            "gotify",
            "baikal",
            "plex",
            "couchdb",
            "filebrowser",
            "litellm",
            "splunkd_ui",
            "zoneminder",
        )
    ):
        return [4002], ["time", "src_endpoint.ip", "http_request.http_method"]

    # Email security / messaging
    if any(k in low for k in ("proofpoint", "sublime", "gmail", "messagetrace", "exchange")):
        return [4009], ["time", "src_endpoint.ip"]

    # Cloud / SaaS / API / Audit / DB admin / Hypervisor
    if any(
        k in low
        for k in (
            "cloudtrail",
            "audit",
            "activity",
            "azure",
            "gcp",
            "github",
            "gitlab",
            "gsuite",
            "o365",
            "microsoft365",
            "slack",
            "box",
            "dropbox",
            "docusign",
            "notion",
            "asana",
            "atlassian",
            "salesforce",
            "zendesk",
            "zoom",
            "snyk",
            "snowflake",
            "databricks",
            "mongodb",
            "netskope",
            "intune",
            "openai",
            "anthropic",
            "bedrock",
            "eks",
            "kubernetes",
            "k8s",
            "wiz",
            "tines",
            "pushsecurity",
            "axonius",
            "cloudflare",
            "vmw_syslog",
            "linux_messages",
        )
    ):
        return [6003], ["time", "api.operation"]

    # Fallback inspection of sample payload text
    if any(k in sample_blob for k in ("http/1.", "http/2", '"method"', "user-agent", "status_code")):
        return [4002], ["time", "src_endpoint.ip"]
    if any(k in sample_blob for k in ("login", "password", "authentication", "sshd", "logon")):
        return [3002], ["time", "src_endpoint.ip"]
    if any(k in sample_blob for k in ("src_ip", "dst_ip", "proto=", "drop", "accept", "dport=")):
        return [4001], ["time", "src_endpoint.ip"]
    return [6003], ["time"]


# ---------------------------------------------------------------------------
# Diverse Sample Deduplication & Selection
# ---------------------------------------------------------------------------


def _structural_signature(sample: str) -> str:
    """Compute a coarse structural key so sample selection maximizes event-shape diversity."""
    s = sample.strip()
    if s.startswith("{") and s.endswith("}"):
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                keys = sorted(obj.keys())[:12]
                disc = ""
                for dk in (
                    "eventName",
                    "event_type",
                    "eventType",
                    "action",
                    "operationName",
                    "Operation",
                    "type",
                    "name",
                    "EventID",
                    "category",
                    "level",
                    "logger",
                    "method",
                ):
                    val = obj.get(dk)
                    if isinstance(val, (str, int)):
                        disc = f"{dk}={val}"
                        break
                return f"json:{disc}:{','.join(keys)}"
        except ValueError:
            pass
    if s.startswith("<"):
        m = re.search(r"<EventID[^>]*>(\d+)</EventID>", s)
        if m:
            return f"xml:eid={m.group(1)}"
    # Collapse digits/hex for line logs to group identical templates.
    skeleton = re.sub(r"\b[0-9a-fA-F]{6,}\b", "<HEX>", s[:120])
    skeleton = re.sub(r"\d+", "<N>", skeleton)
    return f"line:{skeleton}"


def select_diverse_samples(
    raw_samples: Iterable[str],
    *,
    max_samples: int,
    min_samples: int,
    context: str = "",
) -> list[str]:
    """Sanitize, deduplicate, secret-check, and select maximally diverse samples."""
    seen_exact: set[str] = set()
    by_sig: dict[str, list[str]] = {}

    for raw in raw_samples:
        cleaned = sanitize_sample(raw)
        if len(cleaned) < MIN_SAMPLE_CHARS:
            continue
        if cleaned in seen_exact:
            continue
        # Drop truncated / broken JSON objects caused by length clipping (e.g. >12 KiB single event)
        stripped = cleaned.strip()
        if stripped.startswith("{") and not stripped.endswith("}"):
            continue
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                json.loads(stripped)
            except ValueError:
                continue
        # Drop binary-looking lines with high non-printable ratio
        non_printable = sum(1 for ch in cleaned if ord(ch) < 32 and ch not in "\t\n\r")
        if non_printable > 0:
            continue
        # Hard secret hygiene gate (rejects any sample still triggering a secret regex)
        if find_secret_violations(cleaned):
            continue
        seen_exact.add(cleaned)
        sig = _structural_signature(cleaned)
        by_sig.setdefault(sig, []).append(cleaned)

    if len(seen_exact) < min_samples:
        return []

    # Round-robin across structural signatures (sorted deterministically) for maximum variety.
    selected: list[str] = []
    buckets = [by_sig[k] for k in sorted(by_sig.keys())]
    idx = 0
    while len(selected) < max_samples:
        added_in_round = False
        for bucket in buckets:
            if idx < len(bucket):
                selected.append(bucket[idx])
                added_in_round = True
                if len(selected) >= max_samples:
                    break
        if not added_in_round:
            break
        idx += 1

    # Final defensive assertion across all selected samples.
    for sample in selected:
        assert_no_secrets(sample, context=context)
    return selected


# ---------------------------------------------------------------------------
# Feed Record Model
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class ExtractedFeed:
    id: str
    category: str
    vendor: str
    description: str
    expected_format: str
    expected_class_uids: list[int]
    required_ocsf_fields: list[str]
    samples: list[str]
    source_repo: str
    source_license: str
    source_commit: str
    source_path: str

    def to_corpus_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "category": self.category,
            "vendor": self.vendor,
            "description": self.description,
            "expected_format": self.expected_format,
            "expected_class_uids": self.expected_class_uids,
            "required_ocsf_fields": self.required_ocsf_fields,
            "source_repo": self.source_repo,
            "source_license": self.source_license,
            "source_commit": self.source_commit,
            "source_path": self.source_path,
            "samples": self.samples,
        }


def slugify_id(prefix: str, raw_name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", raw_name.lower()).strip("_")
    slug = re.sub(r"_+", "_", slug)
    full = f"{prefix}_{slug}" if slug else f"{prefix}_feed"
    full = full[:78].rstrip("_")
    if not SAFE_FEED_ID_RE.match(full):
        full = f"{prefix}_{_short_hash(raw_name, 10)}"
    return full


def titleize_vendor(raw_name: str) -> str:
    cleaned = re.sub(r"[-_./]+", " ", raw_name).strip()
    return " ".join(w.upper() if len(w) <= 3 and w.isalpha() else w.capitalize() for w in cleaned.split())


# ---------------------------------------------------------------------------
# Extractor 1: crowdsecurity/hub (MIT)
# ---------------------------------------------------------------------------


def extract_crowdsec(
    repo_dir: Path,
    source: UpstreamSource,
    *,
    tier: str,
    max_samples: int,
    min_samples: int,
) -> list[ExtractedFeed]:
    """Extract raw log feeds from `crowdsecurity/hub` parser `.tests/` directories."""
    tests_root = repo_dir / ".tests"
    if not tests_root.is_dir():
        return []

    # Map parser stem -> (author, description, parser_rel_path)
    parser_meta: dict[str, tuple[str, str, str]] = {}
    for stage in ("s01-parse", "s00-raw"):
        stage_dir = repo_dir / "parsers" / stage
        if not stage_dir.is_dir():
            continue
        for yml in sorted(stage_dir.glob("*/*.yaml")):
            txt = yml.read_text(encoding="utf-8", errors="replace")
            desc_m = re.search(r'^description:\s*["\']?([^\n"\']+)', txt, re.M)
            desc = desc_m.group(1).strip() if desc_m else f"CrowdSec parser for {yml.stem}"
            parser_meta[yml.stem] = (
                yml.parent.name,
                desc,
                str(yml.relative_to(repo_dir)),
            )

    feeds: list[ExtractedFeed] = []
    # In curated tier, only inspect official parser test suites; in full tier, include all .tests/* dirs.
    candidate_dirs: list[Path] = []
    if tier == "curated":
        for stem in sorted(parser_meta.keys()):
            tdir = tests_root / stem
            if tdir.is_dir():
                candidate_dirs.append(tdir)
    else:
        for d in sorted(tests_root.iterdir()):
            if d.is_dir():
                candidate_dirs.append(d)

    for tdir in candidate_dirs:
        name = tdir.name
        log_files = sorted(f for f in tdir.rglob("*.log") if f.is_file())
        if not log_files:
            continue
        raw_lines: list[str] = []
        for lf in log_files:
            try:
                content = lf.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for line in content.splitlines():
                if line.strip():
                    raw_lines.append(line)
            if len(raw_lines) >= max_samples * 12:
                break

        feed_id = slugify_id("crowdsec", name)
        samples = select_diverse_samples(
            raw_lines, max_samples=max_samples, min_samples=min_samples, context=feed_id
        )
        if not samples:
            continue

        author, meta_desc, rel_path = parser_meta.get(
            name, ("crowdsecurity", f"CrowdSec Hub test suite for {name}", f".tests/{name}")
        )
        fmt = infer_expected_format(samples)
        cat = infer_category(fmt, f"{name} {meta_desc}")
        class_uids, req_fields = infer_ocsf_classes_and_fields(f"{name} {meta_desc}", samples)
        vendor_label = titleize_vendor(name.removesuffix("-logs").removesuffix("_logs"))
        feeds.append(
            ExtractedFeed(
                id=feed_id,
                category=cat,
                vendor=f"{vendor_label} (CrowdSec Hub)",
                description=f"Sanitized real-world logs imported from crowdsecurity/hub ({author}/{name}): {meta_desc[:140]}.",
                expected_format=fmt,
                expected_class_uids=class_uids,
                required_ocsf_fields=req_fields,
                samples=samples,
                source_repo=source.repo,
                source_license=source.license,
                source_commit=source.commit,
                source_path=rel_path,
            )
        )
    return feeds


# ---------------------------------------------------------------------------
# Extractor 2: panther-labs/panther-analysis (Apache-2.0) — Stdlib YAML Parser
# ---------------------------------------------------------------------------


def _strip_trailing_json_commas(text: str) -> str:
    """Remove trailing commas before `}` or `]` outside quoted strings."""
    out: list[str] = []
    in_str = False
    escape = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] in "}]":
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _parse_yaml_scalar(raw: str) -> Any:
    s = raw.strip()
    if not s or s in ("null", "Null", "NULL", "~"):
        return None
    if s in ("true", "True", "TRUE"):
        return True
    if s in ("false", "False", "FALSE"):
        return False
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        if s.startswith('"'):
            try:
                return json.loads(s)
            except ValueError:
                return s[1:-1]
        return s[1:-1].replace("''", "'")
    if s.startswith("{") or s.startswith("["):
        try:
            return json.loads(_strip_trailing_json_commas(s))
        except ValueError:
            return s
    # Strip trailing inline comment for unquoted scalars.
    if " #" in s:
        s = s.split(" #", 1)[0].strip()
    try:
        if re.fullmatch(r"-?\d+", s):
            return int(s)
        if re.fullmatch(r"-?\d+\.\d+(?:[eE][+-]?\d+)?", s):
            return float(s)
    except ValueError:
        pass
    return s


def _parse_yaml_block(lines: Sequence[str], start: int, base_indent: int) -> tuple[Any, int]:
    """Minimal stdlib YAML block parser for Panther `Tests[].Log` nested dicts/lists."""
    n = len(lines)
    # Advance to first meaningful line at >= base_indent.
    i = start
    while i < n:
        stripped = lines[i].strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        break
    if i >= n:
        return None, i

    first_indent = len(lines[i]) - len(lines[i].lstrip(" "))
    if first_indent < base_indent:
        return None, i

    # Detect JSON-like flow object `{ ... }` spanning multiple lines.
    first_stripped = lines[i].strip()
    if first_stripped.startswith("{"):
        buf: list[str] = []
        depth = 0
        in_str = False
        esc = False
        j = i
        while j < n:
            line = lines[j]
            buf.append(line)
            for ch in line:
                if in_str:
                    if esc:
                        esc = False
                    elif ch == "\\":
                        esc = True
                    elif ch == '"':
                        in_str = False
                else:
                    if ch == '"':
                        in_str = True
                    elif ch == "{":
                        depth += 1
                    elif ch == "}":
                        depth -= 1
            j += 1
            if depth <= 0:
                break
        blob = _strip_trailing_json_commas("\n".join(buf))
        try:
            return json.loads(blob), j
        except ValueError:
            return None, j

    # Sequence block (`- item`).
    if first_stripped.startswith("- ") or first_stripped == "-":
        items: list[Any] = []
        while i < n:
            raw_line = lines[i]
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                i += 1
                continue
            indent = len(raw_line) - len(raw_line.lstrip(" "))
            if indent < first_indent:
                break
            if indent > first_indent or not (stripped.startswith("- ") or stripped == "-"):
                break
            after = stripped[2:].strip() if stripped.startswith("- ") else ""
            if not after:
                val, i = _parse_yaml_block(lines, i + 1, indent + 1)
                items.append(val)
            elif ":" in after and not after.startswith(("{", "[", '"', "'")):
                # Inline dict item starting on `- key: val`
                k, _, v = after.partition(":")
                k = k.strip().strip("'\"")
                v_s = v.strip()
                item_dict: dict[str, Any] = {}
                if v_s:
                    item_dict[k] = _parse_yaml_scalar(v_s)
                    i += 1
                else:
                    val, i = _parse_yaml_block(lines, i + 1, indent + 2)
                    item_dict[k] = val
                # Consume any sibling keys indented under `- `
                while i < n:
                    s2 = lines[i].strip()
                    if not s2 or s2.startswith("#"):
                        i += 1
                        continue
                    ind2 = len(lines[i]) - len(lines[i].lstrip(" "))
                    if ind2 <= indent or s2.startswith("- "):
                        break
                    sub_map, i = _parse_yaml_block(lines, i, ind2)
                    if isinstance(sub_map, dict):
                        item_dict.update(sub_map)
                    break
                items.append(item_dict)
            else:
                items.append(_parse_yaml_scalar(after))
                i += 1
        return items, i

    # Mapping block (`key: value`).
    mapping: dict[str, Any] = {}
    while i < n:
        raw_line = lines[i]
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent < first_indent:
            break
        if indent > first_indent:
            i += 1
            continue
        if stripped.startswith("- "):
            break
        if ":" not in stripped:
            i += 1
            continue
        # Split on first `: ` or trailing `:` outside quotes.
        m_kv = re.match(r'^("[^"]+"|\'[^\']+\'|[^:]+?):(?:\s+(.*))?$', stripped)
        if not m_kv:
            i += 1
            continue
        key = m_kv.group(1).strip().strip("'\"")
        val_part = (m_kv.group(2) or "").strip()
        if val_part in ("|", "|-", ">", ">-"):
            # Multiline block scalar
            i += 1
            block_lines: list[str] = []
            scalar_indent: int | None = None
            while i < n:
                rl = lines[i]
                if not rl.strip():
                    block_lines.append("")
                    i += 1
                    continue
                ind_s = len(rl) - len(rl.lstrip(" "))
                if ind_s <= indent:
                    break
                if scalar_indent is None:
                    scalar_indent = ind_s
                block_lines.append(rl[scalar_indent:])
                i += 1
            joiner = "\n" if val_part.startswith("|") else " "
            mapping[key] = joiner.join(block_lines).strip()
        elif val_part:
            mapping[key] = _parse_yaml_scalar(val_part)
            i += 1
        else:
            val, i = _parse_yaml_block(lines, i + 1, indent + 1)
            mapping[key] = val
    return mapping, i


def parse_panther_rule_yaml(text: str) -> tuple[list[str], list[dict[str, Any]]]:
    """Extract `(log_types, log_events)` from a Panther rule YAML using Python stdlib only."""
    log_types: list[str] = []
    m_lt = re.search(r"^LogTypes:\s*\n((?:[ \t]+-[ \t]+.+\n)+)", text, re.M)
    if m_lt:
        for line in m_lt.group(1).splitlines():
            item = line.strip().lstrip("-").strip().strip("'\"")
            if item and not item.startswith("#"):
                log_types.append(item)

    lines = text.splitlines()
    events: list[dict[str, Any]] = []
    in_tests = False
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        stripped = line.strip()
        if not in_tests:
            if stripped == "Tests:":
                in_tests = True
            i += 1
            continue
        # Exit Tests: when another top-level key starts at column 0.
        if stripped and not line.startswith((" ", "\t", "#")) and ":" in stripped:
            in_tests = False
            i += 1
            continue
        m_log = re.match(r"^(\s+)(?:-\s+)?Log:\s*(.*)$", line)
        if m_log:
            log_indent = len(m_log.group(1))
            inline_val = m_log.group(2).strip()
            if inline_val:
                parsed = _parse_yaml_scalar(inline_val)
                i += 1
            else:
                parsed, i = _parse_yaml_block(lines, i + 1, log_indent + 1)
            if isinstance(parsed, dict) and parsed:
                events.append(parsed)
            continue
        i += 1
    return log_types, events


def _strip_panther_enrichment(event: dict[str, Any]) -> dict[str, Any]:
    """Remove Panther-injected `p_*` metadata keys so only authentic vendor JSON remains."""
    cleaned = {k: v for k, v in event.items() if not str(k).startswith("p_")}
    return cleaned


def extract_panther(
    repo_dir: Path,
    source: UpstreamSource,
    *,
    tier: str,
    max_samples: int,
    min_samples: int,
) -> list[ExtractedFeed]:
    """Extract real vendor JSON event feeds from `panther-labs/panther-analysis` rules."""
    rules_root = repo_dir / "rules"
    if not rules_root.is_dir():
        return []

    by_logtype: dict[str, list[str]] = {}
    first_path: dict[str, str] = {}

    for yml in sorted(rules_root.rglob("*.yml")):
        try:
            txt = yml.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "Tests:" not in txt or "Log:" not in txt:
            continue
        log_types, events = parse_panther_rule_yaml(txt)
        if not events:
            continue
        rel_dir = str(yml.parent.relative_to(repo_dir))
        default_lt = log_types[0] if len(log_types) == 1 else yml.parent.name.removesuffix("_rules")
        for ev in events:
            lt = ev.get("p_log_type")
            if not isinstance(lt, str) or not lt.strip():
                lt = default_lt
            raw_vendor = _strip_panther_enrichment(ev)
            if len(raw_vendor) < 3:
                continue
            serialized = json.dumps(raw_vendor, separators=(",", ":"), sort_keys=True)
            by_logtype.setdefault(lt, []).append(serialized)
            first_path.setdefault(lt, rel_dir)

    feeds: list[ExtractedFeed] = []
    for lt in sorted(by_logtype.keys()):
        # Skip synthetic OCSF/Panther-internal meta log types.
        if lt.startswith(("OCSF.", "Panther.")):
            continue
        feed_id = slugify_id("panther", lt)
        samples = select_diverse_samples(
            by_logtype[lt], max_samples=max_samples, min_samples=min_samples, context=feed_id
        )
        if not samples:
            continue
        fmt = infer_expected_format(samples, hint="json")
        cat = infer_category(fmt, lt)
        class_uids, req_fields = infer_ocsf_classes_and_fields(lt, samples)
        vendor_label = lt.replace(".", " ")
        feeds.append(
            ExtractedFeed(
                id=feed_id,
                category=cat,
                vendor=f"{vendor_label} (Panther Analysis)",
                description=(
                    f"Sanitized authentic {lt} JSON telemetry extracted from "
                    f"panther-labs/panther-analysis detection rule unit tests (Apache-2.0)."
                ),
                expected_format=fmt,
                expected_class_uids=class_uids,
                required_ocsf_fields=req_fields,
                samples=samples,
                source_repo=source.repo,
                source_license=source.license,
                source_commit=source.commit,
                source_path=first_path.get(lt, "rules"),
            )
        )
    return feeds


# ---------------------------------------------------------------------------
# Extractor 3: tenzir/library (Apache-2.0)
# ---------------------------------------------------------------------------


def _extract_json_documents(text: str) -> list[str]:
    """Parse single JSON, JSON array, NDJSON, or concatenated pretty JSON objects."""
    decoder = json.JSONDecoder()
    idx = 0
    n = len(text)
    docs: list[str] = []
    while idx < n:
        while idx < n and text[idx] in " \t\r\n":
            idx += 1
        if idx >= n:
            break
        try:
            obj, end = decoder.raw_decode(text, idx)
        except ValueError:
            break
        idx = end
        if isinstance(obj, dict) and len(obj) >= 2:
            docs.append(json.dumps(obj, separators=(",", ":"), sort_keys=True))
        elif isinstance(obj, list):
            for elem in obj:
                if isinstance(elem, dict) and len(elem) >= 2:
                    docs.append(json.dumps(elem, separators=(",", ":"), sort_keys=True))
    return docs


XML_EVENT_RE = re.compile(r"<Event\b[\s\S]*?</Event>")


def _extract_samples_from_file(path: Path) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    stripped = text.strip()
    if not stripped:
        return []
    if path.suffix == ".xml" or stripped.startswith("<Event"):
        events = XML_EVENT_RE.findall(stripped)
        if events:
            return [" ".join(e.splitlines()).strip() for e in events]
        return [" ".join(stripped.splitlines()).strip()]
    if stripped.startswith(("{", "[")):
        docs = _extract_json_documents(stripped)
        if docs:
            return docs
    return [line.strip() for line in stripped.splitlines() if line.strip() and not line.startswith("#")]


def extract_tenzir(
    repo_dir: Path,
    source: UpstreamSource,
    *,
    tier: str,
    max_samples: int,
    min_samples: int,
) -> list[ExtractedFeed]:
    """Extract raw vendor test fixtures from `tenzir/library` `<pkg>/tests/inputs/*`."""
    skip_pkgs = {"tenzir", "truepattern", "demo", "harfanglab"}
    skip_suffixes = {".pcap", ".gz", ".zip", ".png", ".bin", ".parquet", ".md", ".tql"}

    grouped: dict[tuple[str, str], list[str]] = {}
    grouped_paths: dict[tuple[str, str], str] = {}

    for inp in sorted(repo_dir.rglob("tests/inputs/*")):
        if not inp.is_file() or inp.suffix.lower() in skip_suffixes:
            continue
        rel = inp.relative_to(repo_dir)
        pkg = rel.parts[0]
        if pkg in skip_pkgs or pkg.startswith("."):
            continue
        # Group into crisp vendor/stream buckets (e.g. microsoft/xml, suricata/eve, zeek/network).
        if pkg == "microsoft" and inp.suffix.lower() == ".xml":
            stream = "windows_xml"
        elif pkg == "suricata":
            stream = "eve_json" if tier == "curated" else inp.stem
        elif pkg == "zeek":
            stream = "network_json" if tier == "curated" else inp.stem
        elif pkg == "cloudflare":
            stream = "audit_http_json"
        elif pkg == "amazon":
            stream = "cloudwatch_vpcflow"
        elif pkg == "zscaler":
            stream = "zia_web"
        elif pkg == "kunai":
            stream = "linux_ebpf"
        else:
            stream = "events"

        key = (pkg, stream)
        samples = _extract_samples_from_file(inp)
        if samples:
            grouped.setdefault(key, []).extend(samples)
            grouped_paths.setdefault(key, str(rel.parent))

    feeds: list[ExtractedFeed] = []
    for (pkg, stream) in sorted(grouped.keys()):
        feed_id = slugify_id("tenzir", f"{pkg}_{stream}")
        samples = select_diverse_samples(
            grouped[(pkg, stream)],
            max_samples=max_samples,
            min_samples=min_samples,
            context=feed_id,
        )
        if not samples:
            continue
        fmt = infer_expected_format(samples)
        cat = infer_category(fmt, f"{pkg} {stream}")
        class_uids, req_fields = infer_ocsf_classes_and_fields(f"{pkg}_{stream}", samples)
        feeds.append(
            ExtractedFeed(
                id=feed_id,
                category=cat,
                vendor=f"{titleize_vendor(pkg)} {titleize_vendor(stream)} (Tenzir Library)",
                description=(
                    f"Sanitized real vendor test fixtures imported from tenzir/library "
                    f"({pkg}/{stream}, Apache-2.0)."
                ),
                expected_format=fmt,
                expected_class_uids=class_uids,
                required_ocsf_fields=req_fields,
                samples=samples,
                source_repo=source.repo,
                source_license=source.license,
                source_commit=source.commit,
                source_path=grouped_paths[(pkg, stream)],
            )
        )
    return feeds


# ---------------------------------------------------------------------------
# Extractor 4: splunk/attack_data (Apache-2.0) — Local & Bounded LFS Stream
# ---------------------------------------------------------------------------

SPLUNK_CURATED_SOURCETYPES: tuple[str, ...] = (
    "XmlWinEventLog",
    "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
    "sysmon:linux",
    "auditd",
    "cisco:asa",
    "cisco:cloud_security:firewall",
    "cisco:sfw:estreamer",
    "cisco:isovalent:processExec",
    "vmw-syslog",
    "nginx:plus:kv",
    "iis",
    "aws:cloudtrail:lake",
    "o365:management:activity",
    "osquery:results",
    "linux_messages_syslog",
)

LFS_STREAM_MAX_BYTES = 98_304  # 96 KiB bounded slice per file


SAFE_REL_PATH_RE = re.compile(r"^[A-Za-z0-9._/\-]+$")


def _is_lfs_pointer(data: bytes) -> bool:
    return data.startswith(b"version https://git-lfs.github.com/spec/v1")


def _safe_repo_subpath(repo_dir: Path, raw_rel: str) -> tuple[str, Path] | None:
    """Resolve `raw_rel` inside `repo_dir`, rejecting traversal, symlinks escaping root, or URL metachars."""
    clean_rel = raw_rel.strip().strip("'\"").lstrip("/")
    if not clean_rel or ".." in clean_rel.split("/") or not SAFE_REL_PATH_RE.match(clean_rel):
        return None
    root_resolved = repo_dir.resolve()
    candidate = (repo_dir / clean_rel).resolve()
    try:
        if not candidate.is_relative_to(root_resolved):
            return None
    except ValueError:
        return None
    return clean_rel, candidate


def _fetch_splunk_lfs_slice(commit: str, rel_path: str, max_bytes: int = LFS_STREAM_MAX_BYTES) -> str:
    """Stream a bounded Range prefix from GitHub's official media endpoint for a pinned SHA."""
    if not HEX_SHA_RE.match(commit):
        raise LicenseComplianceError(f"refusing unpinned LFS fetch commit: {commit!r}")
    clean_rel = rel_path.lstrip("/")
    if not clean_rel or ".." in clean_rel.split("/") or not SAFE_REL_PATH_RE.match(clean_rel):
        raise ValueError(f"unsafe relative path for LFS fetch: {rel_path!r}")
    url = f"https://media.githubusercontent.com/media/splunk/attack_data/{commit}/{clean_rel}"
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "ocsf-forge-corpus-importer/1.0",
            "Range": f"bytes=0-{max_bytes - 1}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read(max_bytes)
        return raw.decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError):
        return ""


def _split_splunk_payload(sourcetype: str, text: str) -> list[str]:
    stripped = text.strip()
    if not stripped:
        return []
    # XML Windows Event logs (may be truncated mid-last-event due to Range slice).
    if "xml" in sourcetype.lower() or stripped.startswith("<Event"):
        events = XML_EVENT_RE.findall(stripped)
        if events:
            return [" ".join(e.splitlines()).strip() for e in events]
    # JSON / NDJSON / OCSF CloudTrail Lake
    if stripped.startswith(("{", "[")):
        docs = _extract_json_documents(stripped)
        if docs:
            return docs
    lines = [line.strip() for line in stripped.splitlines() if line.strip() and not line.startswith("#")]
    # Drop final potentially truncated line if payload hit byte limit.
    if len(text.encode("utf-8", errors="ignore")) >= LFS_STREAM_MAX_BYTES - 16 and len(lines) > 2:
        lines = lines[:-1]
    return lines


def extract_splunk(
    repo_dir: Path,
    source: UpstreamSource,
    *,
    tier: str,
    max_samples: int,
    min_samples: int,
    allow_network_lfs: bool = True,
) -> list[ExtractedFeed]:
    """Extract raw telemetry from `splunk/attack_data` grouped by Splunk `sourcetype`."""
    datasets_root = repo_dir / "datasets"
    if not datasets_root.is_dir():
        return []

    by_st: dict[str, list[tuple[int, str]]] = {}
    for yf in sorted(datasets_root.rglob("*.yml")):
        try:
            txt = yf.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        blocks = re.split(r"\n(?=[ \t]*-[ \t]+name:)", txt)
        for block in blocks[1:]:
            pm = re.search(r"path:\s*([^\s#]+)", block)
            sm = re.search(r"sourcetype:\s*([^\s#]+)", block)
            if not (pm and sm):
                continue
            safe = _safe_repo_subpath(repo_dir, pm.group(1))
            if safe is None:
                continue
            rel, fp = safe
            st = sm.group(1).strip("'\"")
            if not rel.endswith((".log", ".json", ".xml", ".txt", ".csv")):
                continue
            if not fp.is_file():
                continue
            head = fp.read_bytes()[:128]
            if _is_lfs_pointer(head):
                sz_m = re.search(r"size\s+(\d+)", fp.read_text(encoding="utf-8", errors="replace"))
                sz = int(sz_m.group(1)) if sz_m else 0
            else:
                sz = fp.stat().st_size
            by_st.setdefault(st, []).append((sz, rel))

    target_sourcetypes = (
        [st for st in SPLUNK_CURATED_SOURCETYPES if st in by_st]
        if tier == "curated"
        else sorted(by_st.keys())
    )

    feeds: list[ExtractedFeed] = []
    for st in target_sourcetypes:
        if st in ("stash", "__json", "json_no_timestamp"):
            continue
        candidates = sorted(by_st[st])
        # Prefer compact files (2 KiB .. 2 MiB) so Range reads contain complete diverse records.
        preferred = [x for x in candidates if 1500 <= x[0] <= 2_000_000] or candidates
        raw_events: list[str] = []
        chosen_paths: list[str] = []
        # Pull from up to 3 distinct dataset files per sourcetype for diversity.
        for _, rel in preferred[:3]:
            fp = repo_dir / rel
            head = fp.read_bytes()[:128]
            if _is_lfs_pointer(head):
                if not allow_network_lfs:
                    continue
                payload = _fetch_splunk_lfs_slice(source.commit, rel)
            else:
                payload = fp.read_text(encoding="utf-8", errors="replace")[:LFS_STREAM_MAX_BYTES]
            extracted = _split_splunk_payload(st, payload)
            if extracted:
                raw_events.extend(extracted[: max_samples * 3])
                chosen_paths.append(rel)
            if len(raw_events) >= max_samples * 4:
                break

        feed_id = slugify_id("splunk", st)
        samples = select_diverse_samples(
            raw_events, max_samples=max_samples, min_samples=min_samples, context=feed_id
        )
        if not samples:
            continue
        fmt = infer_expected_format(samples)
        cat = infer_category(fmt, st)
        class_uids, req_fields = infer_ocsf_classes_and_fields(st, samples)
        feeds.append(
            ExtractedFeed(
                id=feed_id,
                category=cat,
                vendor=f"{titleize_vendor(st.replace(':', ' '))} (Splunk Attack Data)",
                description=(
                    f"Sanitized real enterprise attack telemetry imported from splunk/attack_data "
                    f"(sourcetype={st}, Apache-2.0)."
                ),
                expected_format=fmt,
                expected_class_uids=class_uids,
                required_ocsf_fields=req_fields,
                samples=samples,
                source_repo=source.repo,
                source_license=source.license,
                source_commit=source.commit,
                source_path=chosen_paths[0] if chosen_paths else "datasets",
            )
        )
    return feeds


# ---------------------------------------------------------------------------
# Extractor 5: Azure/Azure-Sentinel (MIT) — Enterprise Vendor Sample Data
# ---------------------------------------------------------------------------

SENTINEL_MAX_FILE_BYTES = 10 * 1024 * 1024  # Skip oversized >10 MiB dumps
SENTINEL_READ_SLICE_BYTES = 512 * 1024  # Bounded 512 KiB read per sample file
SENTINEL_SKIP_NAME_TOKENS: tuple[str, ...] = (
    "schema",
    "watchlist",
    "readme",
    "template",
    "playbook",
    "workbook",
    "analytic",
    "metadata",
    "base-event",
    "policy",
    "mapping",
)
SENTINEL_SKIP_DIR_PARTS: frozenset[str] = frozenset(
    {
        "feeds",
        "publicfeeds",
        "tables",
        "aigovernance",
        "securityevent",
        ".git",
        ".script",
        "byoml",
    }
)
SENTINEL_SYSLOG_ENVELOPE_KEYS: frozenset[str] = frozenset(
    {
        "tenantid",
        "sourcesystem",
        "timegenerated",
        "timegenerated [utc]",
        "computer",
        "eventtime",
        "eventtime [utc]",
        "facility",
        "hostname",
        "hostip",
        "severitylevel",
        "processname",
        "processid",
        "collectorhostname",
        "type",
        "_resourceid",
        "mg",
        "managementgroupname",
        "syslogmessage",
        "rawdata",
    }
)
SENTINEL_KQL_SUFFIXES: tuple[str, ...] = ("_s", "_d", "_t", "_b", "_g", "_CF")
SENTINEL_TABLE_EXPORT_KEYS: frozenset[str] = frozenset(
    {
        "TenantId",
        "TimeGenerated",
        "TimeGenerated [UTC]",
        "MG",
        "ManagementGroupName",
        "SourceSystem",
        "_ResourceId",
        "TableName",
    }
)


def _is_sentinel_siem_table_export(docs: Sequence[str]) -> bool:
    """Return True when samples are post-ingestion Sentinel / Log Analytics KQL table exports
    (`_CL` / `*_s`/`*_d` typed columns, `CommonSecurityLog` JSON-ized CEF, `TenantId`/`TimeGenerated`)
    rather than authentic raw vendor wire logs."""
    checked = 0
    siem_hits = 0
    for doc in docs[:20]:
        s = doc.strip()
        if not (s.startswith("{") and s.endswith("}")):
            continue
        try:
            obj = json.loads(s)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        checked += 1
        keys = set(obj.keys())
        has_kql_suffixes = sum(1 for k in keys if k.endswith(SENTINEL_KQL_SUFFIXES)) >= 2
        has_la_meta = bool(keys & SENTINEL_TABLE_EXPORT_KEYS)
        is_csl = (
            "DeviceVendor" in keys
            and "DeviceProduct" in keys
            and bool(keys & {"SourceIP", "DeviceAction", "DeviceEventClassID", "AdditionalExtensions"})
        )
        is_cl_type = isinstance(obj.get("Type"), str) and str(obj.get("Type")).endswith("_CL")
        if has_kql_suffixes or has_la_meta or is_csl or is_cl_type:
            siem_hits += 1
    return checked > 0 and siem_hits >= max(1, int(checked * 0.5))


def _extract_sentinel_csv_samples(text: str, *, max_rows: int = 80) -> list[str]:
    """Extract ONLY authentic raw wire logs (`RawData`/`SyslogMessage`) from Sentinel CSVs.
    Structured Sentinel Log Analytics / KQL table exports without a raw wire payload column
    are intentionally skipped so post-ingestion SIEM tables never pollute the raw corpus."""
    reader = csv.reader(io.StringIO(text))
    try:
        headers = next(reader)
    except StopIteration:
        return []
    headers = [h.strip().lstrip("\ufeff") for h in headers]
    if len(headers) < 3:
        return []

    raw_col_idx: int | None = None
    for cand in ("RawData", "SyslogMessage", "Message"):
        for idx, col in enumerate(headers):
            if col == cand:
                raw_col_idx = idx
                break
        if raw_col_idx is not None:
            break

    if raw_col_idx is None:
        return []

    rows: list[list[str]] = []
    for row in reader:
        if not row or all(not c.strip() for c in row):
            continue
        rows.append(row)
        if len(rows) >= max_rows:
            break
    if not rows:
        return []

    raw_vals: list[str] = []
    for row in rows:
        if raw_col_idx < len(row):
            v = row[raw_col_idx].strip()
            if len(v) >= MIN_SAMPLE_CHARS:
                raw_vals.append(v)
    if len(raw_vals) >= max(3, int(len(rows) * 0.7)):
        return raw_vals
    return []


def _unwrap_sentinel_json_objects(docs: Sequence[str]) -> list[str]:
    """Unwrap Sentinel `SyslogMessage` / `RawData` envelopes when all other keys are Sentinel wrapper fields."""
    unwrapped: list[str] = []
    raw_hits = 0
    for doc in docs:
        try:
            obj = json.loads(doc)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        lower_keys = {str(k).lower() for k in obj.keys()}
        msg = obj.get("SyslogMessage") or obj.get("RawData")
        if (
            isinstance(msg, str)
            and len(msg.strip()) >= MIN_SAMPLE_CHARS
            and lower_keys.issubset(SENTINEL_SYSLOG_ENVELOPE_KEYS)
        ):
            raw_hits += 1
            unwrapped.append(msg.strip())
        else:
            unwrapped.append(doc)
    return unwrapped if raw_hits >= max(1, int(len(docs) * 0.7)) else list(docs)


def _sentinel_feed_key(rel: Path) -> tuple[str, str]:
    """Derive a clean `(feed_slug, vendor_label)` pair from a Sentinel sample path."""
    parts = rel.parts
    stem = rel.stem
    if parts[0] == "Sample Data" and len(parts) >= 3:
        sub = parts[1]
        if sub == "Custom" and len(parts) >= 4:
            vendor_dir = parts[2]
            raw = f"{vendor_dir}_{stem}" if vendor_dir.lower() not in stem.lower() else stem
            return slugify_id("sentinel", raw), f"{titleize_vendor(vendor_dir)} {titleize_vendor(stem)}"
        if sub in (
            "ASIM",
            "CEF",
            "Syslog",
            "Corelight",
            "Vectra AI Stream",
            "VMwareSASE_SDWAN",
            "Fortinet FortiNDR Cloud",
        ):
            raw = f"{sub}_{stem}" if sub.lower() not in stem.lower() else stem
            return slugify_id("sentinel", raw), f"{titleize_vendor(sub)} {titleize_vendor(stem)}"
        return slugify_id("sentinel", stem), titleize_vendor(stem)
    if parts[0] == "Solutions" and len(parts) >= 2:
        sol = parts[1]
        raw = f"{sol}_{stem}" if sol.lower().replace(" ", "_") not in stem.lower() else stem
        return slugify_id("sentinel", raw), f"{titleize_vendor(sol)} {titleize_vendor(stem)}"
    if len(parts) >= 2:
        raw = f"{parts[1]}_{stem}"
        return slugify_id("sentinel", raw), f"{titleize_vendor(parts[1])} {titleize_vendor(stem)}"
    return slugify_id("sentinel", stem), titleize_vendor(stem)


def extract_azure_sentinel(
    repo_dir: Path,
    source: UpstreamSource,
    *,
    tier: str,
    max_samples: int,
    min_samples: int,
) -> list[ExtractedFeed]:
    """Extract sanitized multi-vendor telemetry feeds from `Azure/Azure-Sentinel` (MIT)."""
    allowed_exts = {".json", ".jsonl", ".ndjson", ".log", ".txt", ".csv", ".xml"}
    grouped: dict[str, list[str]] = {}
    meta: dict[str, tuple[str, str]] = {}

    for path in sorted(repo_dir.rglob("*")):
        if not path.is_file():
            continue
        ext = path.suffix.lower()
        if ext not in allowed_exts:
            continue
        rel = path.relative_to(repo_dir)
        rel_lower = rel.as_posix().lower()
        if not any(seg in rel_lower for seg in ("sample data/", "sampledata/", "/samples/")):
            continue
        if any(part.lower() in SENTINEL_SKIP_DIR_PARTS for part in rel.parts[:-1]):
            continue
        name_low = path.name.lower()
        if any(tok in name_low for tok in SENTINEL_SKIP_NAME_TOKENS):
            continue
        try:
            if path.stat().st_size > SENTINEL_MAX_FILE_BYTES or path.stat().st_size == 0:
                continue
            with path.open("rb") as fh:
                raw_bytes = fh.read(SENTINEL_READ_SLICE_BYTES)
        except OSError:
            continue
        if b"\x00" in raw_bytes[:2048]:
            continue
        text = raw_bytes.decode("utf-8", errors="replace").strip()
        if not text:
            continue

        raw_samples: list[str]
        if ext == ".csv":
            raw_samples = _extract_sentinel_csv_samples(text, max_rows=max_samples * 6)
        elif ext in (".json", ".jsonl", ".ndjson"):
            docs = _extract_json_documents(text)
            if not docs:
                # Truncated array slice fallback: try line-by-line JSON objects.
                docs = []
                for line in text.splitlines():
                    st = line.strip().rstrip(",")
                    if st.startswith("{") and st.endswith("}"):
                        try:
                            obj = json.loads(st)
                            if isinstance(obj, dict) and len(obj) >= 2:
                                docs.append(json.dumps(obj, separators=(",", ":"), sort_keys=True))
                        except ValueError:
                            pass
            raw_samples = _unwrap_sentinel_json_objects(docs)
            if _is_sentinel_siem_table_export(raw_samples):
                continue
        else:
            raw_samples = _extract_samples_from_file(path)

        if not raw_samples or _is_sentinel_siem_table_export(raw_samples):
            continue

        feed_id, vendor_label = _sentinel_feed_key(rel)
        grouped.setdefault(feed_id, []).extend(raw_samples[: max_samples * 8])
        meta.setdefault(feed_id, (vendor_label, rel.as_posix()))

    feeds: list[ExtractedFeed] = []
    for feed_id in sorted(grouped.keys()):
        samples = select_diverse_samples(
            grouped[feed_id],
            max_samples=max_samples,
            min_samples=min_samples,
            context=feed_id,
        )
        if not samples:
            continue
        vendor_label, rel_path = meta[feed_id]
        fmt = infer_expected_format(samples)
        cat = infer_category(fmt, f"{feed_id} {vendor_label}")
        class_uids, req_fields = infer_ocsf_classes_and_fields(f"{feed_id} {vendor_label}", samples)
        feeds.append(
            ExtractedFeed(
                id=feed_id,
                category=cat,
                vendor=f"{vendor_label} (Azure Sentinel)",
                description=(
                    f"Sanitized real enterprise vendor telemetry imported from "
                    f"Azure/Azure-Sentinel ({rel_path}, MIT)."
                ),
                expected_format=fmt,
                expected_class_uids=class_uids,
                required_ocsf_fields=req_fields,
                samples=samples,
                source_repo=source.repo,
                source_license=source.license,
                source_commit=source.commit,
                source_path=rel_path,
            )
        )
    return feeds


# ---------------------------------------------------------------------------
# Curated Roster Selection (60-80 balanced high-signal feeds <= 3.5 MiB)
# ---------------------------------------------------------------------------

# Prioritized high-signal feeds across every major enterprise telemetry domain:
# Firewalls/NGFW, Cloud IAM/Audit, EDR/XDR/eBPF, Identity/SSO/PAM, Email/Web/WAF/Proxy,
# DNS/DHCP/Flow, Linux/Windows/VMware/K8s, Databases/Data Platforms, Enterprise SaaS/AI.
CURATED_PRIORITY_IDS: tuple[str, ...] = (
    # --- CrowdSec Hub (MIT): Web, WAF, Proxy, SSH, Mail, DNS, Firewalls, DB, Apps ---
    "crowdsec_apache2_logs",
    "crowdsec_nginx_proxy_manager_logs",
    "crowdsec_npmplus_logs",
    "crowdsec_caddy_logs",
    "crowdsec_caddy_coraza",
    "crowdsec_modsecurity",
    "crowdsec_tcpudp_flood_traefik",
    "crowdsec_sshd_logs",
    "crowdsec_dovecot_logs",
    "crowdsec_exim_logs",
    "crowdsec_bind9_logs",
    "crowdsec_mikrotik_logs",
    "crowdsec_proxmox_iptables_logs",
    "crowdsec_charon_ipsec_logs",
    "crowdsec_laurel_logs",
    "crowdsec_mariadb_logs",
    "crowdsec_couchdb_logs",
    "crowdsec_supavisor_logs",
    "crowdsec_authelia_logs",
    "crowdsec_vaultwarden_logs",
    "crowdsec_sftpgo_logs",
    "crowdsec_pureftpd_logs",
    "crowdsec_proxmox_logs",
    "crowdsec_webmin_logs",
    "crowdsec_grafana_logs",
    "crowdsec_gitea_logs",
    "crowdsec_cowrie_json_logs",
    "crowdsec_endlessh_logs",
    # --- Panther Analysis (Apache-2.0): Cloud, EDR, Identity, SaaS, Data, Email ---
    "panther_aws_cloudtrail",
    "panther_aws_guardduty",
    "panther_aws_securityfindingformat",
    "panther_aws_wafwebacl",
    "panther_aws_vpcflow",
    "panther_aws_vpcdns",
    "panther_aws_s3serveraccess",
    "panther_aws_bedrockmodelinvocation",
    "panther_amazon_eks_audit",
    "panther_azure_monitoractivity",
    "panther_azure_signinlogs",
    "panther_gcp_auditlog",
    "panther_gcp_httploadbalancer",
    "panther_okta_systemlog",
    "panther_auth0_events",
    "panther_onelogin_events",
    "panther_duo_authentication",
    "panther_duo_administrator",
    "panther_onepassword_signinattempt",
    "panther_gravitational_teleportaudit",
    "panther_tailscale_audit",
    "panther_crowdstrike_fdrevent",
    "panther_carbonblack_endpointevent",
    "panther_sentinelone_activity",
    "panther_osquery_differential",
    "panther_github_audit",
    "panther_gitlab_audit",
    "panther_gsuite_activityevent",
    "panther_microsoft365_audit_azureactivedirectory",
    "panther_microsoft365_audit_exchange",
    "panther_slack_auditlogs",
    "panther_box_event",
    "panther_dropbox_teamevent",
    "panther_docusign_connect",
    "panther_notion_auditlogs",
    "panther_asana_audit",
    "panther_salesforce_realtimeevent",
    "panther_zendesk_audit",
    "panther_zoom_operation",
    "panther_snowflake_grantstousers",
    "panther_databricks_audit",
    "panther_mongodb_organizationevent",
    "panther_proofpoint_event",
    "panther_sublime_messageevent",
    "panther_netskope_audit",
    "panther_ciscoumbrella_dns",
    "panther_wiz_audit",
    "panther_wiz_detections",
    "panther_snyk_orgaudit",
    "panther_openai_audit",
    "panther_anthropic_activity",
    # --- Tenzir Library (Apache-2.0): Suricata, Zeek, Windows XML, Zscaler, Kunai, Cloudflare ---
    "tenzir_suricata_eve_json",
    "tenzir_zeek_network_json",
    "tenzir_microsoft_windows_xml",
    "tenzir_zscaler_zia_web",
    "tenzir_cloudflare_audit_http_json",
    "tenzir_kunai_linux_ebpf",
    "tenzir_amazon_cloudwatch_vpcflow",
    "tenzir_openai_events",
    "tenzir_anthropic_events",
    # --- Splunk Attack Data (Apache-2.0): Windows XML, Linux Sysmon/Auditd, Cisco, ESXi, IIS ---
    "splunk_xmlwineventlog",
    "splunk_xmlwineventlog_microsoft_windows_sysmon_operational",
    "splunk_sysmon_linux",
    "splunk_auditd",
    "splunk_cisco_asa",
    "splunk_cisco_cloud_security_firewall",
    "splunk_cisco_sfw_estreamer",
    "splunk_cisco_isovalent_processexec",
    "splunk_vmw_syslog",
    "splunk_nginx_plus_kv",
    "splunk_iis",
    "splunk_aws_cloudtrail_lake",
    "splunk_o365_management_activity",
    "splunk_osquery_results",
    "splunk_linux_messages_syslog",
)


def select_curated_feeds(
    all_feeds: Sequence[ExtractedFeed], *, max_feeds: int = 80
) -> list[ExtractedFeed]:
    """Deterministically pick up to `max_feeds` diverse feeds prioritizing enterprise breadth."""
    by_id = {f.id: f for f in all_feeds}
    chosen: list[ExtractedFeed] = []
    seen: set[str] = set()

    for fid in CURATED_PRIORITY_IDS:
        if fid in by_id and fid not in seen:
            chosen.append(by_id[fid])
            seen.add(fid)
            if len(chosen) >= max_feeds:
                return chosen

    # Fill any remaining slots deterministically from discovered feeds.
    for f in sorted(all_feeds, key=lambda x: x.id):
        if f.id not in seen:
            chosen.append(f)
            seen.add(f.id)
            if len(chosen) >= max_feeds:
                break
    return chosen


# ---------------------------------------------------------------------------
# Git Clone & Checkout Helper (Pinned SHA, /tmp only, Auto-Cleaned)
# ---------------------------------------------------------------------------


def clone_pinned_repo(source: UpstreamSource, dest_dir: Path) -> None:
    """Shallow-clone `source.url` into `dest_dir` and checkout the exact pinned `source.commit`."""
    validate_source_manifest(source)
    dest_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "init", "-q"],
        cwd=dest_dir,
        check=True,
    )
    subprocess.run(
        ["git", "remote", "add", "origin", source.url],
        cwd=dest_dir,
        check=True,
    )
    fetch_cmd = ["git", "fetch", "--depth", "1"]
    if source.sparse_paths:
        subprocess.run(
            ["git", "config", "core.sparseCheckout", "true"],
            cwd=dest_dir,
            check=True,
        )
        subprocess.run(
            ["git", "config", "core.sparseCheckoutCone", "false"],
            cwd=dest_dir,
            check=True,
        )
        sparse_file = dest_dir / ".git" / "info" / "sparse-checkout"
        sparse_file.parent.mkdir(parents=True, exist_ok=True)
        sparse_file.write_text("\n".join(source.sparse_paths) + "\n", encoding="utf-8")
        fetch_cmd.append("--filter=blob:none")
    fetch_cmd.extend(["origin", source.commit])
    subprocess.run(
        fetch_cmd,
        cwd=dest_dir,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    subprocess.run(
        ["git", "checkout", "-q", "FETCH_HEAD"],
        cwd=dest_dir,
        check=True,
    )
    head = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=dest_dir, text=True
    ).strip()
    if head != source.commit:
        raise LicenseComplianceError(
            f"commit pin mismatch for {source.repo}: expected {source.commit}, got {head}"
        )


# ---------------------------------------------------------------------------
# Corpus Output & Verification
# ---------------------------------------------------------------------------

CORE_FEED_PREFIX_RE = re.compile(r"^([0-9]{2,3})_.*\.json$")


def write_corpus_feeds(
    feeds: Sequence[ExtractedFeed],
    out_dir: Path,
    *,
    start_index: int = 41,
    clean_imported: bool = False,
    include_core_dir: Path | None = None,
    max_total_bytes: int | None = None,
    dry_run: bool = False,
) -> tuple[list[Path], int]:
    """Write corpus JSON files deterministically, never modifying `01_*`..`40_*`."""
    out_dir.mkdir(parents=True, exist_ok=True)

    if include_core_dir is not None and not dry_run:
        for core_file in sorted(include_core_dir.glob("*.json")):
            m = CORE_FEED_PREFIX_RE.match(core_file.name)
            if m and int(m.group(1)) <= 40:
                shutil.copy2(core_file, out_dir / core_file.name)

    if clean_imported and not dry_run:
        for existing in sorted(out_dir.glob("*.json")):
            m = CORE_FEED_PREFIX_RE.match(existing.name)
            if m and int(m.group(1)) >= start_index:
                existing.unlink()

    # Measure existing core files if a total budget is enforced.
    existing_core_bytes = 0
    for existing in out_dir.glob("*.json"):
        m = CORE_FEED_PREFIX_RE.match(existing.name)
        if m and int(m.group(1)) < start_index:
            existing_core_bytes += existing.stat().st_size

    written: list[Path] = []
    total_bytes = existing_core_bytes
    seen_ids: set[str] = set()
    width = 3 if (start_index + len(feeds)) >= 100 else 2

    idx = start_index
    for feed in feeds:
        if not SAFE_FEED_ID_RE.match(feed.id):
            raise ValueError(f"unsafe feed id: {feed.id!r}")
        if feed.id in seen_ids:
            continue
        seen_ids.add(feed.id)
        payload_dict = feed.to_corpus_dict()
        serialized = json.dumps(payload_dict, indent=2, ensure_ascii=False) + "\n"
        assert_no_secrets(serialized, context=feed.id)
        encoded = serialized.encode("utf-8")

        if max_total_bytes is not None and (total_bytes + len(encoded)) > max_total_bytes:
            # Trim sample list down to 6 if possible to fit within budget, otherwise skip.
            if len(feed.samples) > 6:
                trimmed = dataclasses.replace(feed, samples=feed.samples[:6])
                serialized = json.dumps(trimmed.to_corpus_dict(), indent=2, ensure_ascii=False) + "\n"
                encoded = serialized.encode("utf-8")
            if (total_bytes + len(encoded)) > max_total_bytes:
                continue

        num = f"{idx:0{width}d}" if idx >= 100 else f"{idx:02d}"
        out_path = out_dir / f"{num}_{feed.id}.json"
        # Path-traversal guard
        if out_path.resolve().parent != out_dir.resolve():
            raise ValueError(f"refusing path traversal write: {out_path}")
        if not dry_run:
            out_path.write_bytes(encoded)
        written.append(out_path)
        total_bytes += len(encoded)
        idx += 1

    return written, total_bytes


def verify_corpus_directory(
    corpus_dir: Path, *, min_samples: int = 6, max_total_bytes: int | None = 4 * 1024 * 1024
) -> dict[str, Any]:
    """Validate schema, uniqueness, format tags, OCSF classes, zero secrets, and size."""
    files = sorted(corpus_dir.glob("*.json"))
    if not files:
        raise ValueError(f"no corpus JSON files found in {corpus_dir}")

    seen_ids: set[str] = set()
    categories: dict[str, int] = {}
    sources: dict[str, int] = {}
    total_bytes = 0

    for fp in files:
        raw = fp.read_text(encoding="utf-8")
        total_bytes += len(raw.encode("utf-8"))
        assert_no_secrets(raw, context=fp.name)
        data = json.loads(raw)

        for req_key in (
            "id",
            "category",
            "vendor",
            "description",
            "expected_format",
            "expected_class_uids",
            "required_ocsf_fields",
            "samples",
        ):
            if req_key not in data:
                raise ValueError(f"{fp.name}: missing required key {req_key!r}")

        fid = data["id"]
        if fid in seen_ids:
            raise ValueError(f"{fp.name}: duplicate feed id {fid!r}")
        seen_ids.add(fid)

        if data["expected_format"] not in SUPPORTED_FORMATS:
            raise ValueError(f"{fp.name}: unsupported expected_format {data['expected_format']!r}")
        if not isinstance(data["expected_class_uids"], list) or not data["expected_class_uids"]:
            raise ValueError(f"{fp.name}: empty expected_class_uids")
        if not isinstance(data["required_ocsf_fields"], list) or not data["required_ocsf_fields"]:
            raise ValueError(f"{fp.name}: empty required_ocsf_fields")
        if not isinstance(data["samples"], list) or len(data["samples"]) < min_samples:
            raise ValueError(
                f"{fp.name}: expected >= {min_samples} samples, got {len(data.get('samples', []))}"
            )
        if "source_license" in data and data["source_license"] not in ALLOWED_LICENSES:
            raise LicenseComplianceError(
                f"{fp.name}: disallowed source_license {data['source_license']!r}"
            )
        if "source_commit" in data and not HEX_SHA_RE.match(str(data["source_commit"])):
            raise LicenseComplianceError(
                f"{fp.name}: unpinned source_commit {data['source_commit']!r}"
            )

        cat = data["category"]
        categories[cat] = categories.get(cat, 0) + 1
        src = data.get("source_repo", "core_synthetic")
        sources[src] = sources.get(src, 0) + 1

    if max_total_bytes is not None and total_bytes > max_total_bytes:
        raise ValueError(
            f"corpus size {total_bytes} bytes exceeds limit {max_total_bytes} bytes"
        )

    return {
        "total_feeds": len(files),
        "total_bytes": total_bytes,
        "categories": categories,
        "sources": sources,
    }


# ---------------------------------------------------------------------------
# Orchestration & CLI
# ---------------------------------------------------------------------------

EXTRACTORS: dict[str, Callable[..., list[ExtractedFeed]]] = {
    "crowdsec": extract_crowdsec,
    "panther": extract_panther,
    "tenzir": extract_tenzir,
    "splunk": extract_splunk,
    "azure_sentinel": extract_azure_sentinel,
}


def run_import(
    *,
    tier: str,
    out_dir: Path,
    source_keys: Sequence[str],
    offline_fixtures: Path | None = None,
    local_cache: Path | None = None,
    include_core_dir: Path | None = None,
    clean_imported: bool = False,
    max_samples: int | None = None,
    max_curated_feeds: int = 80,
    max_total_bytes: int | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Run license-verified extraction, sanitization, and corpus emission."""
    if tier not in ("curated", "full"):
        raise ValueError(f"unsupported tier {tier!r}; expected 'curated' or 'full'")

    min_samples = 6 if tier == "curated" else 3
    per_feed_max = max_samples or (8 if tier == "curated" else 6)
    budget_bytes = (
        max_total_bytes
        if max_total_bytes is not None
        else (3_600_000 if tier == "curated" else None)
    )

    sources: list[UpstreamSource] = []
    for key in source_keys:
        if key not in PINNED_SOURCES:
            raise LicenseComplianceError(
                f"unknown or unapproved source key {key!r}; approved={sorted(PINNED_SOURCES)}"
            )
        src = PINNED_SOURCES[key]
        validate_source_manifest(src)
        sources.append(src)

    all_feeds: list[ExtractedFeed] = []
    per_source_counts: dict[str, int] = {}
    verified_licenses: dict[str, str] = {}

    tmp_ctx: tempfile.TemporaryDirectory[str] | None = None
    try:
        work_root: Path
        if offline_fixtures is not None:
            work_root = offline_fixtures
        elif local_cache is not None:
            work_root = local_cache
        else:
            tmp_ctx = tempfile.TemporaryDirectory(prefix="ocsf-forge-corpus-")
            work_root = Path(tmp_ctx.name)

        for src in sources:
            if offline_fixtures is not None:
                repo_dir = work_root / src.key
                if not repo_dir.is_dir():
                    continue
            elif local_cache is not None:
                # Match either `<key>` or `<owner>-<repo>` directory naming inside cache.
                alt = work_root / src.repo.split("/")[-1]
                alt2 = work_root / src.repo.replace("/", "-")
                alt3 = work_root / src.key
                if alt3.is_dir():
                    repo_dir = alt3
                elif alt2.is_dir():
                    repo_dir = alt2
                elif alt.is_dir():
                    repo_dir = alt
                else:
                    repo_dir = alt3
                    clone_pinned_repo(src, repo_dir)
            else:
                repo_dir = work_root / src.key
                clone_pinned_repo(src, repo_dir)

            detected_lic = verify_repo_license(repo_dir, src)
            verified_licenses[src.repo] = detected_lic

            extractor = EXTRACTORS[src.extractor]
            kwargs: dict[str, Any] = {
                "tier": tier,
                "max_samples": per_feed_max,
                "min_samples": min_samples,
            }
            if src.extractor == "splunk":
                kwargs["allow_network_lfs"] = offline_fixtures is None

            extracted = extractor(repo_dir, src, **kwargs)
            per_source_counts[src.repo] = len(extracted)
            all_feeds.extend(extracted)
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()

    if tier == "curated":
        selected = select_curated_feeds(all_feeds, max_feeds=max_curated_feeds)
        start_index = 41
    else:
        selected = sorted(all_feeds, key=lambda x: x.id)
        start_index = 41 if include_core_dir is not None else 1

    written, total_bytes = write_corpus_feeds(
        selected,
        out_dir,
        start_index=start_index,
        clean_imported=clean_imported,
        include_core_dir=include_core_dir,
        max_total_bytes=budget_bytes,
        dry_run=dry_run,
    )

    return {
        "tier": tier,
        "out_dir": str(out_dir),
        "discovered_total": len(all_feeds),
        "written_count": len(written),
        "total_bytes": total_bytes,
        "per_source_discovered": per_source_counts,
        "verified_licenses": verified_licenses,
    }


def _default_corpus_dir() -> Path:
    return Path(__file__).resolve().parent / "corpus"


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Reproducible MIT/Apache-2.0 external log corpus importer for ocsf-forge "
            "(Python 3 stdlib only, deterministic PII/secret sanitization)."
        )
    )
    parser.add_argument(
        "--tier",
        choices=("curated", "full"),
        default="curated",
        help="curated: ~75 balanced high-signal feeds (41_*..115_*, <=3.5 MiB); full: all 250-350+ feeds (>=3 samples).",
    )
    parser.add_argument(
        "--full-external",
        action="store_true",
        help="Shorthand alias for `--tier full`.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Output directory for corpus JSON fixtures (defaults to ocsf-forge/benchmarks/corpus for curated, /tmp/forge-full-corpus for full).",
    )
    parser.add_argument(
        "--include-core-dir",
        type=Path,
        default=None,
        help="Optional directory containing core 01_*..40_* fixtures to copy into --out-dir (useful with --tier full).",
    )
    parser.add_argument(
        "--sources",
        default=",".join(PINNED_SOURCES.keys()),
        help=f"Comma-separated source keys (default: {','.join(PINNED_SOURCES.keys())}).",
    )
    parser.add_argument(
        "--offline-fixtures",
        type=Path,
        default=None,
        help="Read local fixture repos from <dir>/<source_key> with zero network access.",
    )
    parser.add_argument(
        "--local-cache",
        type=Path,
        default=None,
        help="Optional local cache dir for upstream clones (default: ephemeral /tmp dir auto-cleaned on exit).",
    )
    parser.add_argument(
        "--max-curated-feeds",
        type=int,
        default=80,
        help="Maximum curated imported feeds to emit in curated tier (default: 80 -> 120 total with core 40).",
    )
    parser.add_argument(
        "--max-samples",
        type=int,
        default=None,
        help="Override max samples per feed (default: 8 curated, 6 full).",
    )
    parser.add_argument(
        "--clean-imported",
        action="store_true",
        help="Remove existing 41_*..999_* imported fixtures in --out-dir before writing (never touches 01_*..40_*).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Extract, sanitize, and verify without writing output files.",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Validate schema, licenses, zero secrets, and size limits on --out-dir without importing.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Print machine-readable JSON summary.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    tier = "full" if args.full_external else args.tier
    out_dir = args.out_dir
    if out_dir is None:
        out_dir = _default_corpus_dir() if tier == "curated" else Path("/tmp/forge-full-corpus")

    if args.verify_only:
        summary = verify_corpus_directory(
            out_dir,
            min_samples=6 if tier == "curated" else 3,
            max_total_bytes=4 * 1024 * 1024 if tier == "curated" else None,
        )
        if args.json_output:
            print(json.dumps(summary, indent=2, sort_keys=True))
        else:
            print(
                f"Verified {summary['total_feeds']} feeds in {out_dir} "
                f"({summary['total_bytes'] / 1024:.1f} KiB, 0 secrets)"
            )
        return 0

    source_keys = [s.strip() for s in args.sources.split(",") if s.strip()]
    summary = run_import(
        tier=tier,
        out_dir=out_dir,
        source_keys=source_keys,
        offline_fixtures=args.offline_fixtures,
        local_cache=args.local_cache,
        include_core_dir=args.include_core_dir,
        clean_imported=args.clean_imported,
        max_samples=args.max_samples,
        max_curated_feeds=args.max_curated_feeds,
        dry_run=args.dry_run,
    )
    if args.json_output:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(
            f"Imported tier={summary['tier']}: written={summary['written_count']} "
            f"(discovered={summary['discovered_total']}) into {summary['out_dir']} "
            f"({summary['total_bytes'] / 1024:.1f} KiB)"
        )
        for repo, cnt in sorted(summary["per_source_discovered"].items()):
            lic = summary["verified_licenses"].get(repo, "?")
            print(f"  - {repo} ({lic}): {cnt} feeds discovered")
    return 0


if __name__ == "__main__":
    sys.exit(main())
