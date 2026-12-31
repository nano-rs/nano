#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Comprehensive ClickHouse -> NanoStore cutover preflight (Checks 1-9) & lookup row migrator.

Python 3 standard library only (zero third-party pip dependencies).

Modes:
  - Default (read-only): executes Checks 1-9 against PostgreSQL (`BEGIN TRANSACTION READ ONLY`),
    ClickHouse (`SELECT` only, `readonly=1`), local `.env`, parser directories, and disk space.
    Modifies NOTHING.
  - Opt-in `--migrate-lookups`: idempotently mirrors live deduped rows from ClickHouse
    `nanosiem.lookup_rows` into each registered PostgreSQL per-lookup dynamic table used by
    `LOOKUP_STORAGE_BACKEND=postgres`. Uses a per-table staging table with true per-batch
    transactions, atomic mirror/rename under `pg_advisory_xact_lock`, registry stats refresh,
    and post-commit exact row-count + SHA-256 content-digest parity verification.
    Supports `--dry-run` to preview without modifying anything.
    Operational note: quiesce lookup write endpoints during `--migrate-lookups`.
  - `--probe-connectivity`: lightweight PG + CH ping used by `storage-cutover.sh` to distinguish
    genuinely unreachable DBs (exit 3) from configuration/runtime errors (exit 1).

Exit codes (default / `--migrate-lookups`):
  0  All checks PASS/WARN (safe to proceed; if `--migrate-lookups` ran, exact parity verified)
  2  One or more checks returned FAIL (blocking issue unless resolved or overridden)
  1  Runtime, configuration, or database connection error

Security:
  - Plaintext passwords are NEVER accepted on CLI flags or embedded in `--pg-url` / `--ch-url`.
  - Secrets are supplied strictly via environment variables (`PGPASSWORD`, `DATABASE_URL`,
    `NANO_PREFLIGHT_PG_URL`, `CLICKHOUSE_PASSWORD`, `NANO_PREFLIGHT_CH_URL`), `--*-file` paths,
    or `.env`, and are never printed to stdout/stderr/JSON.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import http.client
import json
import math
import os
import pathlib
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator

REPORT_SCHEMA_VERSION = 1

STATUS_PASS = "PASS"
STATUS_WARN = "WARN"
STATUS_FAIL = "FAIL"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FAIL = 2
EXIT_UNREACHABLE = 3  # Only emitted by --probe-connectivity

# PostgreSQL / ClickHouse identifier guard (matches PostgresLookupRepository::is_valid_identifier).
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
STRICT_INT_RE = re.compile(r"^[+-]?[0-9]+$")
STRICT_FLOAT_RE = re.compile(r"^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$")

# Matches scripts/nano-ch-to-nanostore.py DEFAULT_LEGACY_SOURCE_TYPE_MAP.
DEFAULT_LEGACY_SOURCE_TYPE_MAP: dict[str, str] = {
    "syslog": "syslog",
    "auth": "syslog",
    "cloudtrail": "aws_cloudtrail",
    "windows_event": "windows_event",
}

# Canonical aliases for stock seeded routing_rules (migration 047) & common Vector parser slugs.
CANONICAL_PARSER_ALIASES: dict[str, str] = {
    "sysmon": "windows_sysmon",
    "sysmon_json": "windows_sysmon",
    "apache_access": "apache",
    "apache_error": "apache",
    "json": "json_generic",
    "squid": "squid_proxy",
    "conduit": "conduit_proxy",
    "winlogbeat": "windows_event",
    "winevent": "windows_event",
    "win_event": "windows_event",
    "cloudtrail": "aws_cloudtrail",
}

# Internal system source_types that are not customer-authored parsers.
RESERVED_SYSTEM_SOURCE_TYPES: frozenset[str] = frozenset({"audit", "findings", "nano_upgrade_smoke"})

# Native nano/spool ingest receivers decoded directly into canonical OCSF 1.10.0 in Rust
# (no standalone VRL parser file required in deploy/parsers-ocsf/):
# - nano-spool/src/ingest/otlp.rs natively decodes OTLP/HTTP /otlp/v1/logs and /v1/logs
#   (Protobuf & JSON, plain/gzip/zstd) into OCSF Application Lifecycle (class_uid=6002) and
#   preserves the token's bound source_type via pin_records_to_bound_source.
NATIVE_RECEIVER_PARSER_TOKENS: frozenset[str] = frozenset(
    {
        "otlp",
        "otlp_log",
        "otlp_logs",
        "opentelemetry",
        "opentelemetry_logs",
        "otel_logs",
    }
)

# Vector-only source_configurations.config_type values that do not run inside NanoStore edge.
VECTOR_ONLY_SOURCE_CONFIG_TYPES: frozenset[str] = frozenset(
    {"kafka", "aws_s3", "gcp_pubsub", "vector"}
)

# Exact PostgreSQL column type mapping from nanosiem-core/src/upload/types.rs ColumnType::to_postgres_type().
COLUMN_TYPE_TO_PG: dict[str, tuple[str, str]] = {
    "text": ("text", "TEXT"),
    "string": ("text", "TEXT"),
    "varchar": ("text", "TEXT"),
    "integer": ("integer", "BIGINT"),
    "int": ("integer", "BIGINT"),
    "bigint": ("integer", "BIGINT"),
    "float": ("float", "DOUBLE PRECISION"),
    "double": ("float", "DOUBLE PRECISION"),
    "decimal": ("float", "DOUBLE PRECISION"),
    "numeric": ("float", "DOUBLE PRECISION"),
    "boolean": ("boolean", "BOOLEAN"),
    "bool": ("boolean", "BOOLEAN"),
    "timestamp": ("timestamp", "TIMESTAMPTZ"),
    "datetime": ("timestamp", "TIMESTAMPTZ"),
    "timestamptz": ("timestamp", "TIMESTAMPTZ"),
    "json": ("json", "JSONB"),
    "jsonb": ("json", "JSONB"),
}

# ClickHouse-dialect SQL signatures scanned in Check 3.
CH_RAW_SQL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("toStartOfHour", re.compile(r"\btoStartOfHour\s*\(", re.IGNORECASE)),
    ("toStartOfDay", re.compile(r"\btoStartOfDay\s*\(", re.IGNORECASE)),
    ("toStartOfMinute", re.compile(r"\btoStartOfMinute\s*\(", re.IGNORECASE)),
    ("toStartOfInterval", re.compile(r"\btoStartOfInterval\s*\(", re.IGNORECASE)),
    (
        "toStartOf*",
        re.compile(
            r"\btoStartOf(?:FiveMinutes|TenMinutes|FifteenMinutes|Week|Month|Year|Quarter)\s*\(",
            re.IGNORECASE,
        ),
    ),
    ("arrayExists", re.compile(r"\barrayExists\s*\(", re.IGNORECASE)),
    ("arrayMap", re.compile(r"\barrayMap\s*\(", re.IGNORECASE)),
    ("arrayFilter", re.compile(r"\barrayFilter\s*\(", re.IGNORECASE)),
    ("JSONExtract*", re.compile(r"\bJSONExtract[A-Za-z0-9_]*\s*\(", re.IGNORECASE)),
    ("multiSearchAny*", re.compile(r"\bmultiSearchAny[A-Za-z0-9_]*\s*\(", re.IGNORECASE)),
    ("argMax", re.compile(r"\bargMax\s*\(", re.IGNORECASE)),
    ("argMin", re.compile(r"\bargMin\s*\(", re.IGNORECASE)),
    ("uniqExact", re.compile(r"\buniqExact(?:If|Combined|State|Merge)?\s*\(", re.IGNORECASE)),
    ("formatDateTime", re.compile(r"\bformatDateTime\s*\(", re.IGNORECASE)),
    ("dictGet*", re.compile(r"\bdictGet[A-Za-z0-9_]*\s*\(", re.IGNORECASE)),
    (
        "FROM logs",
        re.compile(
            r"\bFROM\s+(?:`?nanosiem`?\s*\.\s*)?`?logs`?(?=\s|$|;|,|\)|$)",
            re.IGNORECASE,
        ),
    ),
    (
        "FROM nanosiem.ocsf_logs",
        re.compile(
            r"\bFROM\s+`?nanosiem`?\s*\.\s*`?ocsf_logs`?(?=\s|$|;|,|\)|$)",
            re.IGNORECASE,
        ),
    ),
)

RAW_SQL_START_RE = re.compile(r"^\s*(?:SELECT|WITH)\b", re.IGNORECASE)

# ClickHouse dictionary references scanned in Check 4.
CH_DICT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("dictGet*", re.compile(r"\bdictGet[A-Za-z0-9_]*\s*\(", re.IGNORECASE)),
    ("dictHas", re.compile(r"\bdictHas\s*\(", re.IGNORECASE)),
    ("clickhouse_dictionary", re.compile(r"\bclickhouse[_-]?dictionary\b", re.IGNORECASE)),
    ("SYSTEM RELOAD DICTIONARY", re.compile(r"\bSYSTEM\s+RELOAD\s+DICTIONARY\b", re.IGNORECASE)),
    (
        "clickhouse_dict_name",
        re.compile(
            r"\b(?:custom_ioc_enrichment_dict|ip_enrichment_dict|user_registry_dict|"
            r"enrichment_dict|ip_geo_attrs_dict)\b",
            re.IGNORECASE,
        ),
    ),
)

HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
KEYRING_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
KEYRING_MAX_BYTES = 65536
KEYRING_MAX_KEYS = 32
KEYRING_LEGACY_ID = "legacy-0"
ISO_TS_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})(?:[Tt ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?"
    r"([Zz]|[+-]\d{2}(?::?\d{2})?)?)?$"
)
PLACEHOLDER_RE = re.compile(
    r"^(?:change[_-]?me|replace[_-]?me|todo|example|placeholder|xxx+)$",
    re.IGNORECASE,
)
PUBLIC_DEV_ENCRYPTION_KEY = "nanosiem-default-key-32bytes!!"

# Exact mirror of nanosiem-core/src/known_public_secrets.rs SecretKind::EncryptionKey + PLACEHOLDERS.
KNOWN_PUBLIC_ENCRYPTION_KEYS: tuple[str, ...] = (
    "CHANGE_ME",
    "CHANGE_ME_GENERATED",
    "CHANGE_ME_GENERATE_WITH_OPENSSL_RAND_HEX_32",
    "nanosiem-default-key-32bytes!!",
    "your-encryption-key-change-in-production",
    "your_generated_key_here",
    "29131984fc00b782da58a3dfed607c3394506e9d11d01264719d91ec2fa8f7fd",
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
)

TMPFS_PREFIXES: tuple[str, ...] = ("/tmp", "/private/tmp", "/var/tmp", "/dev/shm")

# libpq URL query params safely mapped to PG* environment variables.
LIBPQ_QUERY_PARAM_TO_ENV: dict[str, str] = {
    "sslmode": "PGSSLMODE",
    "sslrootcert": "PGSSLROOTCERT",
    "sslcert": "PGSSLCERT",
    "sslkey": "PGSSLKEY",
    "connect_timeout": "PGCONNECT_TIMEOUT",
    "application_name": "PGAPPNAME",
    "target_session_attrs": "PGTARGETSESSIONATTRS",
}

DEFAULT_BACKFILL_EPS = 2000
DEFAULT_LOOKUP_BATCH_SIZE = 500
DEFAULT_PG_PAGE_SIZE = 2000
DEFAULT_TIMEOUT_SECS = 30
DEFAULT_SOURCE_TYPE_AUDIT_DAYS = 30
DEFAULT_INPLACE_OCSF_RETENTION_DAYS = 90
DEFAULT_CH_RETENTION_DAYS = 365

I64_MIN = -(1 << 63)
I64_MAX = (1 << 63) - 1
U64_MOD = 1 << 64


class PreflightError(RuntimeError):
    """Runtime, configuration, or query error (maps to exit code 1)."""


class ConnectivityError(PreflightError):
    """Database endpoint or container is unreachable (exit 3 under --probe-connectivity, exit 1 otherwise)."""


# --------------------------------------------------------------------------- Data Models


@dataclass
class CheckResult:
    id: str
    number: int
    title: str
    status: str  # PASS | WARN | FAIL
    summary: str
    details: dict[str, Any] = field(default_factory=dict)
    remediation: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "number": self.number,
            "title": self.title,
            "status": self.status,
            "summary": self.summary,
            "details": self.details,
            "remediation": self.remediation,
        }


@dataclass
class LookupTableMigrationResult:
    logical_name: str
    physical_table: str
    created_table: bool = False
    ch_live_rows: int = 0
    ch_tombstones: int = 0
    pg_rows_before: int = 0
    pg_rows_after: int = 0
    rows_staged: int = 0
    empty_nullable_coercions: int = 0
    batches: int = 0
    content_hash_match: bool = True
    verified: bool = True
    dry_run: bool = False
    action: str = "skipped"
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "logical_name": self.logical_name,
            "physical_table": self.physical_table,
            "created_table": self.created_table,
            "ch_live_rows": self.ch_live_rows,
            "ch_tombstones": self.ch_tombstones,
            "pg_rows_before": self.pg_rows_before,
            "pg_rows_after": self.pg_rows_after,
            "rows_staged": self.rows_staged,
            "empty_nullable_coercions": self.empty_nullable_coercions,
            "batches": self.batches,
            "content_hash_match": self.content_hash_match,
            "verified": self.verified,
            "dry_run": self.dry_run,
            "action": self.action,
        }
        if self.error:
            out["error"] = self.error
        return out


@dataclass
class PreflightReport:
    generated_at_utc: str
    checks: list[CheckResult]
    lookup_migration: list[LookupTableMigrationResult] | None = None
    dry_run: bool = False

    @property
    def counts(self) -> dict[str, int]:
        return {
            "pass": sum(1 for c in self.checks if c.status == STATUS_PASS),
            "warn": sum(1 for c in self.checks if c.status == STATUS_WARN),
            "fail": sum(1 for c in self.checks if c.status == STATUS_FAIL),
        }

    @property
    def overall_status(self) -> str:
        migration_failed = bool(
            self.lookup_migration and any(not r.verified for r in self.lookup_migration)
        )
        if migration_failed or any(c.status == STATUS_FAIL for c in self.checks):
            return STATUS_FAIL
        if any(c.status == STATUS_WARN for c in self.checks):
            return STATUS_WARN
        return STATUS_PASS

    @property
    def exit_code(self) -> int:
        return EXIT_FAIL if self.overall_status == STATUS_FAIL else EXIT_OK

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": REPORT_SCHEMA_VERSION,
            "generated_at_utc": self.generated_at_utc,
            "overall_status": self.overall_status,
            "exit_code": self.exit_code,
            "counts": self.counts,
            "checks": [c.to_dict() for c in self.checks],
        }
        if self.lookup_migration is not None:
            payload["lookup_migration"] = {
                "dry_run": self.dry_run,
                "all_verified": all(r.verified for r in self.lookup_migration),
                "tables": [r.to_dict() for r in self.lookup_migration],
            }
        return payload


# --------------------------------------------------------------------------- Helpers


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_ident(name: str, label: str = "identifier") -> str:
    if not name or not IDENT_RE.fullmatch(name):
        raise PreflightError(f"invalid SQL identifier for {label}: {name!r}")
    return name


def ch_quote_str(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("'", "\\'").replace("\x00", "")
    return f"'{escaped}'"


def pg_quote_ident(name: str, label: str = "identifier") -> str:
    validate_ident(name, label)
    return f'"{name}"'


def pg_quote_str(value: str) -> str:
    """Standard-conforming PostgreSQL string literal (NUL-stripped, single quotes doubled)."""
    cleaned = value.replace("\x00", "").replace("'", "''")
    return f"'{cleaned}'"


def pg_bigint_literal(val: int) -> str:
    """Parenthesized BIGINT literal so `-9223372036854775808` never fails operator precedence."""
    if val < I64_MIN or val > I64_MAX:
        raise PreflightError(f"BIGINT value out of range: {val!r}")
    return f"({val})::BIGINT"


def u64_to_pg_bigint(raw: Any) -> int:
    """Losslessly convert ClickHouse UInt64 row_id to PostgreSQL signed 64-bit BIGINT."""
    s = str(raw).strip()
    if not STRICT_INT_RE.fullmatch(s):
        raise PreflightError(f"invalid row_id integer literal: {raw!r}")
    val = int(s)
    if val < 0:
        if val < I64_MIN:
            raise PreflightError(f"row_id out of 64-bit range: {raw!r}")
        return val
    if val >= U64_MOD:
        raise PreflightError(f"row_id out of UInt64 range: {raw!r}")
    return val if val <= I64_MAX else val - U64_MOD


def normalize_parser_token(raw: str) -> str:
    """Normalize a parser or source_type name for matching across Vector/OCSF naming."""
    s = (raw or "").strip().lower()
    if not s:
        return ""
    s = re.sub(r"\s*\((?:json,\s*)?ocsf\)\s*$", "", s)
    for suffix in ("__json__ocsf_", "__ocsf_", "_ocsf", "-ocsf"):
        if s.endswith(suffix):
            s = s[: -len(suffix)]
    slug = re.sub(r"[^a-z0-9]+", "_", s).strip("_")
    return slug


def expand_parser_aliases(tokens: set[str]) -> set[str]:
    out = set(tokens)
    for tok in list(tokens):
        mapped = CANONICAL_PARSER_ALIASES.get(tok)
        if mapped:
            out.add(mapped)
    return out


def format_bytes(num_bytes: int | float) -> str:
    val = float(max(0, num_bytes))
    units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
    idx = 0
    while val >= 1024.0 and idx < len(units) - 1:
        val /= 1024.0
        idx += 1
    if idx == 0:
        return f"{int(val)} B"
    return f"{val:.2f} {units[idx]}"


def format_duration(seconds: float) -> str:
    total = max(0, int(math.ceil(seconds)))
    if total == 0:
        return "0s"
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if mins:
        parts.append(f"{mins}m")
    if secs and not days:
        parts.append(f"{secs}s")
    return " ".join(parts) if parts else "0s"


def read_secret_file(path_str: str, label: str) -> str:
    p = pathlib.Path(path_str)
    try:
        raw = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise PreflightError(f"failed to read {label} file {p}: {exc}") from exc
    secret = raw.rstrip("\r\n")
    if not secret:
        raise PreflightError(f"{label} file {p} is empty")
    return secret


def reject_url_embedded_password(url: str, flag_name: str, guidance: str) -> None:
    if not url:
        return
    parsed = urllib.parse.urlsplit(url)
    if parsed.password is not None:
        raise PreflightError(
            f"embedded password in {flag_name} CLI argument is forbidden (leaks in process argv); "
            f"{guidance}"
        )


def scrub_text(text: str, secrets_list: Iterable[str]) -> str:
    out = text
    out = re.sub(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)", r"\1[REDACTED]\3", out)
    out = re.sub(r"(PGPASSWORD|CLICKHOUSE_PASSWORD)=[^\s;'\"]+", r"\1=[REDACTED]", out)
    for secret in secrets_list:
        if secret and len(secret) >= 3:
            out = out.replace(secret, "[REDACTED]")
    return out


def parse_env_file(path: pathlib.Path) -> dict[str, str]:
    """Parse a Docker Compose-style .env file (last definition wins)."""
    if not path.is_file():
        return {}
    result: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        raise PreflightError(f"failed to read env file {path}: {exc}") from exc

    for raw_line in lines:
        line = raw_line.rstrip("\r").lstrip(" \t")
        if not line or line.startswith("#"):
            continue
        if re.match(r"^export[ \t]+", line):
            line = re.sub(r"^export[ \t]+", "", line, count=1)
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        key = k.strip()
        if not key:
            continue
        v = v.lstrip(" \t")
        if v.startswith('"'):
            out_chars: list[str] = []
            i = 1
            n = len(v)
            while i < n:
                ch = v[i]
                if ch == "\\" and i + 1 < n:
                    nxt = v[i + 1]
                    if nxt == "n":
                        out_chars.append("\n")
                    elif nxt == "t":
                        out_chars.append("\t")
                    else:
                        out_chars.append(nxt)
                    i += 2
                    continue
                if ch == '"':
                    break
                out_chars.append(ch)
                i += 1
            val = "".join(out_chars)
        elif v.startswith("'"):
            rest = v[1:]
            end = rest.find("'")
            val = rest[:end] if end >= 0 else rest
        else:
            m = re.search(r"[ \t]#", v)
            if m:
                v = v[: m.start()]
            val = v.strip()
        result[key] = val
    return result


def pg_env_from_url(
    pg_url: str,
    *,
    pg_password: str | None = None,
    base_env: dict[str, str] | None = None,
) -> tuple[dict[str, str], str]:
    """Parse PostgreSQL URL into libpq environment variables (credentials never on argv)."""
    parsed = urllib.parse.urlsplit(pg_url)
    if parsed.scheme not in ("postgres", "postgresql"):
        raise PreflightError(f"unsupported PostgreSQL URL scheme: {parsed.scheme!r}")
    env = dict(os.environ if base_env is None else base_env)
    if parsed.hostname:
        env["PGHOST"] = parsed.hostname
    if parsed.port:
        env["PGPORT"] = str(parsed.port)
    if parsed.username:
        env["PGUSER"] = urllib.parse.unquote(parsed.username)
    if pg_password is not None and pg_password != "":
        env["PGPASSWORD"] = pg_password
    elif parsed.password is not None:
        env["PGPASSWORD"] = urllib.parse.unquote(parsed.password)
    dbname = urllib.parse.unquote(parsed.path.lstrip("/")) or env.get("PGDATABASE", "nanosiem")
    env["PGDATABASE"] = dbname
    qs = urllib.parse.parse_qs(parsed.query)
    for param, env_key in LIBPQ_QUERY_PARAM_TO_ENV.items():
        if param in qs and qs[param]:
            env[env_key] = qs[param][0]
    return env, dbname


def resolve_effective_lookup_backend(
    env_map: dict[str, str],
    cli_override: str = "",
) -> str:
    """Resolve effective LOOKUP_STORAGE_BACKEND ('clickhouse' or 'postgres') matching nanosiem-api/src/config.rs."""
    raw = (
        cli_override
        or os.environ.get("LOOKUP_STORAGE_BACKEND", "")
        or env_map.get("LOOKUP_STORAGE_BACKEND", "")
    ).strip().lower()
    if raw in ("postgres", "postgresql", "pg"):
        return "postgres"
    if raw in ("clickhouse", "ch"):
        return "clickhouse"
    engine = (
        os.environ.get("NANO_STORAGE_ENGINE", "") or env_map.get("NANO_STORAGE_ENGINE", "")
    ).strip().lower()
    ocsf_dir = (
        os.environ.get("NANO_OCSF_DATA_DIR", "") or env_map.get("NANO_OCSF_DATA_DIR", "")
    ).strip()
    if engine == "nanostore" or bool(ocsf_dir):
        return "postgres"
    return "clickhouse"


# --------------------------------------------------------------------------- Clients


class ClickHouseClient:
    """Stdlib ClickHouse client supporting HTTP/HTTPS and streaming `docker exec clickhouse-client`."""

    def __init__(
        self,
        url: str = "http://127.0.0.1:8123",
        *,
        database: str = "nanosiem",
        user: str = "nanosiem",
        password: str = "",
        auth_mode: str = "headers",
        container: str = "",
        docker_bin: str = "docker",
        timeout: int = DEFAULT_TIMEOUT_SECS,
    ) -> None:
        self.database = validate_ident(database, "ch-database")
        self.user = user or "nanosiem"
        self.password = password or ""
        self.auth_mode = auth_mode
        self.container = container.strip()
        self.docker_bin = docker_bin
        self.timeout = max(1, int(timeout))
        self._http_send_readonly = True
        self._container_send_readonly = True

        if not self.container:
            parsed = urllib.parse.urlsplit(url)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise PreflightError(f"invalid ClickHouse URL: {url!r}")
            self.scheme = parsed.scheme
            self.host = parsed.hostname
            self.port = parsed.port
            self.base_path = parsed.path or "/"
        else:
            self.scheme = "docker"
            self.host = self.container
            self.port = None
            self.base_path = "/"

    def _connect_http(self, timeout_secs: int) -> http.client.HTTPConnection:
        if self.scheme == "https":
            return http.client.HTTPSConnection(
                self.host,
                self.port,
                timeout=timeout_secs,
                context=ssl.create_default_context(),
            )
        return http.client.HTTPConnection(self.host, self.port, timeout=timeout_secs)

    def _headers(self) -> dict[str, str]:
        headers: dict[str, str] = {"Content-Type": "text/plain; charset=utf-8"}
        if self.auth_mode == "basic":
            raw = f"{self.user}:{self.password}".encode("utf-8")
            headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
        else:
            if self.user:
                headers["X-ClickHouse-User"] = self.user
            if self.password:
                headers["X-ClickHouse-Key"] = self.password
        return headers

    def _stream_container_rows(
        self,
        sql: str,
        *,
        max_exec_secs: int,
        is_ping: bool = False,
    ) -> Iterator[dict[str, Any]]:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", self.user):
            raise PreflightError(f"invalid ClickHouse user for container exec: {self.user!r}")

        for attempt in range(2):
            env = dict(os.environ)
            cmd = [self.docker_bin, "exec", "-i"]
            ro_flag = " --readonly=1" if self._container_send_readonly else ""
            script = (
                'CLICKHOUSE_USER="$NANO_PF_CH_USER" '
                'CLICKHOUSE_PASSWORD="${NANO_PF_CH_PASS:-${CLICKHOUSE_NANOSIEM_PASSWORD:-${CLICKHOUSE_PASSWORD:-}}}" '
                f'exec clickhouse-client{ro_flag} --database "$NANO_PF_CH_DB" '
                f"--max_execution_time={max_exec_secs}"
            )
            env["NANO_PF_CH_USER"] = self.user
            env["NANO_PF_CH_DB"] = self.database
            cmd.extend(["-e", "NANO_PF_CH_USER", "-e", "NANO_PF_CH_DB"])
            if self.password:
                env["NANO_PF_CH_PASS"] = self.password
                cmd.extend(["-e", "NANO_PF_CH_PASS"])
            cmd.extend([self.container, "sh", "-c", script])

            try:
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=env,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
            except OSError as exc:
                err_cls = ConnectivityError if is_ping else PreflightError
                raise err_cls(
                    scrub_text(f"ClickHouse container exec failed: {exc}", [self.password])
                ) from exc

            assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
            emitted_any = False
            try:
                proc.stdin.write(sql)
                proc.stdin.close()
                for raw_line in proc.stdout:
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except ValueError as exc:
                        raise PreflightError(f"malformed JSONEachRow from ClickHouse: {exc}") from exc
                    if not isinstance(obj, dict):
                        raise PreflightError(
                            f"expected JSON object from ClickHouse, got {type(obj).__name__}"
                        )
                    emitted_any = True
                    yield obj
                stderr_out = proc.stderr.read()
                rc = proc.wait(timeout=max(10, self.timeout))
            except subprocess.TimeoutExpired as exc:
                proc.kill()
                proc.wait()
                err_cls = ConnectivityError if is_ping else PreflightError
                raise err_cls(
                    f"ClickHouse container query timed out after {max_exec_secs}s"
                ) from exc
            except BaseException:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                raise

            if rc == 0:
                return
            err = scrub_text(stderr_out.strip()[:400], [self.password])
            err_lc = err.lower()
            if (
                attempt == 0
                and not emitted_any
                and self._container_send_readonly
                and ("cannot modify" in err_lc or "readonly" in err_lc)
            ):
                self._container_send_readonly = False
                continue
            is_auth_err = any(
                tok in err_lc
                for tok in ("authentication failed", "wrong password", "unknown user", "access_denied")
            )
            err_cls = ConnectivityError if (is_ping and not is_auth_err) else PreflightError
            raise err_cls(f"ClickHouse container query failed (exit {rc}): {err}")

    def _stream_http_rows(
        self,
        sql: str,
        *,
        max_exec_secs: int,
        is_ping: bool = False,
    ) -> Iterator[dict[str, Any]]:
        params: dict[str, str] = {"database": self.database}
        if self._http_send_readonly:
            params["readonly"] = "1"
            params["max_execution_time"] = str(max_exec_secs)

        for attempt in range(2):
            path = f"{self.base_path}?{urllib.parse.urlencode(params)}"
            conn = self._connect_http(max_exec_secs + 10)
            try:
                body = sql.encode("utf-8")
                headers = self._headers()
                headers["Content-Length"] = str(len(body))
                conn.request("POST", path, body=body, headers=headers)
                resp = conn.getresponse()
                if resp.status != 200:
                    err_body = scrub_text(
                        resp.read().decode("utf-8", errors="replace")[:500],
                        [self.password],
                    )
                    # Already-readonly ClickHouse user profiles refuse modifying `readonly` or settings.
                    if (
                        attempt == 0
                        and self._http_send_readonly
                        and resp.status in (403, 500)
                        and ("Cannot modify" in err_body or "readonly" in err_body.lower())
                    ):
                        self._http_send_readonly = False
                        params = {"database": self.database}
                        continue
                    err_cls = ConnectivityError if (is_ping and resp.status >= 500) else PreflightError
                    raise err_cls(f"ClickHouse HTTP {resp.status}: {err_body}")

                while True:
                    raw_line = resp.readline()
                    if not raw_line:
                        break
                    text = raw_line.decode("utf-8", errors="replace").strip()
                    if not text:
                        continue
                    try:
                        obj = json.loads(text)
                    except ValueError as exc:
                        raise PreflightError(
                            f"malformed JSONEachRow from ClickHouse: {exc}"
                        ) from exc
                    if not isinstance(obj, dict):
                        raise PreflightError(
                            f"expected JSON object from ClickHouse, got {type(obj).__name__}"
                        )
                    yield obj
                return
            except (OSError, http.client.HTTPException) as exc:
                err_cls = ConnectivityError if is_ping else PreflightError
                raise err_cls(
                    scrub_text(f"ClickHouse HTTP transport error: {exc}", [self.password])
                ) from exc
            finally:
                conn.close()

    def stream_json_rows(
        self,
        sql: str,
        *,
        max_exec_secs: int | None = None,
    ) -> Iterator[dict[str, Any]]:
        limit = max(1, int(max_exec_secs if max_exec_secs is not None else self.timeout))
        if self.container:
            yield from self._stream_container_rows(sql, max_exec_secs=limit, is_ping=False)
        else:
            yield from self._stream_http_rows(sql, max_exec_secs=limit, is_ping=False)

    def query_json_rows(
        self,
        sql: str,
        *,
        max_exec_secs: int | None = None,
    ) -> list[dict[str, Any]]:
        return list(self.stream_json_rows(sql, max_exec_secs=max_exec_secs))

    def ping(self) -> None:
        if self.container:
            rows = list(
                self._stream_container_rows(
                    "SELECT 1 AS ok FORMAT JSONEachRow",
                    max_exec_secs=self.timeout,
                    is_ping=True,
                )
            )
        else:
            rows = list(
                self._stream_http_rows(
                    "SELECT 1 AS ok FORMAT JSONEachRow",
                    max_exec_secs=self.timeout,
                    is_ping=True,
                )
            )
        if not rows or int(rows[0].get("ok", 0)) != 1:
            raise ConnectivityError("ClickHouse connectivity check returned unexpected response")

    def table_exists(self, table: str) -> bool:
        validate_ident(table, "table")
        rows = self.query_json_rows(
            "SELECT count() AS cnt FROM system.tables "
            f"WHERE database = {ch_quote_str(self.database)} "
            f"AND name = {ch_quote_str(table)} "
            "FORMAT JSONEachRow"
        )
        return bool(rows and int(rows[0].get("cnt", 0)) > 0)


class PostgresClient:
    """PostgreSQL client backed by `psql` (direct or `docker exec`) with credentials strictly in env."""

    def __init__(
        self,
        *,
        pg_url: str = "",
        pg_password: str = "",
        psql_bin: str = "psql",
        container: str = "",
        docker_bin: str = "docker",
        pg_user: str = "",
        pg_database: str = "",
        timeout: int = DEFAULT_TIMEOUT_SECS,
    ) -> None:
        self.psql_bin = psql_bin or "psql"
        self.container = container.strip()
        self.docker_bin = docker_bin
        self.timeout = max(1, int(timeout))
        self._secret_password = pg_password or ""
        self._table_cols_cache: dict[str, set[str]] = {}
        self._table_exists_cache: dict[str, bool] = {}

        if self.container:
            self.env = dict(os.environ)
            self.pg_user = pg_user or os.environ.get("PGUSER", "")
            self.pg_database = pg_database or os.environ.get("PGDATABASE", "")
            if pg_password:
                self.env["PGPASSWORD"] = pg_password
        elif pg_url:
            env, _db = pg_env_from_url(pg_url, pg_password=pg_password or None)
            self.env = env
            self._secret_password = env.get("PGPASSWORD", self._secret_password)
            self.pg_user = env.get("PGUSER", "")
            self.pg_database = env.get("PGDATABASE", "")
        else:
            self.env = dict(os.environ)
            if pg_user and "PGUSER" not in self.env:
                self.env["PGUSER"] = pg_user
            if pg_database and "PGDATABASE" not in self.env:
                self.env["PGDATABASE"] = pg_database
            if pg_password:
                self.env["PGPASSWORD"] = pg_password
            self._secret_password = self.env.get("PGPASSWORD", self._secret_password)
            self.pg_user = self.env.get("PGUSER", "")
            self.pg_database = self.env.get("PGDATABASE", "")

    def _run_psql(
        self,
        sql_stdin: str,
        *,
        tuples_only: bool = True,
        timeout_secs: int | None = None,
        is_ping: bool = False,
    ) -> str:
        eff_timeout = max(1, int(timeout_secs if timeout_secs is not None else self.timeout))
        if self.container:
            env = dict(self.env)
            cmd = [self.docker_bin, "exec", "-i"]
            flags = "-X -q -v ON_ERROR_STOP=1"
            if tuples_only:
                flags += " -A -t"
            if self._secret_password:
                env["PGPASSWORD"] = self._secret_password
                cmd.extend(["-e", "PGPASSWORD"])
            if self.pg_user:
                env["NANO_PF_PGUSER"] = self.pg_user
                cmd.extend(["-e", "NANO_PF_PGUSER"])
            if self.pg_database:
                env["NANO_PF_PGDB"] = self.pg_database
                cmd.extend(["-e", "NANO_PF_PGDB"])
            shell_cmd = (
                f"exec psql {flags} "
                '-U "${NANO_PF_PGUSER:-${POSTGRES_USER:-nanosiem}}" '
                '-d "${NANO_PF_PGDB:-${POSTGRES_DB:-${POSTGRES_USER:-nanosiem}}}"'
            )
            cmd.extend([self.container, "sh", "-c", shell_cmd])
        else:
            env = self.env
            cmd = [self.psql_bin, "--no-psqlrc", "-q", "-v", "ON_ERROR_STOP=1"]
            if tuples_only:
                cmd.extend(["--tuples-only", "--no-align"])

        try:
            proc = subprocess.run(
                cmd,
                input=sql_stdin,
                env=env,
                capture_output=True,
                text=True,
                timeout=eff_timeout + 10,
                check=False,
            )
        except FileNotFoundError as exc:
            # Missing psql/docker binary is a local dependency/config error (exit 1), never "DB unreachable".
            raise PreflightError(f"PostgreSQL client binary not found ({cmd[0]!r}): {exc}") from exc
        except (OSError, subprocess.SubprocessError) as exc:
            err_cls = ConnectivityError if is_ping else PreflightError
            raise err_cls(
                scrub_text(f"PostgreSQL execution failed: {exc}", [self._secret_password])
            ) from exc
        if proc.returncode != 0:
            err = scrub_text((proc.stderr or proc.stdout).strip()[:500], [self._secret_password])
            err_lc = err.lower()
            is_auth_err = any(
                tok in err_lc
                for tok in (
                    "authentication failed",
                    "no password supplied",
                    "fe_sendauth",
                    "does not exist",
                    "permission denied",
                )
            )
            err_cls = ConnectivityError if (is_ping and not is_auth_err) else PreflightError
            raise err_cls(f"PostgreSQL query failed (exit {proc.returncode}): {err}")
        return proc.stdout

    def query_json_rows(self, sql: str, *, is_ping: bool = False) -> list[dict[str, Any]]:
        """Execute a strictly read-only SELECT and return rows as a list of dicts.

        Uses `jsonb_agg(to_jsonb(q))::text` (compact JSON with zero embedded row-separator newlines)
        and parses the full stdout payload so multi-row outputs always parse cleanly.
        """
        clean_sql = sql.strip().rstrip(";")
        body = (
            "BEGIN TRANSACTION READ ONLY;\n"
            f"SET LOCAL statement_timeout = '{self.timeout}s';\n"
            "SET LOCAL client_min_messages = warning;\n"
            "SET LOCAL TimeZone = 'UTC';\n"
            f"SELECT coalesce(jsonb_agg(to_jsonb(q)), '[]'::jsonb)::text FROM ({clean_sql}) q;\n"
            "COMMIT;\n"
        )
        out = self._run_psql(body, tuples_only=True, is_ping=is_ping).strip()
        if not out:
            return []
        try:
            parsed = json.loads(out)
        except ValueError as exc:
            raise PreflightError(f"failed to parse PostgreSQL JSON output: {exc}") from exc
        if not isinstance(parsed, list):
            raise PreflightError(
                f"expected JSON array from PostgreSQL, got {type(parsed).__name__}"
            )
        return parsed

    def execute_write_sql(self, sql_script: str, *, timeout_secs: int | None = None) -> None:
        """Execute a write SQL script (ONLY invoked by opt-in `--migrate-lookups`)."""
        self._run_psql(sql_script, tuples_only=True, timeout_secs=timeout_secs)
        self._table_exists_cache.clear()
        self._table_cols_cache.clear()

    def ping(self) -> None:
        rows = self.query_json_rows("SELECT 1 AS ok", is_ping=True)
        if not rows or int(rows[0].get("ok", 0)) != 1:
            raise ConnectivityError("PostgreSQL connectivity check returned unexpected response")

    def table_exists(self, table: str) -> bool:
        validate_ident(table, "table")
        if table in self._table_exists_cache:
            return self._table_exists_cache[table]
        rows = self.query_json_rows(
            f"SELECT to_regclass({pg_quote_str('public.' + pg_quote_ident(table))}) IS NOT NULL AS exists"
        )
        exists = bool(rows and rows[0].get("exists"))
        self._table_exists_cache[table] = exists
        return exists

    def table_columns(self, table: str) -> set[str]:
        validate_ident(table, "table")
        if table in self._table_cols_cache:
            return self._table_cols_cache[table]
        rows = self.query_json_rows(
            "SELECT column_name FROM information_schema.columns "
            f"WHERE table_schema = current_schema() AND table_name = {pg_quote_str(table)}"
        )
        cols = {str(r["column_name"]) for r in rows if r.get("column_name")}
        self._table_cols_cache[table] = cols
        return cols


# --------------------------------------------------------------------------- Parser & Path Discovery


def _parse_parser_yaml_metadata(path: pathlib.Path) -> dict[str, Any]:
    """Extract `name`, `display_name`, and `match_values` from a parser.yaml using stdlib only."""
    meta: dict[str, Any] = {"name": "", "display_name": "", "match_values": []}
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return meta

    in_match_values = False
    for raw in lines:
        if raw.startswith("parser_vrl:"):
            break
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if in_match_values:
            if raw.startswith((" ", "\t")) and stripped.startswith("-"):
                item = stripped[1:].strip().strip("\"'")
                if item:
                    meta["match_values"].append(item)
                continue
            if not raw.startswith((" ", "\t")):
                in_match_values = False

        if raw.startswith("name:"):
            meta["name"] = raw.split(":", 1)[1].strip().strip("\"'")
        elif raw.startswith("display_name:"):
            meta["display_name"] = raw.split(":", 1)[1].strip().strip("\"'")
        elif raw.startswith("match_values:"):
            rest = raw.split(":", 1)[1].strip()
            if rest.startswith("[") and rest.endswith("]"):
                inner = rest[1:-1]
                for part in inner.split(","):
                    item = part.strip().strip("\"'")
                    if item:
                        meta["match_values"].append(item)
            else:
                in_match_values = True
    return meta


def discover_builtin_ocsf_parsers(parsers_dir: pathlib.Path | None) -> tuple[set[str], int, bool]:
    """Return `(normalized_tokens, parser_count, dir_found)` for built-in OCSF parsers."""
    tokens: set[str] = set()
    if parsers_dir is None or not parsers_dir.is_dir():
        return tokens, 0, False

    parser_files: list[tuple[str, pathlib.Path]] = []
    try:
        entries = sorted(parsers_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return tokens, 0, False

    for entry in entries:
        if entry.is_dir():
            candidate = entry / "parser.yaml"
            if candidate.is_file():
                parser_files.append((entry.name, candidate))
            else:
                candidate_yml = entry / "parser.yml"
                if candidate_yml.is_file():
                    parser_files.append((entry.name, candidate_yml))
        elif entry.is_file() and entry.suffix in (".yaml", ".yml"):
            parser_files.append((entry.stem, entry))

    for stem, yaml_path in parser_files:
        tok = normalize_parser_token(stem)
        if tok:
            tokens.add(tok)
        meta = _parse_parser_yaml_metadata(yaml_path)
        for key in ("name", "display_name"):
            tok = normalize_parser_token(meta.get(key, ""))
            if tok:
                tokens.add(tok)
        for mv in meta.get("match_values", []):
            tok = normalize_parser_token(mv)
            if tok:
                tokens.add(tok)

    return tokens, len(parser_files), True


def _parse_vector_router_routes(vector_dir: pathlib.Path) -> dict[str, list[str]]:
    """Extract stem -> [source_type, ...] mappings from optional `_router.toml`."""
    router_file = vector_dir / "_router.toml"
    if not router_file.is_file():
        return {}
    routes: dict[str, list[str]] = {}
    try:
        text = router_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    for line in text.splitlines():
        m = re.match(r"^\s*([A-Za-z0-9_]+)\s*=\s*'.*includes\(\[([^\]]*)\]", line)
        if not m:
            continue
        stem = m.group(1).strip()
        if stem == "generic":
            continue
        vals = [
            v.strip().strip("\"'")
            for v in m.group(2).split(",")
            if v.strip().strip("\"'")
        ]
        if vals:
            routes[stem] = vals
    return routes


def discover_vector_toml_parsers(vector_dir: pathlib.Path | None) -> list[dict[str, Any]]:
    """Inspect optional Vector `config/vector/sources/parsers/*.toml` directory."""
    if vector_dir is None or not vector_dir.is_dir():
        return []
    router_routes = _parse_vector_router_routes(vector_dir)
    found: list[dict[str, Any]] = []
    try:
        entries = sorted(vector_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return []
    for entry in entries:
        if not entry.is_file() or entry.suffix != ".toml":
            continue
        if entry.name.startswith("_"):
            continue
        display_name = ""
        try:
            for line in entry.read_text(encoding="utf-8", errors="replace").splitlines()[:15]:
                m = re.match(r"^#\s*Auto-generated Vector configuration for parser:\s*(.+)$", line)
                if m:
                    display_name = m.group(1).strip()
                    break
        except OSError:
            pass
        found.append(
            {
                "file": entry.name,
                "stem": entry.stem,
                "display_name": display_name,
                "routed_source_types": router_routes.get(entry.stem, []),
            }
        )
    return found


def resolve_parsers_dir(
    cli_parsers_dir: str | None,
    install_dir: pathlib.Path,
    env_map: dict[str, str],
) -> pathlib.Path | None:
    if cli_parsers_dir:
        return pathlib.Path(cli_parsers_dir)
    candidates: list[pathlib.Path] = []
    env_parsers = os.environ.get("NANO_PARSERS_DIR") or env_map.get("NANO_PARSERS_DIR", "")
    if env_parsers.strip():
        candidates.append(pathlib.Path(env_parsers.strip()))
    candidates.extend(
        [
            install_dir / "etc" / "nanosiem" / "parsers",
            pathlib.Path("/etc/nanosiem/parsers"),
            install_dir / "deploy" / "parsers-ocsf",
            pathlib.Path("etc/nanosiem/parsers"),
            pathlib.Path("deploy/parsers-ocsf"),
        ]
    )
    for cand in candidates:
        if cand.is_dir():
            return cand
    return install_dir / "etc" / "nanosiem" / "parsers"


def _probe_docker_data_path(docker_bin: str = "docker") -> pathlib.Path | None:
    """Best-effort host path discovery for Docker `nanostore_data` volume or `DockerRootDir`."""
    if not shutil.which(docker_bin):
        return None
    # First check if a `nanostore_data` volume already exists and has a host mountpoint.
    try:
        vol_ls = subprocess.run(
            [docker_bin, "volume", "ls", "--format", "{{.Name}}"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if vol_ls.returncode == 0:
            for name in vol_ls.stdout.splitlines():
                name = name.strip()
                if name == "nanostore_data" or name.endswith("_nanostore_data"):
                    insp = subprocess.run(
                        [docker_bin, "volume", "inspect", "-f", "{{.Mountpoint}}", name],
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                    mp = insp.stdout.strip()
                    if insp.returncode == 0 and mp and pathlib.Path(mp).exists():
                        return pathlib.Path(mp)
    except (OSError, subprocess.SubprocessError):
        pass
    # Fall back to DockerRootDir (where named volumes like nanostore_data will be created).
    try:
        info = subprocess.run(
            [docker_bin, "info", "--format", "{{.DockerRootDir}}"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        root_dir = info.stdout.strip()
        if info.returncode == 0 and root_dir and pathlib.Path(root_dir).exists():
            return pathlib.Path(root_dir)
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def resolve_data_dir(
    cli_data_dir: str | None,
    install_dir: pathlib.Path,
    env_map: dict[str, str],
) -> pathlib.Path:
    if cli_data_dir:
        return pathlib.Path(cli_data_dir)
    env_dir = (
        os.environ.get("NANO_PREFLIGHT_DATA_DIR")
        or os.environ.get("NANO_OCSF_DATA_DIR")
        or env_map.get("NANO_OCSF_DATA_DIR", "")
    )
    if env_dir.strip():
        cand = pathlib.Path(env_dir.strip())
        if cand.exists():
            return cand
    docker_path = _probe_docker_data_path()
    if docker_path is not None:
        return docker_path
    docker_default = pathlib.Path("/var/lib/docker")
    if docker_default.exists():
        return docker_default
    if install_dir.exists():
        return install_dir
    return pathlib.Path(".")


# --------------------------------------------------------------------------- Lookup Parity & Decoding


def _resolve_col_type(raw_type: Any) -> tuple[str, str]:
    key = str(raw_type or "text").strip().lower()
    if key not in COLUMN_TYPE_TO_PG:
        raise PreflightError(f"unsupported lookup column data_type: {raw_type!r}")
    return COLUMN_TYPE_TO_PG[key]


def _decode_ch_lookup_row(
    live_row: dict[str, Any],
    stored_key: str,
    columns: list[dict[str, Any]],
) -> tuple[int, dict[str, Any]]:
    """Decode one ClickHouse `lookup_rows` live row into `(pg_row_id, col_values)`.

    Values decoded from `cols_json` retain their exact JSON types (so JSON string `"123"` is NOT
    re-parsed into integer `123`). `key_raw` is always a ClickHouse non-null String (matching
    `ClickHouseLookupRepository::decode_row`: NULL text keys are represented as `""`).
    """
    pg_row_id = u64_to_pg_bigint(live_row.get("row_id", 0))
    key_raw = str(live_row.get("key_raw") if live_row.get("key_raw") is not None else "")
    cols_json_raw = live_row.get("cols_json") or "{}"
    try:
        cols_obj = json.loads(cols_json_raw) if isinstance(cols_json_raw, str) else cols_json_raw
    except ValueError as exc:
        raise PreflightError(f"malformed cols_json for row_id={pg_row_id}: {exc}") from exc
    if not isinstance(cols_obj, dict):
        raise PreflightError(f"expected JSON object in cols_json for row_id={pg_row_id}")

    decoded: dict[str, Any] = {}
    for col in columns:
        cname = str(col.get("name") or "")
        if cname == stored_key:
            decoded[cname] = key_raw
        else:
            decoded[cname] = cols_obj.get(cname, None)
    return pg_row_id, decoded


def _canonicalize_timestamp(raw: str) -> str:
    """Normalize ISO-8601 / PostgreSQL TIMESTAMPTZ / YYYY-MM-DD strings to canonical UTC microseconds.

    Mirrors `PostgresLookupRepository::parse_timestamp` (`RFC3339`, space-separated ISO-8601,
    timezone-naive UTC, and date-only `YYYY-MM-DD` -> midnight UTC) and parses via explicit regex
    so arbitrary fractional-second widths (`.5`, `.12`) work identically on Python 3.9+.
    """
    s = raw.strip()
    if not s:
        return ""
    m = ISO_TS_RE.fullmatch(s)
    if not m:
        return s
    year, month, day, hour, minute, second, frac, tz_raw = m.groups()
    h = int(hour) if hour is not None else 0
    mi = int(minute) if minute is not None else 0
    sec = int(second) if second is not None else 0
    micro = int((frac or "").ljust(6, "0")[:6])
    tzinfo: dt.tzinfo = dt.timezone.utc
    if tz_raw and tz_raw not in ("Z", "z"):
        sign = 1 if tz_raw[0] == "+" else -1
        tz_digits = tz_raw[1:].replace(":", "")
        tz_h = int(tz_digits[:2])
        tz_m = int(tz_digits[2:4]) if len(tz_digits) >= 4 else 0
        tzinfo = dt.timezone(dt.timedelta(minutes=sign * (tz_h * 60 + tz_m)))
    try:
        parsed = dt.datetime(int(year), int(month), int(day), h, mi, sec, micro, tzinfo=tzinfo)
    except ValueError:
        return s
    utc_dt = parsed.astimezone(dt.timezone.utc)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _canonical_value_for_hash(value: Any, canonical_type: str, *, from_key_raw: bool = False) -> Any:
    """Normalize a cell value across ClickHouse and PostgreSQL so equivalent rows hash identically."""
    if value is None:
        return None
    if canonical_type == "text":
        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, (dict, list)):
            return json.dumps(value, sort_keys=True, separators=(",", ":"))
        return str(value)
    if canonical_type == "integer":
        if isinstance(value, bool):
            return 1 if value else 0
        if isinstance(value, int):
            return value
        s = str(value).strip()
        if not s:
            return None
        if STRICT_INT_RE.fullmatch(s):
            return int(s)
        return f"__invalid_int__:{s}"
    if canonical_type == "float":
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
        s = str(value).strip()
        if not s:
            return None
        if STRICT_FLOAT_RE.fullmatch(s):
            return float(s)
        return f"__invalid_float__:{s}"
    if canonical_type == "boolean":
        if isinstance(value, bool):
            return value
        s = str(value).strip().lower()
        if not s:
            return None
        if s in ("true", "t", "1", "yes"):
            return True
        if s in ("false", "f", "0", "no"):
            return False
        return f"__invalid_bool__:{s}"
    if canonical_type == "timestamp":
        s = str(value).strip()
        return _canonicalize_timestamp(s) if s else None
    if canonical_type == "json":
        if from_key_raw and isinstance(value, str):
            s = value.strip()
            if not s:
                return None
            try:
                return json.loads(s)
            except ValueError:
                return value
        return value
    return value


def _hash_lookup_row(
    pg_row_id: int,
    row_dict: dict[str, Any],
    col_specs: list[tuple[str, str, str, bool]],
    *,
    stored_key: str = "",
) -> int:
    """Return a 256-bit integer SHA-256 digest for one canonicalized lookup row."""
    canonical_cells = []
    for cname, canon, _pg_type, _nullable in col_specs:
        val = _canonical_value_for_hash(
            row_dict.get(cname),
            canon,
            from_key_raw=(bool(stored_key) and cname == stored_key),
        )
        canonical_cells.append([cname, val])
    payload = json.dumps(
        [pg_row_id, canonical_cells],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return int.from_bytes(hashlib.sha256(payload).digest(), "big")


def _compute_ch_lookup_fingerprint(
    ch: ClickHouseClient,
    physical_table: str,
    columns: list[dict[str, Any]],
    primary_key: str | None,
) -> tuple[int, str]:
    """Stream live deduped rows from ClickHouse and return `(row_count, hex_xor_digest)`."""
    col_specs = [
        (
            validate_ident(str(c.get("name") or ""), "lookup_column"),
            *_resolve_col_type(c.get("data_type")),
            bool(c.get("nullable", True)),
        )
        for c in columns
    ]
    stored_key = primary_key or (col_specs[0][0] if col_specs else "")
    sql = (
        "SELECT row_id, "
        "argMax(key_raw, version) AS key_raw, "
        "argMax(cols_json, version) AS cols_json, "
        "argMax(deleted, version) AS d "
        f"FROM {ch.database}.lookup_rows "
        f"WHERE lookup_table_name = {ch_quote_str(physical_table)} "
        "GROUP BY row_id "
        "HAVING d = 0 "
        "FORMAT JSONEachRow"
    )
    count = 0
    xor_acc = 0
    for ch_row in ch.stream_json_rows(sql, max_exec_secs=max(ch.timeout, 300)):
        pg_row_id, decoded = _decode_ch_lookup_row(ch_row, stored_key, columns)
        xor_acc ^= _hash_lookup_row(pg_row_id, decoded, col_specs, stored_key=stored_key)
        count += 1
    return count, f"{xor_acc:064x}"


def _compute_pg_lookup_fingerprint(
    pg: PostgresClient,
    physical_table: str,
    columns: list[dict[str, Any]],
    *,
    page_size: int = DEFAULT_PG_PAGE_SIZE,
) -> tuple[int, str]:
    """Keyset-paginate physical PG lookup table and return `(row_count, hex_xor_digest)`."""
    q_table = pg_quote_ident(physical_table, "physical_table")
    col_specs = [
        (
            validate_ident(str(c.get("name") or ""), "lookup_column"),
            *_resolve_col_type(c.get("data_type")),
            bool(c.get("nullable", True)),
        )
        for c in columns
    ]
    select_cols = ['"_row_id"'] + [pg_quote_ident(c[0]) for c in col_specs]
    select_list = ", ".join(select_cols)

    count = 0
    xor_acc = 0
    cursor: int | None = None
    while True:
        where = f' WHERE "_row_id" > {pg_bigint_literal(cursor)}' if cursor is not None else ""
        sql = (
            f"SELECT {select_list} FROM {q_table}{where} "
            f'ORDER BY "_row_id" ASC LIMIT {int(page_size)}'
        )
        page = pg.query_json_rows(sql)
        if not page:
            break
        for row in page:
            rid = u64_to_pg_bigint(row.get("_row_id", 0))
            xor_acc ^= _hash_lookup_row(rid, row, col_specs, stored_key="")
            count += 1
            cursor = rid
        if len(page) < page_size:
            break
    return count, f"{xor_acc:064x}"


# --------------------------------------------------------------------------- Checks 1-9


def _load_forged_parsers(pg: PostgresClient) -> tuple[set[str], set[str], int]:
    """Return `(normalized_names_and_hints, linked_log_source_ids, active_count)`."""
    if not pg.table_exists("forged_parsers"):
        return set(), set(), 0
    cols = pg.table_columns("forged_parsers")
    select_parts = ["name", "status"]
    if "source_hint" in cols:
        select_parts.append("source_hint")
    if "log_source_id" in cols:
        select_parts.append("log_source_id::text AS log_source_id")
    rows = pg.query_json_rows(
        f"SELECT {', '.join(select_parts)} FROM forged_parsers WHERE status = 'active'"
    )
    tokens: set[str] = set()
    linked_ids: set[str] = set()
    for row in rows:
        for key in ("name", "source_hint"):
            tok = normalize_parser_token(str(row.get(key) or ""))
            if tok:
                tokens.add(tok)
        ls_id = row.get("log_source_id")
        if ls_id:
            linked_ids.add(str(ls_id))
    return tokens, linked_ids, len(rows)


def _extract_parser_path_token(source_parser_path: str) -> str:
    """Extract canonical parser folder/stem name from `parsers/<name>/parser.yaml`."""
    p = (source_parser_path or "").strip()
    if not p:
        return ""
    path_obj = pathlib.PurePosixPath(p.replace("\\", "/"))
    if path_obj.name in ("parser.yaml", "parser.yml") and path_obj.parent.name:
        return normalize_parser_token(path_obj.parent.name)
    return normalize_parser_token(path_obj.stem)


def check_1_custom_vrl_parsers(
    pg: PostgresClient,
    parsers_dir: pathlib.Path | None,
    vector_parsers_dir: pathlib.Path | None,
) -> CheckResult:
    """Check 1 — Custom Vector-era VRL parsers vs built-in & forged OCSF parsers."""
    builtin_tokens, builtin_count, parsers_dir_found = discover_builtin_ocsf_parsers(parsers_dir)
    forged_tokens, forged_log_source_ids, forged_count = _load_forged_parsers(pg)
    covered_tokens = expand_parser_aliases(
        builtin_tokens | forged_tokens | NATIVE_RECEIVER_PARSER_TOKENS
    )

    unmatched_sources: list[dict[str, Any]] = []
    native_otlp_custom_vrl_sources: list[dict[str, Any]] = []
    extension_overlays: list[dict[str, Any]] = []
    enrichment_vrl_sources: list[dict[str, Any]] = []
    vector_only_configs: list[dict[str, Any]] = []
    unmatched_routing_targets: list[str] = []
    unmatched_vector_tomls: list[dict[str, Any]] = []

    if pg.table_exists("log_sources"):
        cols = pg.table_columns("log_sources")
        select_cols = [
            "id::text AS id",
            "name",
            "source_type",
            "enabled",
            "deployed",
            "COALESCE(length(trim(parser_vrl)), 0) AS vrl_len",
        ]
        for opt_col in (
            "match_values",
            "extension_enabled",
            "kind",
            "lifecycle_status",
            "source_parser_path",
        ):
            if opt_col in cols:
                select_cols.append(opt_col)
        if "extension_vrl" in cols:
            select_cols.append("COALESCE(length(trim(extension_vrl)), 0) AS ext_vrl_len")

        rows = pg.query_json_rows(
            f"SELECT {', '.join(select_cols)} FROM log_sources "
            "WHERE enabled = true OR deployed = true ORDER BY name"
        )
        for row in rows:
            ls_id = str(row.get("id") or "")
            name = str(row.get("name") or "")
            kind = str(row.get("kind") or "log").lower()
            vrl_len = int(row.get("vrl_len") or 0)
            ext_enabled = bool(row.get("extension_enabled"))
            ext_vrl_len = int(row.get("ext_vrl_len") or 0)

            if kind == "enrichment":
                enrichment_vrl_sources.append(
                    {"id": ls_id, "name": name, "source_type": str(row.get("source_type") or "")}
                )
                continue

            candidate_tokens = {normalize_parser_token(name)}
            path_tok = _extract_parser_path_token(str(row.get("source_parser_path") or ""))
            if path_tok:
                candidate_tokens.add(path_tok)
            mvs = row.get("match_values") or []
            if isinstance(mvs, list):
                for mv in mvs:
                    tok = normalize_parser_token(str(mv))
                    if tok:
                        candidate_tokens.add(tok)
            candidate_tokens = expand_parser_aliases(candidate_tokens)
            candidate_tokens.discard("")

            is_covered = (ls_id in forged_log_source_ids) or bool(
                candidate_tokens & covered_tokens
            )
            source_type_norm = normalize_parser_token(str(row.get("source_type") or ""))
            if not is_covered and vrl_len > 0:
                if source_type_norm in NATIVE_RECEIVER_PARSER_TOKENS:
                    # OTLP/HTTP logs are natively decoded in Rust by nano/spool into OCSF 1.10.0
                    # (class_uid=6002) with the token's bound source_type preserved. A non-stock
                    # custom VRL body on an OTLP log source does not block cutover (forging a VRL
                    # parser is unnecessary), but warn so custom transforms can move to a pipeline.
                    native_otlp_custom_vrl_sources.append(
                        {
                            "id": ls_id,
                            "name": name,
                            "source_type": str(row.get("source_type") or ""),
                            "match_values": mvs if isinstance(mvs, list) else [],
                        }
                    )
                else:
                    unmatched_sources.append(
                        {
                            "id": ls_id,
                            "name": name,
                            "source_type": str(row.get("source_type") or ""),
                            "enabled": bool(row.get("enabled")),
                            "deployed": bool(row.get("deployed")),
                            "match_values": mvs if isinstance(mvs, list) else [],
                        }
                    )
            elif is_covered and ext_enabled and ext_vrl_len > 0:
                extension_overlays.append({"id": ls_id, "name": name})

    if pg.table_exists("source_configurations"):
        has_routing = pg.table_exists("routing_rules")
        if has_routing:
            sc_rows = pg.query_json_rows(
                "SELECT sc.id::text AS id, sc.name, sc.config_type, sc.enabled, sc.deployed, "
                "COALESCE(array_agg(DISTINCT rr.target_source_type) "
                "FILTER (WHERE rr.target_source_type IS NOT NULL), '{}') AS targets "
                "FROM source_configurations sc "
                "LEFT JOIN routing_rules rr ON rr.source_configuration_id = sc.id "
                "WHERE sc.enabled = true OR sc.deployed = true "
                "GROUP BY sc.id, sc.name, sc.config_type, sc.enabled, sc.deployed "
                "ORDER BY sc.name"
            )
        else:
            sc_rows = pg.query_json_rows(
                "SELECT id::text AS id, name, config_type, enabled, deployed "
                "FROM source_configurations WHERE enabled = true OR deployed = true ORDER BY name"
            )
        seen_targets: set[str] = set()
        for sc in sc_rows:
            ctype = str(sc.get("config_type") or "").lower()
            if ctype in VECTOR_ONLY_SOURCE_CONFIG_TYPES:
                vector_only_configs.append(
                    {"id": str(sc.get("id") or ""), "name": str(sc.get("name") or ""), "config_type": ctype}
                )
            targets = sc.get("targets") or []
            if isinstance(targets, list):
                for tgt in targets:
                    t_str = str(tgt or "").strip()
                    if not t_str or t_str.startswith("${") or t_str.lower() in ("unknown",):
                        continue
                    cands = expand_parser_aliases({normalize_parser_token(t_str)})
                    cands.discard("")
                    if not (cands & covered_tokens) and t_str not in seen_targets:
                        if not any(c in DEFAULT_LEGACY_SOURCE_TYPE_MAP for c in cands):
                            seen_targets.add(t_str)
                            unmatched_routing_targets.append(t_str)

    vector_tomls = discover_vector_toml_parsers(vector_parsers_dir)
    for item in vector_tomls:
        cand = {
            normalize_parser_token(str(item["stem"])),
            normalize_parser_token(str(item["display_name"])),
        }
        for rst in item.get("routed_source_types", []):
            tok = normalize_parser_token(str(rst))
            if tok:
                cand.add(tok)
        cand = expand_parser_aliases(cand)
        cand.discard("")
        if not (cand & covered_tokens):
            unmatched_vector_tomls.append(item)

    remediation: list[str] = []
    if unmatched_sources:
        names = ", ".join(s["name"] for s in unmatched_sources[:10])
        remediation.append(
            f"Migrate custom Vector VRL parser(s) [{names}] to OCSF via OCSF Parser Forge "
            "(Settings -> Parsers -> OCSF Forge or POST /api/parsers/forge) before cutover; "
            "otherwise events will land in UnknownQuarantine (Base Event class_uid=0)."
        )
    if enrichment_vrl_sources:
        names = ", ".join(s["name"] for s in enrichment_vrl_sources[:10])
        remediation.append(
            f"Enrichment VRL parser(s) [{names}] use Vector's enrichment lane (:8090), which is "
            "retired in NanoStore mode; migrate to NanoStore IngestEnricher (.nanfeed) or PG lookups."
        )
    if extension_overlays:
        names = ", ".join(s["name"] for s in extension_overlays[:10])
        remediation.append(
            f"Log source(s) [{names}] have active Vector extension_vrl overlays; fold custom field "
            "mappings into an OCSF Forge parser before cutover."
        )
    if native_otlp_custom_vrl_sources:
        names = ", ".join(s["name"] for s in native_otlp_custom_vrl_sources[:10])
        remediation.append(
            f"OTLP log source(s) [{names}] carry custom Vector VRL. nano/spool decodes OTLP/HTTP "
            "/otlp/v1/logs natively in Rust into OCSF class_uid=6002 (preserving token-bound source_type) "
            "without VRL parsers; move any custom OTLP field transformations to a tenant Data Pipeline."
        )
    if unmatched_vector_tomls:
        files = ", ".join(str(t["file"]) for t in unmatched_vector_tomls[:10])
        remediation.append(
            f"Review unmatched Vector parser TOML file(s) [{files}] in {vector_parsers_dir} "
            "and forge OCSF equivalents if still actively receiving traffic."
        )
    if vector_only_configs:
        cfgs = ", ".join(f"{c['name']} ({c['config_type']})" for c in vector_only_configs[:10])
        remediation.append(
            f"Enabled Vector-managed source configuration(s) [{cfgs}] require switching senders to "
            "NanoStore HTTP/HEC/OTLP, native Vector mTLS (:6000), or connector-runner."
        )
    if not parsers_dir_found:
        remediation.append(
            f"Built-in OCSF parsers directory was not found at {parsers_dir}; pass --parsers-dir "
            "pointing to etc/nanosiem/parsers or deploy/parsers-ocsf for exact parser matching."
        )

    if unmatched_sources or enrichment_vrl_sources:
        status = STATUS_FAIL
        summary = (
            f"{len(unmatched_sources)} custom VRL log source(s) and "
            f"{len(enrichment_vrl_sources)} enrichment VRL parser(s) lack built-in/forged OCSF parsers."
        )
    elif (
        extension_overlays
        or native_otlp_custom_vrl_sources
        or unmatched_vector_tomls
        or vector_only_configs
        or unmatched_routing_targets
        or not parsers_dir_found
    ):
        status = STATUS_WARN
        parts = []
        if extension_overlays:
            parts.append(f"{len(extension_overlays)} VRL extension overlay(s)")
        if native_otlp_custom_vrl_sources:
            parts.append(f"{len(native_otlp_custom_vrl_sources)} custom-VRL OTLP source(s)")
        if unmatched_vector_tomls:
            parts.append(f"{len(unmatched_vector_tomls)} unmatched Vector TOML file(s)")
        if vector_only_configs:
            parts.append(f"{len(vector_only_configs)} Vector-managed source config(s)")
        if unmatched_routing_targets:
            parts.append(f"{len(unmatched_routing_targets)} unmapped routing target(s)")
        if not parsers_dir_found:
            parts.append("built-in parsers-dir not found locally")
        summary = "No blocking custom VRL log sources, but review needed: " + ", ".join(parts) + "."
    else:
        status = STATUS_PASS
        summary = (
            f"All enabled log sources match {builtin_count} built-in OCSF parser(s), "
            f"native OTLP receiver, and {forged_count} active forged parser(s)."
        )

    return CheckResult(
        id="custom_vrl_parsers",
        number=1,
        title="Custom Vector-era VRL Parsers",
        status=status,
        summary=summary,
        details={
            "parsers_dir": str(parsers_dir) if parsers_dir else "",
            "parsers_dir_found": parsers_dir_found,
            "builtin_ocsf_parsers_count": builtin_count,
            "active_forged_parsers_count": forged_count,
            "native_receiver_tokens": sorted(NATIVE_RECEIVER_PARSER_TOKENS),
            "unmatched_log_sources": unmatched_sources,
            "native_otlp_custom_vrl_sources": native_otlp_custom_vrl_sources,
            "enrichment_vrl_sources": enrichment_vrl_sources,
            "vrl_extension_overlays": extension_overlays,
            "vector_only_source_configs": vector_only_configs,
            "unmatched_routing_targets": sorted(unmatched_routing_targets),
            "unmatched_vector_tomls": unmatched_vector_tomls,
        },
        remediation=remediation,
    )


def _fetch_lookup_state(pg: PostgresClient, ch: ClickHouseClient) -> dict[str, Any]:
    """Read authoritative lookup registry (PG), physical PG table counts, and CH lookup_rows live counts."""
    ch_table_exists = ch.table_exists("lookup_rows")
    ch_live_by_table: dict[str, int] = {}
    ch_tombstones_by_table: dict[str, int] = {}
    if ch_table_exists:
        ch_rows = ch.query_json_rows(
            "SELECT lookup_table_name, "
            "countIf(d = 0) AS live_rows, "
            "countIf(d != 0) AS tombstone_rows "
            "FROM ("
            "  SELECT lookup_table_name, row_id, argMax(deleted, version) AS d "
            f" FROM {ch.database}.lookup_rows "
            "  GROUP BY lookup_table_name, row_id"
            ") "
            "GROUP BY lookup_table_name "
            "ORDER BY lookup_table_name "
            "FORMAT JSONEachRow"
        )
        for r in ch_rows:
            tname = str(r.get("lookup_table_name") or "")
            if not tname:
                continue
            ch_live_by_table[tname] = int(r.get("live_rows") or 0)
            ch_tombstones_by_table[tname] = int(r.get("tombstone_rows") or 0)

    registry_exists = pg.table_exists("lookup_tables_registry")
    registry_tables: list[dict[str, Any]] = []
    if registry_exists:
        reg_rows = pg.query_json_rows(
            "SELECT id::text AS id, name, table_name, columns, primary_key, "
            "COALESCE(row_count, 0) AS registry_row_count "
            "FROM lookup_tables_registry ORDER BY name"
        )
        for r in reg_rows:
            phys = str(r.get("table_name") or "")
            pg_exists = False
            pg_count = 0
            valid_ident = bool(IDENT_RE.fullmatch(phys))
            if valid_ident:
                pg_exists = pg.table_exists(phys)
                if pg_exists:
                    cnt_rows = pg.query_json_rows(
                        f"SELECT COUNT(*)::bigint AS cnt FROM {pg_quote_ident(phys)}"
                    )
                    pg_count = int(cnt_rows[0].get("cnt", 0)) if cnt_rows else 0
            ch_live = ch_live_by_table.get(phys, 0)
            ch_tombs = ch_tombstones_by_table.get(phys, 0)
            registry_tables.append(
                {
                    "id": str(r.get("id") or ""),
                    "logical_name": str(r.get("name") or ""),
                    "physical_table": phys,
                    "valid_ident": valid_ident,
                    "columns": r.get("columns") if isinstance(r.get("columns"), list) else [],
                    "primary_key": r.get("primary_key"),
                    "registry_row_count": int(r.get("registry_row_count") or 0),
                    "pg_table_exists": pg_exists,
                    "pg_rows": pg_count,
                    "ch_live_rows": ch_live,
                    "ch_tombstones": ch_tombs,
                }
            )

    retired_generations: set[str] = set()
    if pg.table_exists("lookup_generation_cleanup"):
        lgc_cols = pg.table_columns("lookup_generation_cleanup")
        where_retired = " WHERE generation_state = 'retired'" if "generation_state" in lgc_cols else ""
        clean_rows = pg.query_json_rows(
            f"SELECT physical_name FROM lookup_generation_cleanup{where_retired}"
        )
        retired_generations = {
            str(r["physical_name"]) for r in clean_rows if r.get("physical_name")
        }

    registered_physical = {t["physical_table"] for t in registry_tables}
    orphan_ch_tables = [
        {"physical_table": phys, "ch_live_rows": cnt}
        for phys, cnt in sorted(ch_live_by_table.items())
        if cnt > 0 and phys not in registered_physical and phys not in retired_generations
    ]

    return {
        "ch_table_exists": ch_table_exists,
        "registry_exists": registry_exists,
        "tables": registry_tables,
        "orphan_ch_tables": orphan_ch_tables,
        "retired_ch_generations_count": sum(
            1 for phys in ch_live_by_table if phys in retired_generations
        ),
    }


def check_2_lookup_table_rows(
    pg: PostgresClient,
    ch: ClickHouseClient,
    *,
    lookup_backend: str = "clickhouse",
) -> CheckResult:
    """Check 2 — ClickHouse `nanosiem.lookup_rows` vs PostgreSQL per-lookup tables (exact count + content parity)."""
    state = _fetch_lookup_state(pg, ch)
    missing_or_stale_in_pg: list[dict[str, Any]] = []
    diverged_warnings: list[dict[str, Any]] = []
    synced_tables = 0

    for tbl in state["tables"]:
        ch_live = tbl["ch_live_rows"]
        ch_tombs = tbl["ch_tombstones"]
        pg_rows = tbl["pg_rows"]
        pg_exists = tbl["pg_table_exists"]
        phys = tbl["physical_table"]
        logical = tbl["logical_name"]

        if not pg_exists:
            missing_or_stale_in_pg.append(
                {
                    "logical_name": logical,
                    "physical_table": phys,
                    "reason": "pg_table_missing",
                    "pg_table_exists": False,
                    "pg_rows": 0,
                    "ch_live_rows": ch_live,
                    "missing_rows": ch_live,
                }
            )
            continue

        if lookup_backend == "postgres":
            # PG is authoritative on a postgres-backend install; do not FAIL if CH is empty/behind.
            if ch_live > 0:
                ch_n, ch_hash = _compute_ch_lookup_fingerprint(
                    ch, phys, tbl["columns"], tbl["primary_key"]
                )
                pg_n, pg_hash = _compute_pg_lookup_fingerprint(pg, phys, tbl["columns"])
                if pg_n != ch_n or pg_hash != ch_hash:
                    diverged_warnings.append(
                        {
                            "logical_name": logical,
                            "physical_table": phys,
                            "reason": "postgres_authoritative_differs_from_clickhouse",
                            "pg_rows": pg_n,
                            "ch_live_rows": ch_n,
                        }
                    )
                    continue
            synced_tables += 1
            continue

        # ClickHouse is authoritative (`LOOKUP_STORAGE_BACKEND=clickhouse`).
        if ch_live > pg_rows:
            missing_or_stale_in_pg.append(
                {
                    "logical_name": logical,
                    "physical_table": phys,
                    "reason": "missing_rows_in_pg",
                    "pg_table_exists": True,
                    "pg_rows": pg_rows,
                    "ch_live_rows": ch_live,
                    "missing_rows": ch_live - pg_rows,
                }
            )
        elif pg_rows > ch_live:
            # Includes ch_live == 0 and pg_rows > 0 (stale rows from pre-CH flip or deleted in CH).
            missing_or_stale_in_pg.append(
                {
                    "logical_name": logical,
                    "physical_table": phys,
                    "reason": "stale_extra_rows_in_pg",
                    "pg_table_exists": True,
                    "pg_rows": pg_rows,
                    "ch_live_rows": ch_live,
                    "ch_tombstones": ch_tombs,
                    "extra_pg_rows": pg_rows - ch_live,
                    "missing_rows": 0,
                }
            )
        elif ch_live > 0:
            # Equal row counts: verify exact row_id set AND per-row cell content hash!
            ch_n, ch_hash = _compute_ch_lookup_fingerprint(
                ch, phys, tbl["columns"], tbl["primary_key"]
            )
            pg_n, pg_hash = _compute_pg_lookup_fingerprint(pg, phys, tbl["columns"])
            if pg_n != ch_n or pg_hash != ch_hash:
                missing_or_stale_in_pg.append(
                    {
                        "logical_name": logical,
                        "physical_table": phys,
                        "reason": "stale_content_or_row_id_mismatch",
                        "pg_table_exists": True,
                        "pg_rows": pg_n,
                        "ch_live_rows": ch_n,
                        "missing_rows": max(0, ch_n - pg_n),
                    }
                )
            else:
                synced_tables += 1
        else:
            synced_tables += 1

    orphan_ch = state["orphan_ch_tables"]
    remediation: list[str] = []
    if missing_or_stale_in_pg:
        remediation.append(
            "Run `scripts/nano-cutover-preflight.py --migrate-lookups --dry-run` to preview, then "
            "quiesce lookup writes and run `scripts/nano-cutover-preflight.py --migrate-lookups` "
            "to mirror ClickHouse lookup tables into PostgreSQL and verify exact count + content parity "
            "(NanoStore runs with LOOKUP_STORAGE_BACKEND=postgres)."
        )
    if diverged_warnings:
        remediation.append(
            "LOOKUP_STORAGE_BACKEND=postgres is active and PostgreSQL lookup data differs from older "
            "ClickHouse lookup_rows; PostgreSQL is kept authoritative (do not overwrite from ClickHouse "
            "unless intended via --force-migrate-from-clickhouse)."
        )
    if orphan_ch:
        remediation.append(
            "Unregistered lookup_table_name(s) exist in ClickHouse lookup_rows with no matching "
            "lookup_tables_registry entry; verify whether they are stale generations before decommission."
        )

    if missing_or_stale_in_pg:
        status = STATUS_FAIL
        summary = (
            f"{len(missing_or_stale_in_pg)} lookup table(s) fail PostgreSQL <-> ClickHouse parity "
            "(missing PG table, missing/extra rows, or stale cell values)."
        )
    elif diverged_warnings or orphan_ch:
        status = STATUS_WARN
        summary = (
            f"All registered tables exist in PostgreSQL, with {len(diverged_warnings)} backend-divergence "
            f"note(s) and {len(orphan_ch)} unregistered ClickHouse lookup table(s)."
        )
    else:
        status = STATUS_PASS
        if not state["tables"]:
            summary = "No lookup tables registered in PostgreSQL; zero ClickHouse lookup rows at risk."
        else:
            summary = (
                f"All {synced_tables} registered lookup table(s) exist in PostgreSQL with verified "
                f"exact row-count and content-hash parity (backend={lookup_backend})."
            )

    return CheckResult(
        id="lookup_table_rows",
        number=2,
        title="ClickHouse Lookup Table Rows -> PostgreSQL",
        status=status,
        summary=summary,
        details={
            "effective_lookup_storage_backend": lookup_backend,
            "ch_lookup_rows_table_exists": state["ch_table_exists"],
            "pg_registry_exists": state["registry_exists"],
            "registered_tables_count": len(state["tables"]),
            "missing_or_stale_in_postgres": missing_or_stale_in_pg,
            "diverged_warnings": diverged_warnings,
            "orphan_clickhouse_tables": orphan_ch,
            "retired_generations_ignored": state["retired_ch_generations_count"],
        },
        remediation=remediation,
    )


def _scan_query_for_clickhouse_sql(query: str, *, explicit_sql_mode: bool = False) -> list[str]:
    if not query or not query.strip():
        return []
    matched: list[str] = []
    if explicit_sql_mode:
        matched.append("query_mode=sql")
    if RAW_SQL_START_RE.search(query):
        matched.append("raw_sql_select")
    for label, pattern in CH_RAW_SQL_PATTERNS:
        if pattern.search(query):
            matched.append(label)
    return matched


def check_3_clickhouse_raw_sql(pg: PostgresClient) -> CheckResult:
    """Check 3 — Scan detection_rules, dashboards, and saved_searches for ClickHouse-dialect SQL."""
    active_rule_hits: list[dict[str, Any]] = []
    inactive_rule_hits: list[dict[str, Any]] = []
    dashboard_hits: list[dict[str, Any]] = []
    saved_search_hits: list[dict[str, Any]] = []

    if pg.table_exists("detection_rules"):
        cols = pg.table_columns("detection_rules")
        select_parts = ["id::text AS id", "name", "query"]
        if "mode" in cols:
            select_parts.append("mode")
        if "enabled" in cols:
            select_parts.append("enabled")
        if "archived" in cols:
            select_parts.append("archived")
        where = "WHERE COALESCE(archived, false) = false" if "archived" in cols else ""
        rules = pg.query_json_rows(
            f"SELECT {', '.join(select_parts)} FROM detection_rules {where} ORDER BY name"
        )
        for rule in rules:
            matches = _scan_query_for_clickhouse_sql(str(rule.get("query") or ""))
            if not matches:
                continue
            mode = str(rule.get("mode") or "").lower()
            if "mode" in cols:
                is_active = mode in ("live", "alerting")
            else:
                is_active = bool(rule.get("enabled", True))
            entry = {
                "id": str(rule.get("id") or ""),
                "title": str(rule.get("name") or ""),
                "mode": mode or ("enabled" if is_active else "disabled"),
                "matched_patterns": matches,
            }
            if is_active:
                active_rule_hits.append(entry)
            else:
                inactive_rule_hits.append(entry)

    if pg.table_exists("dashboards"):
        dashboards = pg.query_json_rows(
            "SELECT id::text AS id, name, panels FROM dashboards ORDER BY name"
        )
        for dash in dashboards:
            panels = dash.get("panels")
            if isinstance(panels, str):
                try:
                    panels = json.loads(panels)
                except ValueError:
                    panels = []
            if not isinstance(panels, list):
                continue
            for idx, panel in enumerate(panels):
                if not isinstance(panel, dict):
                    continue
                q_mode = str(panel.get("queryMode") or panel.get("query_mode") or "").lower()
                query_text = str(panel.get("query") or "")
                matches = _scan_query_for_clickhouse_sql(
                    query_text,
                    explicit_sql_mode=(q_mode == "sql"),
                )
                if matches:
                    dashboard_hits.append(
                        {
                            "id": str(dash.get("id") or ""),
                            "title": str(dash.get("name") or ""),
                            "panel_id": str(panel.get("id") or f"panel_{idx}"),
                            "panel_title": str(panel.get("title") or f"Panel {idx + 1}"),
                            "matched_patterns": matches,
                        }
                    )

    if pg.table_exists("saved_searches"):
        ss_cols = pg.table_columns("saved_searches")
        ss_select = ["id::text AS id", "name", "query"]
        if "query_mode" in ss_cols:
            ss_select.append("query_mode")
        searches = pg.query_json_rows(
            f"SELECT {', '.join(ss_select)} FROM saved_searches ORDER BY name"
        )
        for ss in searches:
            q_mode = str(ss.get("query_mode") or "").lower()
            matches = _scan_query_for_clickhouse_sql(
                str(ss.get("query") or ""),
                explicit_sql_mode=(q_mode == "sql"),
            )
            if matches:
                saved_search_hits.append(
                    {
                        "id": str(ss.get("id") or ""),
                        "title": str(ss.get("name") or ""),
                        "matched_patterns": matches,
                    }
                )

    remediation: list[str] = []
    if active_rule_hits:
        remediation.append(
            "Rewrite affected active (live/alerting) detection rules from ClickHouse raw SQL to "
            "nPL (nano Pipe Language) or OCSF-compatible queries before cutover; ClickHouse-only "
            "functions (toStartOf*, arrayMap, JSONExtract, argMax, uniqExact, FROM logs) fail on NanoStore."
        )
    if inactive_rule_hits or dashboard_hits or saved_search_hits:
        remediation.append(
            "Convert flagged staging/paused rules, dashboard SQL panels, and saved searches to nPL "
            "(e.g. `| timechart span=1h count`, `| stats dc(field)`)."
        )

    total_hits = (
        len(active_rule_hits)
        + len(inactive_rule_hits)
        + len(dashboard_hits)
        + len(saved_search_hits)
    )
    if active_rule_hits:
        status = STATUS_FAIL
        summary = (
            f"{len(active_rule_hits)} active detection rule(s) use ClickHouse raw SQL "
            f"(plus {len(inactive_rule_hits)} inactive rule(s), {len(dashboard_hits)} dashboard panel(s), "
            f"{len(saved_search_hits)} saved search(es))."
        )
    elif total_hits > 0:
        status = STATUS_WARN
        summary = (
            f"No active detection rules affected, but found ClickHouse raw SQL in "
            f"{len(inactive_rule_hits)} inactive rule(s), {len(dashboard_hits)} dashboard panel(s), "
            f"and {len(saved_search_hits)} saved search(es)."
        )
    else:
        status = STATUS_PASS
        summary = "No ClickHouse-dialect raw SQL found in detection rules, dashboards, or saved searches."

    return CheckResult(
        id="clickhouse_raw_sql",
        number=3,
        title="ClickHouse-Dialect Raw SQL Audit",
        status=status,
        summary=summary,
        details={
            "active_detection_rules": active_rule_hits,
            "inactive_detection_rules": inactive_rule_hits,
            "dashboard_panels": dashboard_hits,
            "saved_searches": saved_search_hits,
        },
        remediation=remediation,
    )


def _scan_text_for_ch_dictionaries(text: str) -> list[str]:
    if not text:
        return []
    return [label for label, pat in CH_DICT_PATTERNS if pat.search(text)]


def check_4_custom_enrichments(pg: PostgresClient) -> CheckResult:
    """Check 4 — Custom enrichments & enrichment_sources referencing ClickHouse dictionaries."""
    enabled_dict_refs: list[dict[str, Any]] = []
    disabled_dict_refs: list[dict[str, Any]] = []
    enabled_data_enrichments: list[dict[str, Any]] = []
    enabled_source_dict_refs: list[dict[str, Any]] = []

    if pg.table_exists("custom_enrichments"):
        ce_rows = pg.query_json_rows(
            "SELECT id::text AS id, name, enrichment_type, enabled, status, code, config "
            "FROM custom_enrichments ORDER BY name"
        )
        latest_versions: dict[str, dict[str, Any]] = {}
        if pg.table_exists("custom_enrichment_versions"):
            ver_rows = pg.query_json_rows(
                "SELECT DISTINCT ON (enrichment_id) enrichment_id::text AS enrichment_id, "
                "version, code, config "
                "FROM custom_enrichment_versions ORDER BY enrichment_id, version DESC"
            )
            for v in ver_rows:
                eid = str(v.get("enrichment_id") or "")
                if eid:
                    latest_versions[eid] = v

        for row in ce_rows:
            eid = str(row.get("id") or "")
            name = str(row.get("name") or "")
            etype = str(row.get("enrichment_type") or "").lower()
            enabled = bool(row.get("enabled"))
            blob_parts = [
                str(row.get("code") or ""),
                json.dumps(row.get("config") or {}, sort_keys=True),
            ]
            ver = latest_versions.get(eid)
            if ver:
                blob_parts.append(str(ver.get("code") or ""))
                blob_parts.append(json.dumps(ver.get("config") or {}, sort_keys=True))
            matches = _scan_text_for_ch_dictionaries("\n".join(blob_parts))
            if matches:
                item = {
                    "id": eid,
                    "name": name,
                    "enrichment_type": etype,
                    "enabled": enabled,
                    "matched_patterns": matches,
                }
                if enabled:
                    enabled_dict_refs.append(item)
                else:
                    disabled_dict_refs.append(item)
            elif enabled and etype == "data":
                enabled_data_enrichments.append(
                    {"id": eid, "name": name, "enrichment_type": etype}
                )

    if pg.table_exists("enrichment_sources"):
        es_rows = pg.query_json_rows(
            "SELECT id, name, source_type, enabled, config FROM enrichment_sources ORDER BY name"
        )
        for row in es_rows:
            enabled = bool(row.get("enabled"))
            blob = "\n".join(
                [
                    str(row.get("source_type") or ""),
                    json.dumps(row.get("config") or {}, sort_keys=True),
                ]
            )
            matches = _scan_text_for_ch_dictionaries(blob)
            if matches and enabled:
                enabled_source_dict_refs.append(
                    {
                        "id": str(row.get("id") or ""),
                        "name": str(row.get("name") or ""),
                        "source_type": str(row.get("source_type") or ""),
                        "matched_patterns": matches,
                    }
                )

    remediation: list[str] = []
    if enabled_dict_refs or enabled_source_dict_refs:
        remediation.append(
            "ClickHouse dictionary reload (`SYSTEM RELOAD DICTIONARY` / `dictGet`) is disabled in "
            "NanoStore mode. Migrate affected custom enrichments to NanoStore native IngestEnricher "
            "(`.nanfeed` bundles) or PostgreSQL lookup tables (`LOOKUP_STORAGE_BACKEND=postgres`)."
        )
    if enabled_data_enrichments:
        names = ", ".join(e["name"] for e in enabled_data_enrichments[:10])
        remediation.append(
            f"Enabled custom data enrichment(s) [{names}] have their ClickHouse dictionary-reload "
            "scheduler parked in NanoStore mode; switch bulk threat-intel feeds to PostgreSQL lookup "
            "table ingestion jobs or `.nanfeed` platform bundles."
        )
    if disabled_dict_refs:
        remediation.append(
            "Update or archive disabled custom enrichments referencing ClickHouse dictionaries before re-enabling."
        )

    if enabled_dict_refs or enabled_source_dict_refs:
        status = STATUS_FAIL
        summary = (
            f"{len(enabled_dict_refs)} enabled custom enrichment(s) and "
            f"{len(enabled_source_dict_refs)} enabled enrichment source(s) reference ClickHouse dictionaries."
        )
    elif enabled_data_enrichments or disabled_dict_refs:
        status = STATUS_WARN
        summary = (
            f"No enabled ClickHouse dictionary refs, but found {len(enabled_data_enrichments)} enabled "
            f"data-type custom enrichment(s) (scheduler parked in NanoStore) and "
            f"{len(disabled_dict_refs)} disabled dictionary-referencing enrichment(s)."
        )
    else:
        status = STATUS_PASS
        summary = "No enabled custom enrichments or enrichment sources depend on ClickHouse dictionaries."

    return CheckResult(
        id="custom_enrichments",
        number=4,
        title="Custom Enrichments & ClickHouse Dictionaries",
        status=status,
        summary=summary,
        details={
            "enabled_dictionary_enrichments": enabled_dict_refs,
            "enabled_dictionary_sources": enabled_source_dict_refs,
            "enabled_data_enrichments": enabled_data_enrichments,
            "disabled_dictionary_enrichments": disabled_dict_refs,
        },
        remediation=remediation,
    )


def _get_env_val(key: str, env_map: dict[str, str]) -> str:
    if key in env_map and env_map[key] != "":
        return env_map[key]
    return os.environ.get(key, "")


def _is_non_placeholder_secret(val: str) -> bool:
    v = val.strip()
    if not v:
        return False
    if PLACEHOLDER_RE.fullmatch(v) or v.upper().startswith("CHANGE_ME"):
        return False
    return True


def _old_key_bytes(raw_bytes: bytes) -> bytes:
    """Mirror `keyring::old_bytes`: first 32 UTF-8 bytes, zero-padded to 32 bytes."""
    if len(raw_bytes) >= 32:
        return raw_bytes[:32]
    return raw_bytes + (b"\x00" * (32 - len(raw_bytes)))


def _load_known_public_encryption_keys(install_dir: pathlib.Path | None) -> tuple[bytes, ...]:
    values = list(KNOWN_PUBLIC_ENCRYPTION_KEYS)
    if install_dir is not None:
        mirror_file = install_dir / "config" / "known-public-secrets.txt"
        if mirror_file.is_file():
            try:
                for line in mirror_file.read_text(encoding="utf-8", errors="replace").splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(" ", 1)
                    if len(parts) == 2 and parts[0] == "encryption_key" and parts[1]:
                        values.append(parts[1])
            except OSError:
                pass
    return tuple({_old_key_bytes(v.encode("utf-8")) for v in values})


def _is_public_key_material(key32: bytes, public_key32s: tuple[bytes, ...]) -> bool:
    """Exact mirror of `keyring::public_material`."""
    return (
        all(b == 0 for b in key32)
        or key32.startswith(b"nanosiem-default-key-32bytes!!")
        or (key32 in public_key32s)
    )


def _validate_keyring_json(raw: str, public_key32s: tuple[bytes, ...]) -> tuple[bool, str, str]:
    """Validate key-ring JSON matching `nanosiem-core/src/crypto/keyring.rs` (`Config`/`Entry`).

    Returns `(valid, format_label, warning_text)`. Never returns secret material.
    """
    if len(raw.encode("utf-8")) > KEYRING_MAX_BYTES:
        return False, "oversized_keyring_json", ""
    try:
        obj = json.loads(raw)
    except ValueError:
        return False, "invalid_keyring_json", ""
    if not isinstance(obj, dict):
        return False, "invalid_keyring_json", ""

    allowed_top = {"version", "active", "keys", "legacy_decrypt_ids"}
    if not set(obj.keys()).issubset(allowed_top):
        return False, "invalid_keyring_unknown_fields", ""

    version = obj.get("version")
    active = obj.get("active")
    entries = obj.get("keys")
    raw_legacy_ids = obj.get("legacy_decrypt_ids")

    if (
        type(version) is not int
        or version != 1
        or not isinstance(active, str)
        or not KEYRING_ID_RE.fullmatch(active)
        or not isinstance(entries, list)
        or not (1 <= len(entries) <= KEYRING_MAX_KEYS)
    ):
        return False, "invalid_keyring_json", ""

    if raw_legacy_ids is not None:
        if not isinstance(raw_legacy_ids, list) or not all(isinstance(x, str) for x in raw_legacy_ids):
            return False, "invalid_keyring_json", ""
        listed_legacy = list(raw_legacy_ids)
    else:
        listed_legacy = [
            e.get("id")
            for e in entries
            if isinstance(e, dict) and isinstance(e.get("id"), str) and e.get("id") != active
        ]

    legacy_set = set(listed_legacy)
    if len(legacy_set) != len(listed_legacy) or len(legacy_set) > KEYRING_MAX_KEYS:
        return False, "invalid_keyring_json", ""

    allowed_entry = {"id", "key", "legacy"}
    seen_ids: set[str] = set()
    has_public_decrypt_only = False
    has_short_decrypt_only = False

    for entry in entries:
        if not isinstance(entry, dict) or not set(entry.keys()).issubset(allowed_entry):
            return False, "invalid_keyring_entry", ""
        eid = entry.get("id")
        ekey = entry.get("key")
        elegacy = entry.get("legacy")
        if not isinstance(eid, str) or not KEYRING_ID_RE.fullmatch(eid) or eid in seen_ids:
            return False, "invalid_keyring_entry", ""
        if elegacy is not None and eid != KEYRING_LEGACY_ID:
            return False, "invalid_keyring_legacy_id", ""

        if ekey is not None and elegacy is None:
            if not isinstance(ekey, str):
                return False, "invalid_keyring_entry", ""
            try:
                decoded = base64.b64decode(ekey, validate=True)
            except Exception:
                return False, "invalid_keyring_base64", ""
            if len(decoded) != 32:
                return False, "invalid_keyring_key_length", ""
            key32 = decoded
            is_short = False
        elif elegacy is not None and ekey is None:
            if not isinstance(elegacy, str):
                return False, "invalid_keyring_entry", ""
            raw_b = elegacy.encode("utf-8")
            if len(raw_b) < 16:
                return False, "invalid_keyring_legacy_short", ""
            key32 = _old_key_bytes(raw_b)
            is_short = len(raw_b) < 32
        else:
            return False, "invalid_keyring_entry", ""

        known_public = _is_public_key_material(key32, public_key32s)
        if (is_short or known_public) and (eid == active or eid not in legacy_set):
            return False, "invalid_keyring_public_or_short_active", ""
        if known_public:
            has_public_decrypt_only = True
        if is_short:
            has_short_decrypt_only = True
        seen_ids.add(eid)

    if active not in seen_ids or any(lid not in seen_ids for lid in legacy_set):
        return False, "invalid_keyring_missing_id", ""

    warnings: list[str] = []
    if has_public_decrypt_only:
        warnings.append(
            "Key ring retains a known public/default key as decrypt-only legacy material; "
            "let credential re-wrap finish and retire it."
        )
    if has_short_decrypt_only:
        warnings.append(
            "Key ring retains a legacy key shorter than 32 bytes as decrypt-only material; retire after re-wrap."
        )
    return True, "keyring_json", " ".join(warnings)


def _validate_encryption_key_config(
    env_map: dict[str, str],
    install_dir: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Validate NANOSIEM_ENCRYPTION_KEY / NANOSIEM_ENCRYPTION_KEY_FILE matching crypto.rs & keyring.rs.

    Never stores or returns secret material.
    """
    allow_default = _get_env_val("NANOSIEM_ALLOW_DEFAULT_KEYS", env_map).strip().lower() == "true"
    public_key32s = _load_known_public_encryption_keys(install_dir)
    raw = _get_env_val("NANOSIEM_ENCRYPTION_KEY", env_map)
    source = "env"
    file_error = ""

    if not raw.strip():
        key_file = _get_env_val("NANOSIEM_ENCRYPTION_KEY_FILE", env_map).strip()
        if key_file:
            source = "file"
            p = pathlib.Path(key_file)
            if p.is_file():
                try:
                    raw = p.read_text(encoding="utf-8").rstrip("\r\n")
                except OSError:
                    file_error = f"NANOSIEM_ENCRYPTION_KEY_FILE ({key_file}) is unreadable"
            else:
                file_error = f"NANOSIEM_ENCRYPTION_KEY_FILE ({key_file}) does not exist"
        else:
            oidc_legacy = _get_env_val("OIDC_SECRET_KEY", env_map)
            if oidc_legacy.strip():
                source = "oidc_legacy_fallback"
                raw = oidc_legacy
            else:
                source = "none"

    if file_error:
        return {
            "present": False,
            "valid": False,
            "source": source,
            "format": "unreadable_file",
            "warning": file_error,
        }

    val = raw.strip()
    if not val:
        if allow_default:
            return {
                "present": False,
                "valid": True,
                "source": "public_dev_default",
                "format": "public_dev_key",
                "warning": "NANOSIEM_ALLOW_DEFAULT_KEYS=true uses the built-in public dev key; set a unique NANOSIEM_ENCRYPTION_KEY for production.",
            }
        return {
            "present": False,
            "valid": False,
            "source": source,
            "format": "missing",
            "warning": "",
        }

    # Key-ring JSON format (exact mirror of nanosiem-core/src/crypto/keyring.rs).
    if val.startswith("{"):
        valid, fmt, warn = _validate_keyring_json(val, public_key32s)
        return {
            "present": True,
            "valid": valid,
            "source": source,
            "format": fmt,
            "warning": warn,
        }

    # Plain legacy string (exact mirror of KeyRing::parse non-JSON path).
    raw_bytes = val.encode("utf-8")
    if len(raw_bytes) < 16:
        return {
            "present": True,
            "valid": False,
            "source": source,
            "format": "too_short",
            "warning": "",
        }
    key32 = _old_key_bytes(raw_bytes)
    if _is_public_key_material(key32, public_key32s) or not _is_non_placeholder_secret(val):
        if allow_default and key32.startswith(b"nanosiem-default-key-32bytes!!"):
            return {
                "present": True,
                "valid": True,
                "source": source,
                "format": "public_dev_key",
                "warning": "NANOSIEM_ALLOW_DEFAULT_KEYS=true allows the built-in public dev key; rotate before production.",
            }
        return {
            "present": True,
            "valid": False,
            "source": source,
            "format": "public_or_placeholder",
            "warning": "",
        }

    if HEX64_RE.fullmatch(val):
        fmt = "hex64"
        warn = ""
    elif len(raw_bytes) < 32:
        fmt = "short_legacy_plain"
        warn = (
            "NANOSIEM_ENCRYPTION_KEY is shorter than 32 bytes (accepted as legacy-0, zero-padded); "
            "rotate to a 32-byte key (`openssl rand -hex 32`)."
        )
    else:
        fmt = "plain"
        warn = ""
    if source == "oidc_legacy_fallback":
        warn = (warn + " " if warn else "") + (
            "Using deprecated OIDC_SECRET_KEY fallback; copy to NANOSIEM_ENCRYPTION_KEY in .env."
        )
    return {
        "present": True,
        "valid": True,
        "source": source,
        "format": fmt,
        "warning": warn,
    }


def check_5_shippers_and_tokens(
    env_map: dict[str, str],
    env_file_path: pathlib.Path | None,
    install_dir: pathlib.Path,
) -> CheckResult:
    """Check 5 — External shippers, Vector Native mTLS certs, and NanoStore tokens (never prints secrets)."""
    env_file_exists = bool(env_file_path and env_file_path.is_file())

    ingest_tok = _get_env_val("NANO_INGEST_TOKEN", env_map)
    ctrl_tok = _get_env_val("NANO_INTERNAL_CONTROL_TOKEN", env_map)
    admin_tok = _get_env_val("NANO_INTERNAL_ADMIN_TOKEN", env_map)
    vector_auth_tok = _get_env_val("VECTOR_AUTH_TOKEN", env_map)
    vector_native_addr = _get_env_val("NANO_VECTOR_NATIVE_ADDRESS", env_map).strip()

    enc_info = _validate_encryption_key_config(env_map, install_dir)

    token_status = {
        "NANO_INGEST_TOKEN": _is_non_placeholder_secret(ingest_tok),
        "NANO_INTERNAL_CONTROL_TOKEN": _is_non_placeholder_secret(ctrl_tok),
        "NANO_INTERNAL_ADMIN_TOKEN": _is_non_placeholder_secret(admin_tok),
        "NANOSIEM_ENCRYPTION_KEY_present": enc_info["present"],
        "NANOSIEM_ENCRYPTION_KEY_valid": enc_info["valid"],
        "NANOSIEM_ENCRYPTION_KEY_format": enc_info["format"],
        "NANOSIEM_ENCRYPTION_KEY_source": enc_info["source"],
        "VECTOR_AUTH_TOKEN_present": _is_non_placeholder_secret(vector_auth_tok),
    }

    missing_mtls_certs: list[str] = []
    checked_mtls_paths: dict[str, bool] = {}
    if vector_native_addr:
        tls_dir_raw = _get_env_val("NANO_VECTOR_NATIVE_TLS_DIR", env_map).strip()
        host_tls_dir = (
            pathlib.Path(tls_dir_raw)
            if tls_dir_raw
            else (install_dir / "config" / "vector-native")
        )
        cert_specs = (
            ("NANO_VECTOR_NATIVE_CRT_FILE", "server.crt"),
            ("NANO_VECTOR_NATIVE_KEY_FILE", "server.key"),
            ("NANO_VECTOR_NATIVE_CA_FILE", "client-ca.crt"),
        )
        for env_key, default_name in cert_specs:
            configured = _get_env_val(env_key, env_map).strip()
            if configured and not configured.startswith("/etc/nano/vector-native/"):
                host_path = pathlib.Path(configured)
            elif configured:
                host_path = host_tls_dir / pathlib.Path(configured).name
            else:
                host_path = host_tls_dir / default_name
            exists_nonempty = host_path.is_file() and host_path.stat().st_size > 0
            checked_mtls_paths[str(host_path)] = exists_nonempty
            if not exists_nonempty:
                missing_mtls_certs.append(f"{env_key} ({host_path})")

    endpoint_mapping = {
        "nanostore_http_ingest": ":18080 /ingest (in-place edge host :8080)",
        "splunk_hec": ":18080 /services/collector (in-place edge host :8088)",
        "otlp_http": ":18080 /otlp & /v1/logs (in-place edge host :4318)",
        "syslog": ":514 UDP/TCP (enable NanoStore syslog listener if syslog senders are active)",
        "vector_native_mtls": ":6000 TCP mTLS (requires NANO_VECTOR_NATIVE_ADDRESS + server.crt/server.key/client-ca.crt)",
    }

    remediation: list[str] = []
    missing_tokens = [
        k
        for k in ("NANO_INGEST_TOKEN", "NANO_INTERNAL_CONTROL_TOKEN", "NANO_INTERNAL_ADMIN_TOKEN")
        if not token_status[k]
    ]
    if env_file_exists and not enc_info["valid"]:
        remediation.append(
            "Configure a valid NANOSIEM_ENCRYPTION_KEY (`openssl rand -hex 32`, key-ring JSON, or "
            "NANOSIEM_ENCRYPTION_KEY_FILE) in .env before cutover; NanoStore services fail fast without it."
        )
    if enc_info["warning"]:
        remediation.append(enc_info["warning"])
    if missing_mtls_certs:
        remediation.append(
            "NANO_VECTOR_NATIVE_ADDRESS is configured, but mTLS cert file(s) are missing: "
            + ", ".join(missing_mtls_certs)
            + ". Provision certs (`scripts/nano vector-client-cert <sender>`) or unset NANO_VECTOR_NATIVE_ADDRESS."
        )
    if missing_tokens:
        remediation.append(
            "Set "
            + ", ".join(missing_tokens)
            + " in .env (note: `./install.sh --cutover-to-nanostore` auto-generates NANO_INGEST_TOKEN "
            "and NANO_INTERNAL_CONTROL_TOKEN, while NANO_INTERNAL_ADMIN_TOKEN is needed for GDPR erasures)."
        )
    if not env_file_exists:
        remediation.append(
            f"No .env file found at {env_file_path}; pass --env-file pointing to your install's .env "
            "to validate tokens and encryption key."
        )
    remediation.append(
        "Verify external shippers map to NanoStore endpoints: :18080 (/ingest, /services/collector, /otlp), "
        ":514 (syslog), and :6000 (Vector native mTLS; NOT forwarded by in-place edge overlay)."
    )

    if (env_file_exists and not enc_info["valid"]) or missing_mtls_certs:
        status = STATUS_FAIL
        reasons = []
        if env_file_exists and not enc_info["valid"]:
            reasons.append(f"NANOSIEM_ENCRYPTION_KEY invalid ({enc_info['format']})")
        if missing_mtls_certs:
            reasons.append(f"{len(missing_mtls_certs)} Vector mTLS cert file(s) missing")
        summary = "Blocking shipper/token config issue: " + "; ".join(reasons) + "."
    elif not env_file_exists or missing_tokens or bool(enc_info["warning"]):
        status = STATUS_WARN
        notes = []
        if not env_file_exists:
            notes.append(".env not found")
        if missing_tokens:
            notes.append(f"{len(missing_tokens)} NanoStore token(s) not yet set")
        if enc_info["warning"]:
            notes.append(f"encryption key advisory ({enc_info['format']})")
        summary = "Shipper/token review required: " + "; ".join(notes) + "."
    else:
        status = STATUS_PASS
        mtls_note = (
            f" Vector native mTLS ({vector_native_addr}) cert/key/CA verified."
            if vector_native_addr
            else ""
        )
        summary = (
            f"NANOSIEM_ENCRYPTION_KEY valid ({enc_info['format']}) and all NanoStore "
            f"ingest/control/admin tokens configured.{mtls_note}"
        )

    return CheckResult(
        id="shippers_and_tokens",
        number=5,
        title="External Shippers, Vector Native mTLS & Ingest Tokens",
        status=status,
        summary=summary,
        details={
            "env_file": str(env_file_path) if env_file_path else "",
            "env_file_exists": env_file_exists,
            "tokens": token_status,
            "vector_native_enabled": bool(vector_native_addr),
            "vector_native_address": vector_native_addr,
            "vector_native_mtls_files": checked_mtls_paths,
            "endpoint_mapping": endpoint_mapping,
        },
        remediation=remediation,
    )


def check_6_prevalence_baseline(
    ch: ClickHouseClient,
    backfill_eps: int = DEFAULT_BACKFILL_EPS,
) -> CheckResult:
    """Check 6 — Last 30d event volume & prevalence baseline newest-first drain ETA."""
    eps = max(1, int(backfill_eps))
    ocsf_30d = 0
    legacy_30d = 0

    if ch.table_exists("ocsf_logs"):
        rows = ch.query_json_rows(
            f"SELECT count() AS cnt FROM {ch.database}.ocsf_logs "
            "WHERE timestamp >= now() - INTERVAL 30 DAY FORMAT JSONEachRow"
        )
        ocsf_30d = int(rows[0].get("cnt", 0)) if rows else 0

    if ch.table_exists("logs"):
        rows = ch.query_json_rows(
            f"SELECT count() AS cnt FROM {ch.database}.logs "
            "WHERE timestamp >= now() - INTERVAL 30 DAY FORMAT JSONEachRow"
        )
        legacy_30d = int(rows[0].get("cnt", 0)) if rows else 0

    total_30d = ocsf_30d + legacy_30d
    eta_seconds = total_30d / float(eps) if total_30d > 0 else 0.0
    eta_hours = eta_seconds / 3600.0
    eta_human = format_duration(eta_seconds)

    remediation: list[str] = []
    if eta_hours > 24.0:
        status = STATUS_WARN
        summary = (
            f"{total_30d:,} events in last 30d; newest-first drain ETA ~{eta_human} at {eps:,} EPS. "
            "Live Tier-0/1 detections run immediately, while prevalence rarity baselines warm up over this window."
        )
        remediation.append(
            f"30-day backfill exceeds 24h at {eps:,} EPS. Consider increasing `max_eps` / `max_mb_per_sec` "
            "on `storage_migration_jobs` or pre-warming recent days with `scripts/nano-ch-to-nanostore.py`."
        )
    else:
        status = STATUS_PASS
        summary = (
            f"{total_30d:,} events in last 30d; newest-first drain ETA ~{eta_human} at {eps:,} EPS. "
            "Live Tier-0/1 detections run immediately; prevalence rarity baselines warm up during drain."
        )

    return CheckResult(
        id="prevalence_baseline",
        number=6,
        title="Prevalence & Anomaly Baseline Backfill ETA",
        status=status,
        summary=summary,
        details={
            "ocsf_logs_30d_events": ocsf_30d,
            "legacy_logs_30d_events": legacy_30d,
            "total_30d_events": total_30d,
            "assumed_drain_eps": eps,
            "estimated_eta_seconds": int(math.ceil(eta_seconds)),
            "estimated_eta_human": eta_human,
            "live_tier0_tier1_note": (
                "Live Tier-0/Tier-1 detections evaluate immediately upon cutover; prevalence rarity "
                "baselines warm up across the newest-first background drain window."
            ),
        },
        remediation=remediation,
    )


def _is_ch_access_denied(exc: Exception) -> bool:
    """Return True when ClickHouse rejected a metadata query due to missing SELECT privileges."""
    msg = str(exc)
    return any(
        tok in msg
        for tok in ("ACCESS_DENIED", "Code: 497", "Not enough privileges")
    )


def check_7_disk_headroom(
    ch: ClickHouseClient,
    data_dir: pathlib.Path,
) -> CheckResult:
    """Check 7 — Dual-engine disk headroom via ClickHouse system.parts (fallback: system.tables) + os.statvfs."""
    probe_path = data_dir
    while not probe_path.exists() and probe_path != probe_path.parent:
        probe_path = probe_path.parent
    try:
        vfs = os.statvfs(str(probe_path))
    except OSError as exc:
        raise PreflightError(f"failed to inspect disk space on {probe_path}: {exc}") from exc

    free_bytes = int(vfs.f_bavail * vfs.f_frsize)
    total_bytes = int(vfs.f_blocks * vfs.f_frsize)

    system_parts_accessible = True
    estimate_source = "system.parts"
    estimate_approximate = False
    try:
        rows = ch.query_json_rows(
            "SELECT table, "
            "sum(bytes_on_disk) AS compressed_bytes, "
            "sum(data_uncompressed_bytes) AS uncompressed_bytes, "
            "sum(rows) AS part_rows "
            "FROM system.parts "
            f"WHERE active = 1 AND database = {ch_quote_str(ch.database)} "
            "AND table IN ('ocsf_logs', 'logs') "
            "GROUP BY table "
            "FORMAT JSONEachRow"
        )
    except PreflightError as exc:
        if not _is_ch_access_denied(exc):
            raise
        system_parts_accessible = False
        estimate_source = "system.tables"
        estimate_approximate = True
        try:
            rows = ch.query_json_rows(
                "SELECT name AS table, "
                "coalesce(total_bytes, 0) AS compressed_bytes, "
                "0 AS uncompressed_bytes, "
                "coalesce(total_rows, 0) AS part_rows "
                "FROM system.tables "
                f"WHERE database = {ch_quote_str(ch.database)} "
                "AND name IN ('ocsf_logs', 'logs') "
                "FORMAT JSONEachRow"
            )
        except PreflightError as tbl_exc:
            if not _is_ch_access_denied(tbl_exc):
                raise
            return CheckResult(
                id="disk_headroom",
                number=7,
                title="Dual-Engine Disk Space Headroom",
                status=STATUS_FAIL,
                summary=(
                    f"Cannot measure ClickHouse log table size with user '{getattr(ch, 'user', 'unknown')}' "
                    "(missing SELECT ON system.parts and system.tables); "
                    f"{format_bytes(free_bytes)} free on {probe_path}."
                ),
                details={
                    "checked_path": str(probe_path),
                    "free_bytes": free_bytes,
                    "total_bytes": total_bytes,
                    "system_parts_accessible": False,
                    "estimate_source": "unavailable",
                    "estimate_approximate": True,
                    "per_table": {},
                },
                remediation=[
                    "Re-run preflight with a ClickHouse user granted SELECT ON system.parts "
                    "(or system.tables), e.g. `--ch-user nanosiem_admin`, so dual-engine disk "
                    "headroom can be verified before cutover."
                ],
            )
        if not rows:
            # ClickHouse silently hides tables from system.tables when the user lacks SHOW access.
            return CheckResult(
                id="disk_headroom",
                number=7,
                title="Dual-Engine Disk Space Headroom",
                status=STATUS_FAIL,
                summary=(
                    f"Cannot verify ClickHouse log table size via system.tables with user "
                    f"'{getattr(ch, 'user', 'unknown')}' (no visible ocsf_logs/logs metadata); "
                    f"{format_bytes(free_bytes)} free on {probe_path}."
                ),
                details={
                    "checked_path": str(probe_path),
                    "free_bytes": free_bytes,
                    "total_bytes": total_bytes,
                    "system_parts_accessible": False,
                    "estimate_source": "unavailable",
                    "estimate_approximate": True,
                    "per_table": {},
                },
                remediation=[
                    "Re-run preflight with a ClickHouse user granted SELECT ON system.parts "
                    "(e.g. `--ch-user nanosiem_admin`) so ClickHouse active part sizes can be measured."
                ],
            )

    per_table: dict[str, dict[str, int]] = {}
    total_compressed = 0
    total_uncompressed = 0
    for r in rows:
        tbl = str(r.get("table") or "")
        comp = int(r.get("compressed_bytes") or 0)
        uncomp = int(r.get("uncompressed_bytes") or 0)
        prows = int(r.get("part_rows") or 0)
        per_table[tbl] = {
            "compressed_bytes": comp,
            "uncompressed_bytes": uncomp,
            "rows": prows,
        }
        total_compressed += comp
        total_uncompressed += uncomp

    # When falling back to system.tables (uncompressed bytes unavailable), assume a conservative
    # 10x ClickHouse log compression ratio (0.35 * 10 * C = 3.5 * C) so we never underestimate
    # NanoStore footprint or issue a false PASS on a tight disk.
    if estimate_approximate:
        est_nanostore = int(math.ceil(max(0.90 * total_compressed, 3.50 * total_compressed)))
    else:
        est_nanostore = int(math.ceil(max(0.35 * total_uncompressed, 0.90 * total_compressed)))
    required_20pct = int(math.ceil(est_nanostore * 1.20))
    recommended_35pct = int(math.ceil(est_nanostore * 1.35))

    margin_pct = (
        round(((free_bytes - est_nanostore) / float(est_nanostore)) * 100.0, 1)
        if est_nanostore > 0
        else 100.0
    )

    remediation: list[str] = []
    approx_note = " (conservative 10x-ratio estimate via system.tables; system.parts denied)" if estimate_approximate else ""
    if est_nanostore == 0:
        status = STATUS_WARN if estimate_approximate else STATUS_PASS
        size_label = "0 B in system.tables" if estimate_approximate else "0 B active parts"
        summary = (
            f"ClickHouse log tables are empty ({size_label}); {format_bytes(free_bytes)} "
            f"free on {probe_path}{approx_note}."
        )
    elif free_bytes < required_20pct:
        status = STATUS_FAIL
        summary = (
            f"Insufficient free space on {probe_path}: {format_bytes(free_bytes)} free < "
            f"{format_bytes(required_20pct)} required (est. NanoStore {format_bytes(est_nanostore)} + 20% headroom) "
            f"to hold both engines until decommission_verified{approx_note}."
        )
        remediation.append(
            f"Free at least {format_bytes(required_20pct - free_bytes)} on {probe_path}, attach a "
            "dedicated NVMe volume for NanoStore (`--data-dir` / Docker data root), or trim ClickHouse "
            "retention before cutover."
        )
    elif free_bytes < recommended_35pct:
        status = STATUS_WARN
        summary = (
            f"Tight dual-engine disk margin ({margin_pct:.1f}% above est. NanoStore footprint): "
            f"{format_bytes(free_bytes)} free on {probe_path}, est. NanoStore {format_bytes(est_nanostore)} "
            f"(35% margin target: {format_bytes(recommended_35pct)}){approx_note}."
        )
        remediation.append(
            "Monitor disk usage closely during background drain and decommission ClickHouse once "
            "`storage_migration_jobs.decommission_verified = true`."
        )
    else:
        status = STATUS_WARN if estimate_approximate else STATUS_PASS
        summary = (
            f"Sufficient dual-engine headroom on {probe_path}: {format_bytes(free_bytes)} free vs "
            f"est. NanoStore {format_bytes(est_nanostore)} ({margin_pct:.1f}% margin){approx_note}."
        )
    if estimate_approximate:
        remediation.append(
            "Re-run with a ClickHouse user granted SELECT ON system.parts (e.g. `--ch-user nanosiem_admin`) "
            "to include uncompressed byte ratios in the NanoStore footprint estimate."
        )

    return CheckResult(
        id="disk_headroom",
        number=7,
        title="Dual-Engine Disk Space Headroom",
        status=status,
        summary=summary,
        details={
            "checked_path": str(probe_path),
            "free_bytes": free_bytes,
            "total_bytes": total_bytes,
            "system_parts_accessible": system_parts_accessible,
            "estimate_source": estimate_source,
            "estimate_approximate": estimate_approximate,
            "clickhouse_compressed_bytes": total_compressed,
            "clickhouse_uncompressed_bytes": total_uncompressed,
            "estimated_nanostore_bytes": est_nanostore,
            "required_bytes_with_20pct_headroom": required_20pct,
            "recommended_bytes_with_35pct_margin": recommended_35pct,
            "headroom_margin_pct": margin_pct,
            "per_table": per_table,
        },
        remediation=remediation,
    )


def _is_tmpfs_path(path_str: str) -> bool:
    if not path_str:
        return False
    raw = path_str.strip()
    candidates = {os.path.normpath(raw)}
    try:
        candidates.add(os.path.realpath(raw))
    except OSError:
        pass
    for norm in candidates:
        for prefix in TMPFS_PREFIXES:
            if norm == prefix or norm.startswith(prefix + "/"):
                return True
    return False


def _detect_clickhouse_backup_refs(env_map: dict[str, str], install_dir: pathlib.Path) -> list[str]:
    refs: list[str] = []
    backup_enabled = _get_env_val("NANO_BACKUP_ENABLED", env_map).strip().lower()
    if backup_enabled in ("1", "true", "yes", "on"):
        refs.append(".env: NANO_BACKUP_ENABLED is enabled (ClickHouse nano-backup-scheduler)")
    if _get_env_val("NANO_BACKUP_CLICKHOUSE_URL", env_map).strip():
        refs.append(".env: NANO_BACKUP_CLICKHOUSE_URL is configured")
    if _get_env_val("NANO_BACKUP_SCHEDULE", env_map).strip():
        refs.append(".env: NANO_BACKUP_SCHEDULE is configured")

    for candidate in (
        install_dir / ".nano-backup" / "state",
        install_dir / "nano-backup.cron",
    ):
        if candidate.exists():
            refs.append(f"path exists: {candidate}")
    return refs


def check_8_witness_backup_retention(
    env_map: dict[str, str],
    install_dir: pathlib.Path,
) -> CheckResult:
    """Check 8 — Sovereign C05 license witness dir, retention alignment, and backup cron migration."""
    witness_dir_raw = _get_env_val("NANO_LICENSE_WITNESS_DIR", env_map).strip()
    witness_in_tmp = _is_tmpfs_path(witness_dir_raw)
    witness_dir_exists = False
    witness_file_present = False
    if witness_dir_raw:
        wpath = pathlib.Path(witness_dir_raw)
        if wpath.is_dir():
            witness_dir_exists = True
            witness_file_present = (wpath / ".license_witness").is_file()

    ret_raw = _get_env_val("NANO_RETENTION_DAYS", env_map).strip()
    ocsf_ret_raw = _get_env_val("NANO_OCSF_RETENTION_DAYS", env_map).strip()
    retention_warnings: list[str] = []
    ret_days: int | None = None
    ocsf_ret_days: int | None = None

    if ret_raw:
        if STRICT_INT_RE.fullmatch(ret_raw) and int(ret_raw) > 0:
            ret_days = int(ret_raw)
        else:
            retention_warnings.append(f"NANO_RETENTION_DAYS={ret_raw!r} must be a positive integer.")
    if ocsf_ret_raw:
        if STRICT_INT_RE.fullmatch(ocsf_ret_raw) and int(ocsf_ret_raw) > 0:
            ocsf_ret_days = int(ocsf_ret_raw)
        else:
            retention_warnings.append(
                f"NANO_OCSF_RETENTION_DAYS={ocsf_ret_raw!r} must be a positive integer."
            )

    if ret_days is not None and ocsf_ret_days is not None and ret_days != ocsf_ret_days:
        retention_warnings.append(
            f"Retention mismatch: NANO_RETENTION_DAYS={ret_days} vs NANO_OCSF_RETENTION_DAYS={ocsf_ret_days}."
        )
    elif ret_days is not None and ocsf_ret_days is None and ret_days != DEFAULT_INPLACE_OCSF_RETENTION_DAYS:
        retention_warnings.append(
            f"NANO_RETENTION_DAYS={ret_days} is set but NANO_OCSF_RETENTION_DAYS is unset "
            f"(in-place NanoStore overlay defaults NANO_OCSF_RETENTION_DAYS to "
            f"{DEFAULT_INPLACE_OCSF_RETENTION_DAYS} days, which would expire older data after cutover)."
        )
    elif ret_days is None and ocsf_ret_days is None:
        retention_warnings.append(
            f"Neither NANO_RETENTION_DAYS (ClickHouse default {DEFAULT_CH_RETENTION_DAYS}d) nor "
            f"NANO_OCSF_RETENTION_DAYS (in-place overlay default {DEFAULT_INPLACE_OCSF_RETENTION_DAYS}d) "
            "is explicitly pinned in .env; set NANO_OCSF_RETENTION_DAYS explicitly to avoid unintended retention shrinkage."
        )

    backup_refs = _detect_clickhouse_backup_refs(env_map, install_dir)

    remediation: list[str] = []
    if witness_in_tmp:
        remediation.append(
            f"NANO_LICENSE_WITNESS_DIR={witness_dir_raw!r} is under a volatile tmp directory; "
            "OS reboots / tmpfs wipes destroy `.license_witness` and trigger C05 monotonic clock lockout. "
            "Point NANO_LICENSE_WITNESS_DIR to a persistent volume (e.g. /var/lib/nano-license)."
        )
    elif witness_dir_exists and not witness_file_present:
        remediation.append(
            f"Witness directory {witness_dir_raw} exists on host but `.license_witness` was not found "
            "(expected on fresh/unlicensed installs; for enterprise installs ensure persistent witness volume is preserved)."
        )
    for rw in retention_warnings:
        remediation.append(rw + " Align NANO_OCSF_RETENTION_DAYS in .env before cutover.")
    if backup_refs:
        remediation.append(
            "Switch backup automation from ClickHouse `scripts/nano-backup-scheduler.py` to "
            "`scripts/nano-ocsf-backup.py backup --include-events` (or `.nano-generated/nanostore-backup-cron.sh --include-events` "
            "on Docker Compose) so NanoStore NVMe segments and Postgres metadata are backed up atomically."
        )
    else:
        remediation.append(
            "After cutover, schedule backups with `scripts/nano-ocsf-backup.py backup --include-events` "
            "(or `.nano-generated/nanostore-backup-cron.sh --include-events` on Docker Compose, "
            "replacing ClickHouse `scripts/nano-backup-scheduler.py`)."
        )

    if witness_in_tmp:
        status = STATUS_FAIL
        summary = (
            f"Unsafe NANO_LICENSE_WITNESS_DIR={witness_dir_raw!r} under tmp directory "
            "(risk of C05 witness anchor wipe on reboot)."
        )
    elif retention_warnings or backup_refs:
        status = STATUS_WARN
        issues = []
        if retention_warnings:
            issues.append("retention alignment needed")
        if backup_refs:
            issues.append("ClickHouse backup scheduler active")
        summary = "Operational follow-up required: " + "; ".join(issues) + "."
    else:
        status = STATUS_PASS
        summary = (
            "License witness path is persistent, retention days are aligned "
            f"({ocsf_ret_days}d), and no conflicting ClickHouse backup scheduler config detected."
        )

    return CheckResult(
        id="witness_backup_retention",
        number=8,
        title="Sovereign License Witness, Backup Cron & Retention",
        status=status,
        summary=summary,
        details={
            "license_witness_dir": witness_dir_raw,
            "license_witness_in_tmp": witness_in_tmp,
            "license_witness_dir_exists": witness_dir_exists,
            "license_witness_file_present": witness_file_present,
            "nano_retention_days": ret_days,
            "nano_ocsf_retention_days": ocsf_ret_days,
            "retention_warnings": retention_warnings,
            "clickhouse_backup_references": backup_refs,
            "recommended_backup_command": "scripts/nano-ocsf-backup.py backup --include-events",
        },
        remediation=remediation,
    )


def _is_nonempty_bound(val: Any) -> bool:
    if val is None:
        return False
    s = str(val).strip()
    return bool(s) and not s.startswith("1970-01-01") and not s.startswith("0000-00-00")


def check_9_legacy_logs_and_source_types(
    pg: PostgresClient,
    ch: ClickHouseClient,
    parsers_dir: pathlib.Path | None,
    *,
    audit_days: int = DEFAULT_SOURCE_TYPE_AUDIT_DAYS,
) -> CheckResult:
    """Check 9 — Audit `ocsf_logs` & legacy `logs` via O(1) `system.parts` bounds + bounded `source_type` scan."""
    days = max(1, int(audit_days))
    builtin_tokens, _builtin_count, _found = discover_builtin_ocsf_parsers(parsers_dir)
    forged_tokens, _linked_ids, _forged_count = _load_forged_parsers(pg)
    known_tokens = expand_parser_aliases(
        builtin_tokens
        | forged_tokens
        | NATIVE_RECEIVER_PARSER_TOKENS
        | {normalize_parser_token(k) for k in DEFAULT_LEGACY_SOURCE_TYPE_MAP}
        | {normalize_parser_token(v) for v in DEFAULT_LEGACY_SOURCE_TYPE_MAP.values()}
    )
    known_tokens.discard("")

    # Fetch row counts and min/max bounds for BOTH tables in one O(1) metadata query on system.parts.
    # Fall back to direct per-table aggregates when the ClickHouse user lacks SELECT ON system.parts
    # (default `nanosiem` user in standard ClickHouse deployments).
    parts_accessible = True
    try:
        part_rows = ch.query_json_rows(
            "SELECT table, "
            "sum(rows) AS row_count, "
            "min(min_time) AS min_time, "
            "max(max_time) AS max_time, "
            "min(min_date) AS min_date, "
            "max(max_date) AS max_date "
            "FROM system.parts "
            f"WHERE active = 1 AND database = {ch_quote_str(ch.database)} "
            "AND table IN ('ocsf_logs', 'logs') "
            "GROUP BY table "
            "FORMAT JSONEachRow"
        )
        parts_by_table = {str(r.get("table") or ""): r for r in part_rows}
    except PreflightError as exc:
        if _is_ch_access_denied(exc):
            parts_accessible = False
            parts_by_table = {}
        else:
            raise

    tables_summary: dict[str, dict[str, Any]] = {}
    custom_source_types: list[dict[str, Any]] = []

    for tbl in ("ocsf_logs", "logs"):
        exists = ch.table_exists(tbl)
        if not exists:
            tables_summary[tbl] = {
                "exists": False,
                "row_count": 0,
                "min_timestamp": None,
                "max_timestamp": None,
                "source_type_window_days": days,
                "source_types": [],
            }
            continue

        if parts_accessible:
            pr = parts_by_table.get(tbl, {})
        else:
            agg = ch.query_json_rows(
                f"SELECT count() AS row_count, "
                f"toString(min(timestamp)) AS min_time, "
                f"toString(max(timestamp)) AS max_time "
                f"FROM {ch.database}.{tbl} FORMAT JSONEachRow"
            )
            pr = agg[0] if agg else {}
        row_count = int(pr.get("row_count") or 0)
        min_ts = (
            str(pr.get("min_time"))
            if _is_nonempty_bound(pr.get("min_time"))
            else (str(pr.get("min_date")) if _is_nonempty_bound(pr.get("min_date")) else None)
        )
        max_ts = (
            str(pr.get("max_time"))
            if _is_nonempty_bound(pr.get("max_time"))
            else (str(pr.get("max_date")) if _is_nonempty_bound(pr.get("max_date")) else None)
        )

        st_rows: list[dict[str, Any]] = []
        if row_count > 0:
            # Partition-pruned lookback over the last `days` days (avoids 365-day full scan).
            st_rows = ch.query_json_rows(
                f"SELECT source_type, count() AS row_count FROM {ch.database}.{tbl} "
                f"WHERE timestamp >= now() - INTERVAL {days} DAY "
                "GROUP BY source_type ORDER BY row_count DESC, source_type ASC FORMAT JSONEachRow"
            )
            # If the table only has older historical data (e.g., retired legacy `logs`), scan the
            # last `days` relative to `max_ts` so partition pruning still bounds the read!
            if not st_rows and max_ts:
                st_rows = ch.query_json_rows(
                    f"SELECT source_type, count() AS row_count FROM {ch.database}.{tbl} "
                    f"WHERE timestamp >= toDateTime({ch_quote_str(max_ts)}) - INTERVAL {days} DAY "
                    "GROUP BY source_type ORDER BY row_count DESC, source_type ASC FORMAT JSONEachRow"
                )

        st_list: list[dict[str, Any]] = []
        for sr in st_rows:
            st = str(sr.get("source_type") or "")
            cnt = int(sr.get("row_count") or 0)
            st_list.append({"source_type": st, "row_count": cnt})
            st_lower = st.strip().lower()
            if not st_lower or st_lower in RESERVED_SYSTEM_SOURCE_TYPES:
                continue
            tok = normalize_parser_token(st_lower)
            cands = expand_parser_aliases({tok})
            if not (cands & known_tokens):
                custom_source_types.append(
                    {"table": tbl, "source_type": st, "row_count": cnt}
                )

        tables_summary[tbl] = {
            "exists": True,
            "row_count": row_count,
            "min_timestamp": min_ts,
            "max_timestamp": max_ts,
            "source_type_window_days": days,
            "source_types": st_list,
        }

    legacy_rows = tables_summary["logs"]["row_count"]
    ocsf_rows = tables_summary["ocsf_logs"]["row_count"]

    remediation: list[str] = []
    if legacy_rows > 0:
        remediation.append(
            f"Legacy ClickHouse `logs` table holds {legacy_rows:,} row(s) "
            f"({tables_summary['logs']['min_timestamp']} .. {tables_summary['logs']['max_timestamp']}). "
            "Migrate with `scripts/nano-ch-to-nanostore.py --table logs` (unmapped legacy rows land "
            "as canonical OCSF Base Event class_uid=0 unless mapped via `--source-type-map`)."
        )
    if custom_source_types:
        names = sorted({c["source_type"] for c in custom_source_types})
        remediation.append(
            f"Custom source_type(s) not in built-in parsers or default maps ({', '.join(names[:15])}): "
            "pass `--source-type-map old=canonical` to `scripts/nano-ch-to-nanostore.py` or forge "
            "matching OCSF parsers; otherwise rows migrate as canonical Base Event (class_uid=0)."
        )

    if legacy_rows > 0 or custom_source_types:
        status = STATUS_WARN
        parts = []
        if legacy_rows > 0:
            parts.append(f"{legacy_rows:,} legacy `logs` row(s)")
        if custom_source_types:
            parts.append(f"{len(custom_source_types)} unmapped custom source_type(s)")
        summary = f"Audit found {', '.join(parts)} (ocsf_logs: {ocsf_rows:,} row(s), {days}d source_type scan)."
    else:
        status = STATUS_PASS
        summary = (
            f"No legacy `logs` rows and all {ocsf_rows:,} `ocsf_logs` event(s) ({days}d scan) use "
            "recognized built-in, forged, or default-mapped source_types."
        )

    return CheckResult(
        id="legacy_logs_and_source_types",
        number=9,
        title="Legacy `logs` Table & Custom `source_type` Audit",
        status=status,
        summary=summary,
        details={
            "ocsf_logs": tables_summary["ocsf_logs"],
            "legacy_logs": tables_summary["logs"],
            "unmapped_custom_source_types": custom_source_types,
            "default_legacy_source_type_map": DEFAULT_LEGACY_SOURCE_TYPE_MAP,
        },
        remediation=remediation,
    )


# --------------------------------------------------------------------------- Lookup Migrator


def _pg_typed_literal(
    value: Any,
    canonical_type: str,
    pg_type: str,
    nullable: bool,
    *,
    from_key_raw: bool = False,
) -> tuple[str, bool]:
    """Render a type-safe PostgreSQL SQL literal. Returns `(sql_literal, was_empty_coerced_to_null)`.

    Invalid non-empty values for typed columns ALWAYS raise `PreflightError` (never silently dropped).
    """
    if value is None:
        return f"NULL::{pg_type}", False

    if canonical_type == "text":
        if isinstance(value, bool):
            text = "true" if value else "false"
        elif isinstance(value, (dict, list)):
            text = json.dumps(value, sort_keys=True, separators=(",", ":"))
        else:
            text = str(value)
        return f"{pg_quote_str(text)}::TEXT", False

    if canonical_type == "integer":
        if isinstance(value, bool):
            return pg_bigint_literal(1 if value else 0), False
        if isinstance(value, int):
            return pg_bigint_literal(value), False
        s = str(value).strip()
        if not s:
            if nullable:
                return "NULL::BIGINT", True
            raise PreflightError("empty value for non-nullable integer lookup column")
        if not STRICT_INT_RE.fullmatch(s):
            raise PreflightError(f"invalid integer lookup value {value!r}")
        return pg_bigint_literal(int(s)), False

    if canonical_type == "float":
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            fval = float(value)
        else:
            s = str(value).strip()
            if not s:
                if nullable:
                    return "NULL::DOUBLE PRECISION", True
                raise PreflightError("empty value for non-nullable float lookup column")
            if not STRICT_FLOAT_RE.fullmatch(s):
                raise PreflightError(f"invalid float lookup value {value!r}")
            fval = float(s)
        if not math.isfinite(fval):
            raise PreflightError(f"non-finite float lookup value {value!r}")
        return f"({repr(fval)})::DOUBLE PRECISION", False

    if canonical_type == "boolean":
        if isinstance(value, bool):
            return ("TRUE::BOOLEAN" if value else "FALSE::BOOLEAN"), False
        s = str(value).strip().lower()
        if not s:
            if nullable:
                return "NULL::BOOLEAN", True
            raise PreflightError("empty value for non-nullable boolean lookup column")
        if s in ("true", "t", "1", "yes"):
            return "TRUE::BOOLEAN", False
        if s in ("false", "f", "0", "no"):
            return "FALSE::BOOLEAN", False
        raise PreflightError(f"invalid boolean lookup value {value!r}")

    if canonical_type == "timestamp":
        s = str(value).strip()
        if not s:
            if nullable:
                return "NULL::TIMESTAMPTZ", True
            raise PreflightError("empty value for non-nullable timestamp lookup column")
        canon_ts = _canonicalize_timestamp(s)
        return f"{pg_quote_str(canon_ts)}::TIMESTAMPTZ", False

    if canonical_type == "json":
        if from_key_raw and isinstance(value, str):
            s = value.strip()
            if not s:
                return ("NULL::JSONB", True) if nullable else ("'{}'::JSONB", False)
            try:
                parsed = json.loads(s)
                serialized = json.dumps(parsed, separators=(",", ":"))
            except ValueError:
                serialized = json.dumps(value, separators=(",", ":"))
        else:
            # Already JSON-typed from `cols_json`; preserve exact JSON string/number/object/array type.
            serialized = json.dumps(value, separators=(",", ":"))
        return f"{pg_quote_str(serialized)}::JSONB", False

    raise PreflightError(f"unhandled canonical column type: {canonical_type!r}")


def _pk_index_name(physical_table: str, primary_key: str) -> str:
    """Match PostgresLookupRepository's `idx_{table}_{pk}` naming, truncating safely if > 63 bytes."""
    raw = f"idx_{physical_table}_{primary_key}"
    if len(raw) <= 63:
        return raw
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    return f"idx_{physical_table[:40]}_{digest}"


def _build_create_staging_ddl(
    staging_table: str,
    columns: list[dict[str, Any]],
) -> str:
    """Plain CREATE TABLE (never IF NOT EXISTS per NAN-5230) for an isolated staging table."""
    q_table = pg_quote_ident(staging_table, "staging_table")
    col_defs = ['"_row_id" BIGSERIAL PRIMARY KEY']
    for col in columns:
        cname = validate_ident(str(col.get("name") or ""), "lookup_column")
        _canon, pg_type = _resolve_col_type(col.get("data_type"))
        null_clause = "" if bool(col.get("nullable", True)) else " NOT NULL"
        col_defs.append(f"{pg_quote_ident(cname)} {pg_type}{null_clause}")
    return f"CREATE TABLE {q_table} ({', '.join(col_defs)});"


def _build_ensure_row_id_unique_sql(physical_table: str) -> str:
    """Guarantee a single-column unique index on `_row_id` for idempotent ON CONFLICT upserts."""
    digest = hashlib.sha256(physical_table.encode("utf-8")).hexdigest()[:16]
    idx_name = f"idx_lookup_mig_{digest}"
    q_table = pg_quote_ident(physical_table, "physical_table")
    q_idx = pg_quote_ident(idx_name)
    reg_lit = pg_quote_str(f"public.{q_table}")
    return (
        "DO $$ BEGIN "
        "IF NOT EXISTS ("
        "  SELECT 1 FROM pg_index i "
        "  JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0] "
        f"  WHERE i.indrelid = to_regclass({reg_lit}) "
        "    AND i.indisunique AND i.indnkeyatts = 1 AND a.attname = '_row_id'"
        ") THEN "
        f"  EXECUTE 'CREATE UNIQUE INDEX IF NOT EXISTS {q_idx} ON {q_table} (\"_row_id\")'; "
        "END IF; "
        "END $$;"
    )


def _make_staging_table_name(physical_table: str) -> str:
    digest = hashlib.sha256(physical_table.encode("utf-8")).hexdigest()[:10]
    nonce = secrets.token_hex(4)
    return f"lookup_mig_{digest}_{nonce}"


def migrate_clickhouse_lookups_to_postgres(
    pg: PostgresClient,
    ch: ClickHouseClient,
    *,
    batch_size: int = DEFAULT_LOOKUP_BATCH_SIZE,
    dry_run: bool = False,
    lookup_backend: str = "clickhouse",
    force_from_clickhouse: bool = False,
) -> list[LookupTableMigrationResult]:
    """Idempotently mirror live ClickHouse `lookup_rows` into PostgreSQL dynamic lookup tables.

    Safety guarantees:
      - Refuses to overwrite PostgreSQL when `LOOKUP_STORAGE_BACKEND=postgres` unless
        `--force-migrate-from-clickhouse` is explicitly passed.
      - Uses an isolated staging table populated via independent per-batch transactions (O(batch_size)
        memory; scales to 1M+ rows cleanly), then atomically mirrors or renames into place under
        `pg_advisory_xact_lock`.
      - Deletes stale PostgreSQL `_row_id`s absent from ClickHouse's live set so PG is an exact mirror.
      - Verifies post-commit exact row count AND SHA-256 content-digest parity against ClickHouse
        (catching any concurrent app edits that occurred while lookup writes weren't quiesced).
    """
    if lookup_backend == "postgres" and not force_from_clickhouse and not dry_run:
        raise PreflightError(
            "Refusing --migrate-lookups while LOOKUP_STORAGE_BACKEND=postgres is active "
            "(PostgreSQL is currently authoritative; overwriting from ClickHouse could lose newer PG rows). "
            "Pass --force-migrate-from-clickhouse only if you explicitly intend to replace PostgreSQL lookup rows from ClickHouse."
        )

    batch_sz = max(1, int(batch_size))
    state = _fetch_lookup_state(pg, ch)
    results: list[LookupTableMigrationResult] = []

    for tbl in state["tables"]:
        logical_name = tbl["logical_name"]
        physical_table = tbl["physical_table"]
        columns: list[dict[str, Any]] = tbl["columns"]
        primary_key: str | None = tbl["primary_key"]
        pg_exists: bool = tbl["pg_table_exists"]
        pg_before: int = tbl["pg_rows"]
        ch_live: int = tbl["ch_live_rows"]
        ch_tombs: int = tbl["ch_tombstones"]

        res = LookupTableMigrationResult(
            logical_name=logical_name,
            physical_table=physical_table,
            ch_live_rows=ch_live,
            ch_tombstones=ch_tombs,
            pg_rows_before=pg_before,
            pg_rows_after=pg_before,
            dry_run=dry_run,
        )

        if not tbl["valid_ident"]:
            res.verified = False
            res.content_hash_match = False
            res.action = "error"
            res.error = f"invalid physical table identifier: {physical_table!r}"
            results.append(res)
            continue

        try:
            col_specs: list[tuple[str, str, str, bool]] = []
            for col in columns:
                cname = validate_ident(str(col.get("name") or ""), "lookup_column")
                canon, pg_type = _resolve_col_type(col.get("data_type"))
                col_specs.append((cname, canon, pg_type, bool(col.get("nullable", True))))
        except PreflightError as exc:
            res.verified = False
            res.content_hash_match = False
            res.action = "error"
            res.error = str(exc)
            results.append(res)
            continue

        if pg_exists and ch_live == 0 and pg_before == 0:
            res.action = "skipped_empty_in_both"
            res.verified = True
            results.append(res)
            continue

        planned_batches = math.ceil(ch_live / float(batch_sz)) if ch_live > 0 else 0
        if dry_run:
            res.created_table = not pg_exists
            res.rows_staged = ch_live
            res.batches = planned_batches
            res.action = "dry_run_create_and_mirror" if not pg_exists else "dry_run_mirror"
            res.verified = True
            results.append(res)
            continue

        stored_key = primary_key or (col_specs[0][0] if col_specs else "")
        staging_table = _make_staging_table_name(physical_table)
        q_staging = pg_quote_ident(staging_table, "staging_table")
        q_target = pg_quote_ident(physical_table, "physical_table")
        staging_created = False

        try:
            # 1. Create isolated staging table in its own short transaction.
            pg.execute_write_sql(
                "\n".join(
                    [
                        "BEGIN;",
                        "SET LOCAL standard_conforming_strings = on;",
                        _build_create_staging_ddl(staging_table, columns),
                        "COMMIT;\n",
                    ]
                )
            )
            staging_created = True

            # 2. Stream live ClickHouse rows and commit to staging in independent per-batch transactions.
            all_col_idents = ['"_row_id"'] + [pg_quote_ident(c[0]) for c in col_specs]
            staged_count = 0
            empty_coercions = 0
            batches = 0

            def _flush_staging_batch(batch_tuples: list[str]) -> None:
                stmt = (
                    f"INSERT INTO {q_staging} ({', '.join(all_col_idents)}) VALUES "
                    + ", ".join(batch_tuples)
                    + ";"
                )
                pg.execute_write_sql(
                    "BEGIN;\n"
                    "SET LOCAL standard_conforming_strings = on;\n"
                    "SET LOCAL TimeZone = 'UTC';\n"
                    + stmt
                    + "\nCOMMIT;\n"
                )

            if ch_live > 0:
                live_sql = (
                    "SELECT row_id, "
                    "argMax(key_raw, version) AS key_raw, "
                    "argMax(cols_json, version) AS cols_json, "
                    "argMax(deleted, version) AS d "
                    f"FROM {ch.database}.lookup_rows "
                    f"WHERE lookup_table_name = {ch_quote_str(physical_table)} "
                    "GROUP BY row_id "
                    "HAVING d = 0 "
                    "ORDER BY row_id "
                    "FORMAT JSONEachRow"
                )
                batch_tuples: list[str] = []
                for ch_row in ch.stream_json_rows(live_sql, max_exec_secs=max(ch.timeout, 300)):
                    pg_row_id, decoded = _decode_ch_lookup_row(ch_row, stored_key, columns)
                    vals = [pg_bigint_literal(pg_row_id)]
                    for cname, canon, pg_type, nullable in col_specs:
                        try:
                            lit, coerced = _pg_typed_literal(
                                decoded.get(cname),
                                canon,
                                pg_type,
                                nullable,
                                from_key_raw=(cname == stored_key),
                            )
                        except PreflightError as exc:
                            raw_rid = ch_row.get("row_id", pg_row_id)
                            raise PreflightError(
                                f"{exc} in lookup {logical_name!r} (table {physical_table}, "
                                f"column {cname!r}, row_id={raw_rid}). Inspect in ClickHouse: "
                                f"SELECT row_id, key_raw, cols_json FROM {ch.database}.lookup_rows "
                                f"WHERE lookup_table_name = {ch_quote_str(physical_table)} "
                                f"AND row_id = {raw_rid} and repair or delete the invalid cell before re-running."
                            ) from exc
                        if coerced:
                            empty_coercions += 1
                        vals.append(lit)
                    batch_tuples.append(f"({', '.join(vals)})")
                    staged_count += 1
                    if len(batch_tuples) >= batch_sz:
                        _flush_staging_batch(batch_tuples)
                        batch_tuples = []
                        batches += 1
                if batch_tuples:
                    _flush_staging_batch(batch_tuples)
                    batches += 1

            # 3. Atomic swap / mirror under `pg_advisory_xact_lock`.
            reg_lit = pg_quote_str(f"public.{q_target}")
            final_parts: list[str] = [
                "BEGIN;",
                "SET LOCAL standard_conforming_strings = on;",
                "SET LOCAL TimeZone = 'UTC';",
                f"SELECT pg_advisory_xact_lock(hashtextextended('nanosiem.lookup:' || {pg_quote_str(logical_name)}, 0));",
            ]
            if not pg_exists:
                # O(1) atomic rename of populated staging table into live physical table name.
                final_parts.append(f"ALTER TABLE {q_staging} RENAME TO {q_target};")
                if primary_key and any(c[0] == primary_key for c in col_specs):
                    idx_name = _pk_index_name(physical_table, primary_key)
                    final_parts.append(
                        f"CREATE INDEX IF NOT EXISTS {pg_quote_ident(idx_name)} "
                        f"ON {q_target} ({pg_quote_ident(primary_key)});"
                    )
                res.created_table = True
            else:
                final_parts.append(_build_ensure_row_id_unique_sql(physical_table))
                # Delete any PG rows absent from ClickHouse's live set (handles both tombstones and ALTER DELETE).
                final_parts.append(
                    f"DELETE FROM {q_target} t WHERE NOT EXISTS "
                    f'(SELECT 1 FROM {q_staging} s WHERE s."_row_id" = t."_row_id");'
                )
                if col_specs:
                    update_assignments = ", ".join(
                        f"{pg_quote_ident(c[0])} = EXCLUDED.{pg_quote_ident(c[0])}"
                        for c in col_specs
                    )
                    conflict_clause = f'ON CONFLICT ("_row_id") DO UPDATE SET {update_assignments}'
                else:
                    conflict_clause = 'ON CONFLICT ("_row_id") DO NOTHING'
                final_parts.append(
                    f"INSERT INTO {q_target} ({', '.join(all_col_idents)}) "
                    f"SELECT {', '.join(all_col_idents)} FROM {q_staging} {conflict_clause};"
                )
                final_parts.append(f"DROP TABLE {q_staging};")

            # Advance serial sequence safely without risking int64 overflow.
            final_parts.append(
                "DO $$ DECLARE seq_name TEXT; max_id BIGINT; BEGIN "
                f"seq_name := pg_get_serial_sequence({reg_lit}, '_row_id'); "
                "IF seq_name IS NOT NULL THEN "
                f'  SELECT MAX("_row_id") INTO max_id FROM {q_target} '
                '  WHERE "_row_id" > 0 AND "_row_id" < 9223372036854770000; '
                "  IF max_id IS NOT NULL THEN "
                "    PERFORM setval(seq_name, max_id, true); "
                "  END IF; "
                "END IF; "
                "END $$;"
            )

            # Refresh registry stats to match live PostgreSQL table.
            final_parts.append(
                "UPDATE lookup_tables_registry "
                f"SET row_count = (SELECT COUNT(*) FROM {q_target}), "
                f"size_bytes = pg_total_relation_size({reg_lit}::regclass), "
                "updated_at = NOW() "
                f"WHERE name = {pg_quote_str(logical_name)};"
            )
            final_parts.append("COMMIT;\n")
            pg.execute_write_sql("\n".join(final_parts), timeout_secs=max(pg.timeout, 300))
            staging_created = False

            # 4. Exact post-commit verification: BOTH row count AND content-hash parity against ClickHouse!
            ch_count_after, ch_hash_after = _compute_ch_lookup_fingerprint(
                ch, physical_table, columns, primary_key
            )
            pg_count_after, pg_hash_after = _compute_pg_lookup_fingerprint(
                pg, physical_table, columns
            )
            hash_ok = pg_hash_after == ch_hash_after
            count_ok = pg_count_after == ch_count_after

            res.rows_staged = staged_count
            res.empty_nullable_coercions = empty_coercions
            res.batches = batches
            res.pg_rows_after = pg_count_after
            res.ch_live_rows = ch_count_after
            res.content_hash_match = hash_ok
            res.verified = count_ok and hash_ok
            res.action = "migrated" if res.verified else "parity_mismatch"
            if not res.verified:
                res.error = (
                    f"post-migration parity check failed (concurrent writes during migration?): "
                    f"pg_rows={pg_count_after}, ch_live_rows={ch_count_after}, "
                    f"content_hash_match={hash_ok}"
                )
        except PreflightError as exc:
            res.verified = False
            res.content_hash_match = False
            res.action = "error"
            res.error = str(exc)
        finally:
            if staging_created:
                try:
                    pg.execute_write_sql(f"DROP TABLE IF EXISTS {q_staging} CASCADE;\n")
                except PreflightError:
                    pass

        results.append(res)

    return results


# --------------------------------------------------------------------------- Orchestration & Rendering


def run_preflight(
    pg: PostgresClient,
    ch: ClickHouseClient,
    *,
    env_map: dict[str, str],
    env_file_path: pathlib.Path | None,
    install_dir: pathlib.Path,
    parsers_dir: pathlib.Path | None,
    vector_parsers_dir: pathlib.Path | None,
    data_dir: pathlib.Path,
    backfill_eps: int = DEFAULT_BACKFILL_EPS,
    source_type_audit_days: int = DEFAULT_SOURCE_TYPE_AUDIT_DAYS,
    lookup_backend: str = "clickhouse",
    migrate_lookups: bool = False,
    force_migrate_from_clickhouse: bool = False,
    lookup_batch_size: int = DEFAULT_LOOKUP_BATCH_SIZE,
    dry_run: bool = False,
) -> PreflightReport:
    """Execute optional lookup migration (when explicitly opted in) and all 9 preflight checks."""
    migration_results: list[LookupTableMigrationResult] | None = None
    if migrate_lookups:
        migration_results = migrate_clickhouse_lookups_to_postgres(
            pg,
            ch,
            batch_size=lookup_batch_size,
            dry_run=dry_run,
            lookup_backend=lookup_backend,
            force_from_clickhouse=force_migrate_from_clickhouse,
        )

    checks = [
        check_1_custom_vrl_parsers(pg, parsers_dir, vector_parsers_dir),
        check_2_lookup_table_rows(pg, ch, lookup_backend=lookup_backend),
        check_3_clickhouse_raw_sql(pg),
        check_4_custom_enrichments(pg),
        check_5_shippers_and_tokens(env_map, env_file_path, install_dir),
        check_6_prevalence_baseline(ch, backfill_eps=backfill_eps),
        check_7_disk_headroom(ch, data_dir),
        check_8_witness_backup_retention(env_map, install_dir),
        check_9_legacy_logs_and_source_types(
            pg, ch, parsers_dir, audit_days=source_type_audit_days
        ),
    ]

    return PreflightReport(
        generated_at_utc=utc_now_iso(),
        checks=checks,
        lookup_migration=migration_results,
        dry_run=dry_run,
    )


def render_human_report(report: PreflightReport, *, use_color: bool = True) -> str:
    if use_color:
        c_green, c_yellow, c_red, c_bold, c_dim, c_reset = (
            "\033[32m",
            "\033[33m",
            "\033[31m",
            "\033[1m",
            "\033[2m",
            "\033[0m",
        )
    else:
        c_green = c_yellow = c_red = c_bold = c_dim = c_reset = ""

    badge = {
        STATUS_PASS: f"{c_green}[PASS]{c_reset}",
        STATUS_WARN: f"{c_yellow}[WARN]{c_reset}",
        STATUS_FAIL: f"{c_red}[FAIL]{c_reset}",
    }

    lines: list[str] = [
        f"{c_bold}NanoSIEM ClickHouse -> NanoStore Cutover Preflight{c_reset} "
        f"{c_dim}({report.generated_at_utc}){c_reset}",
        "=" * 72,
    ]

    if report.lookup_migration is not None:
        mode_lbl = "DRY-RUN" if report.dry_run else "EXECUTED"
        lines.append(f"{c_bold}Lookup Migration ({mode_lbl}):{c_reset}")
        if not report.lookup_migration:
            lines.append("  No registered lookup tables found.")
        for item in report.lookup_migration:
            st = STATUS_PASS if item.verified else STATUS_FAIL
            lines.append(
                f"  {badge[st]} {item.logical_name} ({item.physical_table}): "
                f"action={item.action}, ch_live={item.ch_live_rows}, "
                f"pg={item.pg_rows_before}->{item.pg_rows_after}, "
                f"batches={item.batches}, hash_match={item.content_hash_match}"
            )
            if item.error:
                lines.append(f"         error: {item.error}")
        lines.append("-" * 72)

    for chk in report.checks:
        lines.append(
            f"{badge[chk.status]} Check {chk.number}/9 — {c_bold}{chk.title}{c_reset} ({chk.id})"
        )
        lines.append(f"       {chk.summary}")
        for rem in chk.remediation:
            lines.append(f"       -> {rem}")

    counts = report.counts
    verdict_badge = badge[report.overall_status]
    lines.append("=" * 72)
    lines.append(
        f"Overall: {verdict_badge}  "
        f"PASS={counts['pass']}  WARN={counts['warn']}  FAIL={counts['fail']}  "
        f"(exit={report.exit_code})"
    )
    if report.overall_status == STATUS_FAIL:
        lines.append(
            "Cutover is BLOCKED by one or more FAIL items above. Resolve them before running "
            "`./install.sh --cutover-to-nanostore` (or override consciously with `--skip-cutover-preflight`)."
        )
    elif report.overall_status == STATUS_WARN:
        lines.append(
            "Safe to proceed after reviewing WARN items above (`./install.sh --cutover-to-nanostore`)."
        )
    else:
        lines.append("All preflight checks passed. Ready for `./install.sh --cutover-to-nanostore`.")

    return "\n".join(lines) + "\n"


def render_json_report(report: PreflightReport) -> str:
    return json.dumps(report.to_dict(), indent=2, sort_keys=False) + "\n"


# --------------------------------------------------------------------------- CLI


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="nano-cutover-preflight.py",
        description=(
            "Read-only ClickHouse -> NanoStore cutover preflight (Checks 1-9) "
            "with opt-in ClickHouse -> PostgreSQL lookup table row migrator."
        ),
    )
    pg_grp = p.add_argument_group("PostgreSQL connection")
    pg_grp.add_argument(
        "--pg-url",
        default="",
        help="PostgreSQL URL without embedded password (use PGPASSWORD env, --pg-password-file, or --pg-url-file)",
    )
    pg_grp.add_argument(
        "--pg-url-file",
        default="",
        help="Path to file containing PostgreSQL connection URL (0600 recommended)",
    )
    pg_grp.add_argument(
        "--pg-password-file",
        default="",
        help="Path to file containing PostgreSQL password",
    )
    pg_grp.add_argument(
        "--psql-bin",
        default="psql",
        help="Path to psql executable (default: psql)",
    )
    pg_grp.add_argument(
        "--pg-container",
        default="",
        help="Optional Docker container ID/name to run psql inside via `docker exec -i`",
    )

    ch_grp = p.add_argument_group("ClickHouse connection")
    ch_grp.add_argument(
        "--ch-url",
        default="",
        help="ClickHouse HTTP(S) URL without embedded password (default: CLICKHOUSE_URL or http://127.0.0.1:8123)",
    )
    ch_grp.add_argument(
        "--ch-database",
        default="",
        help="ClickHouse database name (default: CLICKHOUSE_DATABASE or nanosiem)",
    )
    ch_grp.add_argument(
        "--ch-user",
        default="",
        help="ClickHouse username (default: CLICKHOUSE_USER or nanosiem)",
    )
    ch_grp.add_argument(
        "--ch-password-file",
        default="",
        help="Path to file containing ClickHouse password",
    )
    ch_grp.add_argument(
        "--ch-auth-mode",
        choices=("headers", "basic"),
        default="headers",
        help="ClickHouse HTTP auth header style: X-ClickHouse-User/Key (headers) or HTTP Basic (basic)",
    )
    ch_grp.add_argument(
        "--ch-container",
        default="",
        help="Optional Docker container ID/name to run clickhouse-client inside via `docker exec -i`",
    )

    path_grp = p.add_argument_group("Install & paths")
    path_grp.add_argument(
        "--install-dir",
        default=".",
        help="NanoSIEM install directory (default: current directory)",
    )
    path_grp.add_argument(
        "--env-file",
        default="",
        help="Path to .env file (default: <install-dir>/.env if present)",
    )
    path_grp.add_argument(
        "--parsers-dir",
        default="",
        help="Built-in OCSF parsers directory (default: etc/nanosiem/parsers, /etc/nanosiem/parsers, or deploy/parsers-ocsf)",
    )
    path_grp.add_argument(
        "--vector-parsers-dir",
        default="",
        help="Vector parser TOML directory (default: <install-dir>/config/vector/sources/parsers)",
    )
    path_grp.add_argument(
        "--data-dir",
        default="",
        help="Directory for dual-engine disk space headroom check (default: nanostore_data / DockerRootDir / install-dir)",
    )

    mig_grp = p.add_argument_group("Lookup migration (opt-in; disabled by default)")
    mig_grp.add_argument(
        "--migrate-lookups",
        action="store_true",
        help="Idempotently mirror live ClickHouse lookup_rows into PostgreSQL lookup tables and verify exact parity",
    )
    mig_grp.add_argument(
        "--force-migrate-from-clickhouse",
        action="store_true",
        help="Allow --migrate-lookups even when LOOKUP_STORAGE_BACKEND=postgres is set (overwrites PG from CH)",
    )
    mig_grp.add_argument(
        "--lookup-storage-backend",
        choices=("", "clickhouse", "postgres"),
        default="",
        help="Override detected LOOKUP_STORAGE_BACKEND (clickhouse or postgres)",
    )
    mig_grp.add_argument(
        "--dry-run",
        action="store_true",
        help="With --migrate-lookups: preview DDL and row counts without writing to PostgreSQL",
    )
    mig_grp.add_argument(
        "--lookup-batch-size",
        type=int,
        default=DEFAULT_LOOKUP_BATCH_SIZE,
        help=f"Per-transaction batch size for --migrate-lookups staging inserts (default: {DEFAULT_LOOKUP_BATCH_SIZE})",
    )

    out_grp = p.add_argument_group("Output & tuning")
    out_grp.add_argument(
        "--backfill-eps",
        type=int,
        default=DEFAULT_BACKFILL_EPS,
        help=f"Assumed newest-first drain rate in EPS for Check 6 ETA (default: {DEFAULT_BACKFILL_EPS})",
    )
    out_grp.add_argument(
        "--source-type-audit-days",
        type=int,
        default=DEFAULT_SOURCE_TYPE_AUDIT_DAYS,
        help=f"Partition-pruned lookback window in days for Check 9 source_type discovery (default: {DEFAULT_SOURCE_TYPE_AUDIT_DAYS})",
    )
    out_grp.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT_SECS,
        help=f"Database/HTTP timeout in seconds (default: {DEFAULT_TIMEOUT_SECS})",
    )
    out_grp.add_argument(
        "--probe-connectivity",
        action="store_true",
        help="Only verify PG + CH reachability (exit 0=reachable, 3=unreachable, 1=config/runtime error)",
    )
    out_grp.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON report instead of human-readable checklist",
    )
    out_grp.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors in human-readable output",
    )
    return p


def _auto_discover_compose_container(
    service: str,
    fallback_container_name: str,
    install_dir: pathlib.Path,
    *,
    env_file: pathlib.Path | None = None,
    allow_name_fallback: bool = False,
    docker_bin: str = "docker",
    timeout: int = 10,
) -> str:
    """Best-effort auto-discovery of a running Docker Compose container for `service`.

    Prefers `docker compose --project-directory <install_dir> -f docker-compose.opensource.yml ps -q <service>`
    when `docker-compose.opensource.yml` exists in `install_dir`, falling back to
    `docker ps -q --filter name=^/<fallback_container_name>$` when the compose file exists or
    `allow_name_fallback` is True. Returns "" if Docker is unavailable or no running container matches.
    """
    if not shutil.which(docker_bin):
        return ""
    probe_timeout = max(5, min(int(timeout), 15))
    compose_file = install_dir / "docker-compose.opensource.yml"
    has_compose = compose_file.is_file()
    if has_compose:
        cmd = [docker_bin, "compose", "--project-directory", str(install_dir)]
        if env_file is not None and env_file.is_file():
            cmd.extend(["--env-file", str(env_file)])
        elif (install_dir / ".env").is_file():
            cmd.extend(["--env-file", str(install_dir / ".env")])
        cmd.extend(["-f", str(compose_file), "ps", "-q", service])
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=probe_timeout,
                check=False,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    cid = line.strip()
                    if cid:
                        return cid
        except (OSError, subprocess.SubprocessError):
            pass

    if has_compose or allow_name_fallback:
        try:
            proc = subprocess.run(
                [
                    docker_bin,
                    "ps",
                    "-q",
                    "--filter",
                    f"name=^/{fallback_container_name}$",
                ],
                capture_output=True,
                text=True,
                timeout=probe_timeout,
                check=False,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    cid = line.strip()
                    if cid:
                        return cid
        except (OSError, subprocess.SubprocessError):
            pass
    return ""


def _build_clients_from_args(
    args: argparse.Namespace,
    env_map: dict[str, str],
    *,
    install_dir: pathlib.Path | None = None,
    env_file_path: pathlib.Path | None = None,
) -> tuple[PostgresClient, ClickHouseClient, list[str]]:
    secrets_to_scrub: list[str] = []
    if args.pg_url:
        reject_url_embedded_password(
            args.pg_url,
            "--pg-url",
            "supply credentials via PGPASSWORD env var, --pg-password-file, or --pg-url-file",
        )
    if args.ch_url:
        reject_url_embedded_password(
            args.ch_url,
            "--ch-url",
            "supply credentials via CLICKHOUSE_PASSWORD env var or --ch-password-file",
        )

    resolved_install_dir = (
        install_dir
        if install_dir is not None
        else pathlib.Path(getattr(args, "install_dir", ".") or ".").resolve()
    )
    resolved_env_file = (
        env_file_path
        if env_file_path is not None
        else (
            pathlib.Path(args.env_file)
            if getattr(args, "env_file", "")
            else (resolved_install_dir / ".env")
        )
    )
    has_compose_file = (resolved_install_dir / "docker-compose.opensource.yml").is_file()

    pg_password = ""
    if args.pg_password_file:
        pg_password = read_secret_file(args.pg_password_file, "--pg-password-file")
    elif os.environ.get("PGPASSWORD"):
        pg_password = os.environ["PGPASSWORD"]
    elif env_map.get("POSTGRES_PASSWORD"):
        pg_password = env_map["POSTGRES_PASSWORD"]
    if pg_password:
        secrets_to_scrub.append(pg_password)

    pg_container = (args.pg_container or "").strip()
    pg_explicit = bool(
        pg_container
        or args.pg_url
        or args.pg_url_file
        or os.environ.get("NANO_PREFLIGHT_PG_URL")
        or os.environ.get("DATABASE_URL")
        or env_map.get("DATABASE_URL")
        or os.environ.get("PGHOST")
        or env_map.get("PGHOST")
    )
    if not pg_explicit:
        pg_container = _auto_discover_compose_container(
            "postgres",
            "nano-postgres",
            resolved_install_dir,
            env_file=resolved_env_file,
            allow_name_fallback=(shutil.which(args.psql_bin) is None),
            timeout=args.timeout,
        )

    pg_url = ""
    if args.pg_url_file:
        pg_url = read_secret_file(args.pg_url_file, "--pg-url-file")
    elif args.pg_url:
        pg_url = args.pg_url
    elif os.environ.get("NANO_PREFLIGHT_PG_URL"):
        pg_url = os.environ["NANO_PREFLIGHT_PG_URL"]
    elif not pg_container:
        if os.environ.get("DATABASE_URL"):
            pg_url = os.environ["DATABASE_URL"]
        elif env_map.get("DATABASE_URL"):
            pg_url = env_map["DATABASE_URL"]
        elif not os.environ.get("PGHOST"):
            pg_host = env_map.get("PGHOST") or "127.0.0.1"
            if ":" in pg_host and not pg_host.startswith("["):
                pg_host = f"[{pg_host}]"
            pg_user = os.environ.get("PGUSER") or env_map.get("PGUSER") or env_map.get("POSTGRES_USER") or "nanosiem"
            pg_db = os.environ.get("PGDATABASE") or env_map.get("PGDATABASE") or env_map.get("POSTGRES_DB") or "nanosiem"
            pg_port = os.environ.get("PGPORT") or env_map.get("PGPORT") or "5432"
            pg_url = (
                f"postgresql://{urllib.parse.quote(pg_user)}@{pg_host}:{pg_port}/"
                f"{urllib.parse.quote(pg_db)}"
            )

    pg_client = PostgresClient(
        pg_url=pg_url,
        pg_password=pg_password,
        psql_bin=args.psql_bin,
        container=pg_container,
        pg_user=env_map.get("POSTGRES_USER", ""),
        pg_database=env_map.get("POSTGRES_DB", ""),
        timeout=args.timeout,
    )
    if pg_client._secret_password:
        secrets_to_scrub.append(pg_client._secret_password)

    ch_password = ""
    if args.ch_password_file:
        ch_password = read_secret_file(args.ch_password_file, "--ch-password-file")
    elif os.environ.get("CLICKHOUSE_PASSWORD"):
        ch_password = os.environ["CLICKHOUSE_PASSWORD"]
    elif env_map.get("CLICKHOUSE_PASSWORD"):
        ch_password = env_map["CLICKHOUSE_PASSWORD"]

    ch_container = (args.ch_container or "").strip()
    ch_explicit = bool(
        ch_container
        or args.ch_url
        or os.environ.get("NANO_PREFLIGHT_CH_URL")
        or os.environ.get("CLICKHOUSE_URL")
        or env_map.get("CLICKHOUSE_URL")
    )
    if not ch_explicit and has_compose_file:
        ch_container = _auto_discover_compose_container(
            "clickhouse",
            "nano-clickhouse",
            resolved_install_dir,
            env_file=resolved_env_file,
            allow_name_fallback=False,
            timeout=args.timeout,
        )

    ch_url_raw = (
        args.ch_url
        or os.environ.get("NANO_PREFLIGHT_CH_URL")
        or os.environ.get("CLICKHOUSE_URL")
        or env_map.get("CLICKHOUSE_URL")
        or "http://127.0.0.1:8123"
    )
    # Extract credentials from env-provided ClickHouse URL if present (never from CLI argv).
    parsed_ch = urllib.parse.urlsplit(ch_url_raw)
    if not ch_password and parsed_ch.password is not None:
        ch_password = urllib.parse.unquote(parsed_ch.password)
    if ch_password:
        secrets_to_scrub.append(ch_password)
    ch_user = (
        args.ch_user
        or (urllib.parse.unquote(parsed_ch.username) if parsed_ch.username else "")
        or os.environ.get("CLICKHOUSE_USER")
        or env_map.get("CLICKHOUSE_USER")
        or "nanosiem"
    )
    # Strip any embedded credentials from the URL passed to ClickHouseClient.
    if parsed_ch.username is not None or parsed_ch.password is not None:
        hostport = parsed_ch.hostname or ""
        if ":" in hostport:
            hostport = f"[{hostport}]"
        if parsed_ch.port:
            hostport = f"{hostport}:{parsed_ch.port}"
        ch_url = urllib.parse.urlunsplit(
            (parsed_ch.scheme, hostport, parsed_ch.path, parsed_ch.query, "")
        )
    else:
        ch_url = ch_url_raw

    ch_database = (
        args.ch_database
        or os.environ.get("CLICKHOUSE_DATABASE")
        or env_map.get("CLICKHOUSE_DATABASE")
        or "nanosiem"
    )

    ch_client = ClickHouseClient(
        url=ch_url,
        database=ch_database,
        user=ch_user,
        password=ch_password,
        auth_mode=args.ch_auth_mode,
        container=ch_container,
        timeout=args.timeout,
    )
    return pg_client, ch_client, secrets_to_scrub


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    secrets_to_scrub: list[str] = []

    if args.dry_run and not args.migrate_lookups:
        print("Error: --dry-run is only valid together with --migrate-lookups.", file=sys.stderr)
        return EXIT_ERROR
    if args.force_migrate_from_clickhouse and not args.migrate_lookups:
        print(
            "Error: --force-migrate-from-clickhouse is only valid together with --migrate-lookups.",
            file=sys.stderr,
        )
        return EXIT_ERROR
    if args.backfill_eps <= 0:
        print("Error: --backfill-eps must be a positive integer.", file=sys.stderr)
        return EXIT_ERROR
    if args.source_type_audit_days <= 0:
        print("Error: --source-type-audit-days must be a positive integer.", file=sys.stderr)
        return EXIT_ERROR
    if args.lookup_batch_size <= 0:
        print("Error: --lookup-batch-size must be a positive integer.", file=sys.stderr)
        return EXIT_ERROR
    if args.timeout <= 0:
        print("Error: --timeout must be a positive integer.", file=sys.stderr)
        return EXIT_ERROR

    try:
        install_dir = pathlib.Path(args.install_dir).resolve()
        env_file_path = (
            pathlib.Path(args.env_file) if args.env_file else (install_dir / ".env")
        )
        env_map = parse_env_file(env_file_path) if env_file_path.is_file() else {}

        pg_client, ch_client, secrets_to_scrub = _build_clients_from_args(
            args,
            env_map,
            install_dir=install_dir,
            env_file_path=env_file_path,
        )
        pg_client.ping()
        ch_client.ping()

        if args.probe_connectivity:
            return EXIT_OK

        parsers_dir = resolve_parsers_dir(args.parsers_dir or None, install_dir, env_map)
        vector_parsers_dir = (
            pathlib.Path(args.vector_parsers_dir)
            if args.vector_parsers_dir
            else (install_dir / "config" / "vector" / "sources" / "parsers")
        )
        data_dir = resolve_data_dir(args.data_dir or None, install_dir, env_map)
        lookup_backend = resolve_effective_lookup_backend(env_map, args.lookup_storage_backend)

        report = run_preflight(
            pg_client,
            ch_client,
            env_map=env_map,
            env_file_path=env_file_path,
            install_dir=install_dir,
            parsers_dir=parsers_dir,
            vector_parsers_dir=vector_parsers_dir,
            data_dir=data_dir,
            backfill_eps=args.backfill_eps,
            source_type_audit_days=args.source_type_audit_days,
            lookup_backend=lookup_backend,
            migrate_lookups=args.migrate_lookups,
            force_migrate_from_clickhouse=args.force_migrate_from_clickhouse,
            lookup_batch_size=args.lookup_batch_size,
            dry_run=args.dry_run,
        )
    except ConnectivityError as exc:
        msg = scrub_text(str(exc), secrets_to_scrub)
        exit_code = EXIT_UNREACHABLE if args.probe_connectivity else EXIT_ERROR
        if args.json:
            err_payload = {
                "schema_version": REPORT_SCHEMA_VERSION,
                "overall_status": "ERROR",
                "exit_code": exit_code,
                "error": msg,
            }
            sys.stdout.write(json.dumps(err_payload, indent=2) + "\n")
        else:
            print(f"ERROR: {msg}", file=sys.stderr)
        return exit_code
    except PreflightError as exc:
        msg = scrub_text(str(exc), secrets_to_scrub)
        if args.json:
            err_payload = {
                "schema_version": REPORT_SCHEMA_VERSION,
                "overall_status": "ERROR",
                "exit_code": EXIT_ERROR,
                "error": msg,
            }
            sys.stdout.write(json.dumps(err_payload, indent=2) + "\n")
        else:
            print(f"ERROR: {msg}", file=sys.stderr)
        return EXIT_ERROR
    except Exception as exc:
        msg = scrub_text(f"unexpected internal error ({type(exc).__name__}): {exc}", secrets_to_scrub)
        if args.json:
            err_payload = {
                "schema_version": REPORT_SCHEMA_VERSION,
                "overall_status": "ERROR",
                "exit_code": EXIT_ERROR,
                "error": msg,
            }
            sys.stdout.write(json.dumps(err_payload, indent=2) + "\n")
        else:
            print(f"ERROR: {msg}", file=sys.stderr)
        return EXIT_ERROR

    if args.json:
        sys.stdout.write(render_json_report(report))
    else:
        use_color = (not args.no_color) and sys.stdout.isatty()
        sys.stdout.write(render_human_report(report, use_color=use_color))
    return report.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
