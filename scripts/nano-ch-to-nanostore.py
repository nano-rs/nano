#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Stream historical logs from ClickHouse (`ocsf_logs` or legacy `logs`) to NanoSIEM `nanostore`.

Python 3 standard library only (zero third-party dependencies).

Features:
  - Streams ClickHouse `ocsf_logs` or legacy `logs` (with configurable source_type mapping)
    in deterministic time-ordered keyset chunks (`ORDER BY timestamp ASC, id ASC` via HTTP
    `FORMAT JSONEachRow`), avoiding O(N^2) OFFSET degradation.
  - POSTs NDJSON batches to `nanostore` `/ingest` with `X-Nano-Ingest-Token`,
    `X-Nano-Internal-Token` (required when `X-Nano-Replay: true` is set), and
    `X-Nano-Replay: true`, preserving original event timestamps, `source_type`s, and
    deterministic replay dedup keys (`unmapped._nano_dedup_key`).
  - Reads secrets strictly from environment variables (`NANO_INGEST_TOKEN`,
    `NANO_INTERNAL_CONTROL_TOKEN`, `CLICKHOUSE_PASSWORD`) or `--*-file` paths; rejects
    plaintext secret flags and embedded URL passwords on CLI `argv`.
  - Atomically writes a resumable JSON checkpoint (`0o600`) after EVERY committed batch so
    a crash or transient outage resumes cleanly with zero lost rows.
  - Supports `--dry-run`, `--max-eps` token-bucket rate limiting, bounded backoff on
    429/503 backpressure, and post-migration row-count reconciliation.
"""
from __future__ import annotations

import argparse
import datetime as dt
import http.client
import json
import math
import os
import pathlib
import re
import secrets
import ssl
import sys
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Iterator

CHECKPOINT_FORMAT_VERSION = 1
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
TRANSIENT_HTTP_STATUSES = frozenset({429, 500, 502, 503, 504})
FILE_MODE_PRIVATE = 0o600

# Default source_type normalizations for legacy ClickHouse `logs` table migrations,
# matching deploy/parsers-ocsf/ canonical parser names and drainer.rs.
DEFAULT_LEGACY_SOURCE_TYPE_MAP: dict[str, str] = {
    "syslog": "syslog",
    "auth": "syslog",
    "cloudtrail": "aws_cloudtrail",
    "windows_event": "windows_event",
}

# Legacy `logs` internal columns skipped when building fallback JSON `message` / `unmapped`.
LEGACY_INTERNAL_COLUMNS = frozenset({
    "timestamp",
    "id",
    "source_type",
    "ingest_time",
    "_inserted_at",
    "message",
})

# Safe upper bound for serialized `unmapped` JSON on migrated legacy `logs` rows
# (stays safely below nano-spool's 16 KiB MAX_ENVELOPE_UNMAPPED_BYTES cap so
# `_nano_dedup_key`, `_nano_replay`, and `_nano_replay_source` are never truncated).
LEGACY_UNMAPPED_MAX_BYTES = 14 * 1024

# Default flush-convergence window (seconds) and poll interval when reconciling via `--search-url`.
DEFAULT_PARITY_WAIT_SECS = 30.0
DEFAULT_PARITY_POLL_INTERVAL_SECS = 1.0
MAX_PARITY_WAIT_SECS = 300.0

# Promoted ClickHouse `ocsf_logs` columns that are internal storage/enrichment metadata
# rather than raw OCSF object fields to merge into the payload.
OCSF_META_COLUMNS = frozenset({
    "timestamp",
    "_inserted_at",
    "id",
    "source_type",
    "event",
    "unmapped",
    "event_bytes",
    "prevalence_file_hash",
    "prevalence_process_hash",
    "prevalence_dest_domain",
    "prevalence_dest_ip",
    "prevalence_min",
})


class MigrationError(RuntimeError):
    """Fatal migration or transport error."""


class ReconciliationError(RuntimeError):
    """Raised when post-migration row counts do not match source ClickHouse counts."""


# --------------------------------------------------------------------------- Helpers

def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_secret_file(path_str: str, label: str) -> str:
    p = pathlib.Path(path_str)
    try:
        raw = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise MigrationError(f"failed to read {label} file {p}: {exc}") from exc
    secret = raw.rstrip("\r\n")
    if not secret:
        raise MigrationError(f"{label} file {p} is empty")
    return secret


def resolve_secret(
    *,
    cli_plaintext: str | None,
    file_path: str,
    env_var: str,
    flag_name: str,
) -> str:
    if cli_plaintext is not None:
        raise MigrationError(
            f"plaintext CLI secret flag {flag_name} is forbidden (CLI argv leaks in process listings); "
            f"set {env_var} in the environment or pass {flag_name}-file"
        )
    if file_path:
        return read_secret_file(file_path, f"{flag_name}-file")
    return os.environ.get(env_var, "")


def reject_url_embedded_password(url: str, flag_name: str) -> None:
    if not url:
        return
    parsed = urllib.parse.urlsplit(url)
    if parsed.password is not None:
        raise MigrationError(
            f"embedded password in {flag_name} CLI argument is forbidden (leaks in process argv); "
            f"supply credentials via CLICKHOUSE_PASSWORD env var or --ch-password-file"
        )


def validate_sql_ident(value: str, label: str) -> str:
    if not value or not IDENT_RE.fullmatch(value):
        raise MigrationError(f"invalid SQL identifier for {label}: {value!r}")
    return value


def sql_quote_str(value: str) -> str:
    """Safely single-quote a string literal for ClickHouse SQL."""
    escaped = value.replace("\\", "\\\\").replace("'", "\\'").replace("\x00", "")
    return f"'{escaped}'"


def parse_timestamp_to_iso_and_ms(raw_ts: Any) -> tuple[str, int]:
    """Parse ClickHouse DateTime64 / ISO-8601 / epoch timestamp into (RFC3339 UTC, epoch_ms)."""
    if isinstance(raw_ts, (int, float)):
        val = float(raw_ts)
        if val > 1e14:
            ms = int(val // 1000)
        elif val > 1e11:
            ms = int(val)
        else:
            ms = int(val * 1000)
        parsed = dt.datetime.fromtimestamp(ms / 1000.0, tz=dt.timezone.utc)
        return parsed.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z", ms

    text = str(raw_ts or "").strip()
    if not text:
        now = dt.datetime.now(dt.timezone.utc)
        ms = int(now.timestamp() * 1000)
        return now.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z", ms

    normalized = text
    if " " in normalized and "T" not in normalized:
        normalized = normalized.replace(" ", "T", 1)
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    elif "+" not in normalized[10:] and "-" not in normalized[10:]:
        normalized = normalized + "+00:00"

    try:
        parsed = dt.datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise MigrationError(f"cannot parse timestamp {raw_ts!r}: {exc}") from exc

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    else:
        parsed = parsed.astimezone(dt.timezone.utc)
    ms = int(round(parsed.timestamp() * 1000))
    return parsed.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z", ms


def set_nested_dotted(target: dict[str, Any], dotted_key: str, value: Any) -> None:
    """Insert a dotted column name (e.g. `src_endpoint.ip`) into nested dicts without clobbering existing values."""
    parts = dotted_key.split(".")
    cur = target
    for part in parts[:-1]:
        existing = cur.get(part)
        if not isinstance(existing, dict):
            existing = {}
            cur[part] = existing
        cur = existing
    leaf = parts[-1]
    if leaf not in cur or cur[leaf] in (None, "", 0, []):
        cur[leaf] = value


def atomic_write_json(path: pathlib.Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    try:
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE_PRIVATE)
        try:
            os.fchmod(fd, FILE_MODE_PRIVATE)
        except (AttributeError, OSError):
            pass
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, FILE_MODE_PRIVATE)
        os.replace(tmp, path)
        os.chmod(path, FILE_MODE_PRIVATE)
        try:
            dir_fd = os.open(str(path.parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def parse_source_type_map(spec: str | None) -> dict[str, str]:
    """Parse `--source-type-map` from either a JSON file path or `old=new,old2=new2` string."""
    mapping = dict(DEFAULT_LEGACY_SOURCE_TYPE_MAP)
    if not spec:
        return mapping
    candidate = pathlib.Path(spec)
    if candidate.is_file():
        data = json.loads(candidate.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise MigrationError(f"source-type map file must contain a JSON object: {spec}")
        for k, v in data.items():
            mapping[str(k).strip().lower()] = str(v).strip()
        return mapping
    for item in spec.split(","):
        item = item.strip()
        if not item:
            continue
        if "=" not in item:
            raise MigrationError(f"invalid --source-type-map entry {item!r} (expected old=new or JSON file)")
        k, v = item.split("=", 1)
        mapping[k.strip().lower()] = v.strip()
    return mapping


# --------------------------------------------------------------------------- Rate Limiter

class TokenBucketLimiter:
    """Simple monotonic-clock token bucket limiter for `--max-eps`."""

    def __init__(self, max_eps: float, burst: int = 1) -> None:
        self.max_eps = max_eps
        self.burst = float(max(1, burst))
        self.tokens = self.burst if max_eps > 0 else 0.0
        self.last_refill = time.monotonic()

    def acquire(self, count: int) -> None:
        if self.max_eps <= 0 or count <= 0:
            return
        needed = float(count)
        cap = max(self.burst, needed)
        while True:
            now = time.monotonic()
            elapsed = max(0.0, now - self.last_refill)
            self.last_refill = now
            self.tokens = min(cap, self.tokens + elapsed * self.max_eps)
            if self.tokens >= needed:
                self.tokens -= needed
                return
            deficit = needed - self.tokens
            time.sleep(min(deficit / self.max_eps, 1.0))


# --------------------------------------------------------------------------- Checkpoint

@dataclass
class CheckpointState:
    database: str
    table: str
    from_time: str = ""
    to_time: str = ""
    cursor_timestamp: str = ""
    cursor_id: str = ""
    exported_rows: int = 0
    posted_rows: int = 0
    accepted_rows: int = 0
    quarantined_rows: int = 0
    malformed_rows: int = 0
    oversize_rejected_rows: int = 0
    batches_completed: int = 0
    updated_at_utc: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "format_version": CHECKPOINT_FORMAT_VERSION,
            "database": self.database,
            "table": self.table,
            "from_time": self.from_time,
            "to_time": self.to_time,
            "cursor_timestamp": self.cursor_timestamp,
            "cursor_id": self.cursor_id,
            "exported_rows": self.exported_rows,
            "posted_rows": self.posted_rows,
            "accepted_rows": self.accepted_rows,
            "quarantined_rows": self.quarantined_rows,
            "malformed_rows": self.malformed_rows,
            "oversize_rejected_rows": self.oversize_rejected_rows,
            "batches_completed": self.batches_completed,
            "updated_at_utc": self.updated_at_utc or utc_now_iso(),
        }

    @classmethod
    def load(cls, path: pathlib.Path, *, database: str, table: str, from_time: str, to_time: str) -> "CheckpointState":
        if not path.is_file():
            return cls(database=database, table=table, from_time=from_time, to_time=to_time)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise MigrationError(f"failed to load checkpoint {path}: {exc}") from exc
        if not isinstance(data, dict) or data.get("format_version") != CHECKPOINT_FORMAT_VERSION:
            raise MigrationError(f"unsupported or malformed checkpoint file: {path}")
        if (
            data.get("database") != database
            or data.get("table") != table
            or data.get("from_time", "") != from_time
            or data.get("to_time", "") != to_time
        ):
            raise MigrationError(
                f"checkpoint {path} was created for "
                f"{data.get('database')}.{data.get('table')} "
                f"[{data.get('from_time', '')}..{data.get('to_time', '')}], "
                f"which does not match requested {database}.{table} [{from_time}..{to_time}]"
            )
        return cls(
            database=database,
            table=table,
            from_time=from_time,
            to_time=to_time,
            cursor_timestamp=str(data.get("cursor_timestamp", "")),
            cursor_id=str(data.get("cursor_id", "")),
            exported_rows=int(data.get("exported_rows", 0)),
            posted_rows=int(data.get("posted_rows", 0)),
            accepted_rows=int(data.get("accepted_rows", 0)),
            quarantined_rows=int(data.get("quarantined_rows", 0)),
            malformed_rows=int(data.get("malformed_rows", 0)),
            oversize_rejected_rows=int(data.get("oversize_rejected_rows", 0)),
            batches_completed=int(data.get("batches_completed", 0)),
            updated_at_utc=str(data.get("updated_at_utc", "")),
        )

    def save(self, path: pathlib.Path) -> None:
        self.updated_at_utc = utc_now_iso()
        atomic_write_json(path, self.to_dict())


# --------------------------------------------------------------------------- HTTP Clients

class ClickHouseHttpClient:
    """Streaming stdlib ClickHouse HTTP client (`JSONEachRow`)."""

    def __init__(
        self,
        base_url: str,
        database: str,
        user: str = "",
        password: str = "",
        timeout: int = 120,
    ) -> None:
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise MigrationError(f"invalid ClickHouse URL: {base_url!r}")
        self.scheme = parsed.scheme
        self.host = parsed.hostname
        self.port = parsed.port
        self.base_path = parsed.path.rstrip("/") or "/"
        self.database = validate_sql_ident(database, "database")
        self.user = user
        self.password = password
        self.timeout = timeout

    def _connect(self) -> http.client.HTTPConnection:
        if self.scheme == "https":
            return http.client.HTTPSConnection(
                self.host, self.port, timeout=self.timeout, context=ssl.create_default_context()
            )
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "text/plain; charset=utf-8",
            "Accept": "application/x-ndjson",
        }
        if self.user:
            headers["X-ClickHouse-User"] = self.user
        if self.password:
            headers["X-ClickHouse-Key"] = self.password
        return headers

    def stream_json_each_row(self, sql: str) -> Iterator[dict[str, Any]]:
        """Execute a ClickHouse SQL query returning `JSONEachRow` and yield parsed dicts line by line."""
        query = urllib.parse.urlencode({"database": self.database})
        path = f"{self.base_path}?{query}"
        conn = self._connect()
        try:
            body = sql.encode("utf-8")
            headers = self._headers()
            headers["Content-Length"] = str(len(body))
            conn.request("POST", path, body=body, headers=headers)
            resp = conn.getresponse()
            if resp.status != 200:
                err_body = resp.read().decode("utf-8", errors="replace")[:500]
                raise MigrationError(f"ClickHouse query failed: HTTP {resp.status}: {err_body}")
            while True:
                raw_line = resp.readline()
                if not raw_line:
                    break
                text = raw_line.decode("utf-8").strip()
                if not text:
                    continue
                try:
                    obj = json.loads(text)
                except ValueError as exc:
                    raise MigrationError(f"malformed JSONEachRow from ClickHouse: {exc}") from exc
                if not isinstance(obj, dict):
                    raise MigrationError(f"expected JSON object row from ClickHouse, got {type(obj).__name__}")
                yield obj
        except (OSError, http.client.HTTPException) as exc:
            raise MigrationError(f"ClickHouse HTTP transport error: {exc}") from exc
        finally:
            conn.close()

    def query_count(self, table: str, where_clauses: list[str]) -> int:
        tbl = validate_sql_ident(table, "table")
        where_sql = f" WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
        sql = f"SELECT count() AS cnt FROM {self.database}.{tbl}{where_sql} FORMAT JSONEachRow"
        rows = list(self.stream_json_each_row(sql))
        if not rows or "cnt" not in rows[0]:
            raise MigrationError(f"unexpected count() response from ClickHouse: {rows!r}")
        return int(rows[0]["cnt"])

    def query_time_bounds(self, table: str, where_clauses: list[str]) -> tuple[str, str] | None:
        """Query `(min_ts, max_ts)` strings from ClickHouse for scoping live search reconciliation."""
        tbl = validate_sql_ident(table, "table")
        where_sql = f" WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
        sql = (
            f"SELECT min(timestamp) AS min_ts, max(timestamp) AS max_ts, count() AS cnt "
            f"FROM {self.database}.{tbl}{where_sql} FORMAT JSONEachRow"
        )
        rows = list(self.stream_json_each_row(sql))
        if not rows or int(rows[0].get("cnt", 0)) <= 0:
            return None
        min_raw = rows[0].get("min_ts")
        max_raw = rows[0].get("max_ts")
        if not min_raw or not max_raw:
            return None
        min_iso, _ = parse_timestamp_to_iso_and_ms(min_raw)
        _, max_ms = parse_timestamp_to_iso_and_ms(max_raw)
        # Pad end bound by 1s because `/api/search` time ranges use half-open `[start, end)`.
        end_dt = dt.datetime.fromtimestamp((max_ms + 1000) / 1000.0, tz=dt.timezone.utc)
        end_iso = end_dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{end_dt.microsecond // 1000:03d}Z"
        return min_iso, end_iso


@dataclass
class IngestBatchResult:
    accepted: int
    unknown_quarantined: int = 0
    malformed_events: int = 0
    oversize_rejected_events: int = 0


class NanostoreIngestClient:
    """Stdlib HTTP client posting NDJSON replay batches to `nanostore` `/ingest`."""

    def __init__(
        self,
        base_url: str,
        *,
        ingest_token: str = "",
        internal_control_token: str = "",
        tenant_id: str = "",
        timeout: int = 60,
        max_retries: int = 5,
        retry_base_secs: float = 0.25,
    ) -> None:
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise MigrationError(f"invalid nanostore URL: {base_url!r}")
        self.scheme = parsed.scheme
        self.host = parsed.hostname
        self.port = parsed.port
        path = parsed.path.rstrip("/")
        self.ingest_path = path if path.endswith("/ingest") else f"{path}/ingest"
        self.ingest_token = ingest_token
        self.internal_control_token = internal_control_token
        self.tenant_id = tenant_id
        self.timeout = timeout
        self.max_retries = max_retries
        self.retry_base_secs = retry_base_secs

    def _connect(self) -> http.client.HTTPConnection:
        if self.scheme == "https":
            return http.client.HTTPSConnection(
                self.host, self.port, timeout=self.timeout, context=ssl.create_default_context()
            )
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

    def post_ndjson_batch(self, events: list[dict[str, Any]], source_type_hint: str = "") -> IngestBatchResult:
        if not events:
            return IngestBatchResult(accepted=0)
        payload = ("\n".join(json.dumps(ev, separators=(",", ":")) for ev in events) + "\n").encode("utf-8")
        headers: dict[str, str] = {
            "Content-Type": "application/x-ndjson",
            "Content-Length": str(len(payload)),
            "X-Nano-Replay": "true",
        }
        if self.ingest_token:
            headers["X-Nano-Ingest-Token"] = self.ingest_token
        if self.internal_control_token:
            headers["X-Nano-Internal-Token"] = self.internal_control_token
        if self.tenant_id:
            headers["X-Tenant-Id"] = self.tenant_id
        if source_type_hint:
            headers["X-Source-Type"] = source_type_hint

        last_err = ""
        for attempt in range(self.max_retries + 1):
            conn = self._connect()
            try:
                conn.request("POST", self.ingest_path, body=payload, headers=headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                if resp.status in (200, 201, 202):
                    try:
                        parsed = json.loads(resp_body.decode("utf-8")) if resp_body else {}
                    except ValueError:
                        parsed = {}
                    accepted = int(parsed.get("accepted", len(events)))
                    return IngestBatchResult(
                        accepted=accepted,
                        unknown_quarantined=int(parsed.get("unknown_quarantined", 0)),
                        malformed_events=int(parsed.get("malformed_events", 0)),
                        oversize_rejected_events=int(parsed.get("oversize_rejected_events", 0)),
                    )

                snippet = resp_body.decode("utf-8", errors="replace")[:300]
                last_err = f"HTTP {resp.status}: {snippet}"
                if resp.status in TRANSIENT_HTTP_STATUSES and attempt < self.max_retries:
                    retry_after = resp.getheader("Retry-After")
                    delay = self.retry_base_secs * (2 ** attempt)
                    if retry_after:
                        try:
                            delay = max(delay, min(float(retry_after), 30.0))
                        except ValueError:
                            pass
                    time.sleep(delay)
                    continue
                raise MigrationError(f"nanostore ingest rejected batch: {last_err}")
            except (OSError, http.client.HTTPException) as exc:
                last_err = str(exc)
                if attempt < self.max_retries:
                    time.sleep(self.retry_base_secs * (2 ** attempt))
                    continue
                raise MigrationError(f"nanostore ingest transport failed: {last_err}") from exc
            finally:
                conn.close()
        raise MigrationError(f"nanostore ingest failed after retries: {last_err}")


def build_nanostore_reconcile_query(database: str, table: str) -> str:
    """Build a strictly source-scoped, distinct-dedup-key nPL count query for live reconciliation."""
    db = validate_sql_ident(database, "database")
    tbl = validate_sql_ident(table, "table")
    if tbl == "logs":
        scope = (
            f'(unmapped._nano_replay_source="{db}.{tbl}" '
            f'OR unmapped._nano_dedup_key="ch:{db}:{tbl}:*")'
        )
    else:
        scope = f'unmapped._nano_replay_source="{db}.{tbl}"'
    return f"{scope} | stats dc(unmapped._nano_dedup_key) as count"


class NanostoreSearchClient:
    """Stdlib HTTP client querying `nanosiem-search` `/api/search` for live reconciliation."""

    def __init__(
        self,
        base_url: str,
        *,
        search_api_key: str = "",
        internal_control_token: str = "",
        tenant_id: str = "",
        timeout: int = 60,
        max_retries: int = 3,
        retry_base_secs: float = 0.25,
    ) -> None:
        normalized = base_url.strip().rstrip("/")
        if normalized.endswith("/health"):
            normalized = normalized[: -len("/health")].rstrip("/")
        parsed = urllib.parse.urlsplit(normalized)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise MigrationError(f"invalid nanostore search URL: {base_url!r}")
        self.scheme = parsed.scheme
        self.host = parsed.hostname
        self.port = parsed.port
        path = parsed.path.rstrip("/")
        self.search_path = path if path.endswith("/api/search") else f"{path}/api/search"
        self.search_api_key = search_api_key
        self.internal_control_token = internal_control_token
        self.tenant_id = tenant_id
        self.timeout = timeout
        self.max_retries = max_retries
        self.retry_base_secs = retry_base_secs

    def _connect(self) -> http.client.HTTPConnection:
        if self.scheme == "https":
            return http.client.HTTPSConnection(
                self.host, self.port, timeout=self.timeout, context=ssl.create_default_context()
            )
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

    @staticmethod
    def _extract_count_from_response(parsed: Any) -> int:
        if not isinstance(parsed, dict):
            raise MigrationError(f"unexpected nanostore search response type: {type(parsed).__name__}")
        rows = parsed.get("results")
        if rows is None:
            rows = parsed.get("rows")
        if not isinstance(rows, list):
            if "total" in parsed:
                return int(parsed["total"])
            return 0
        total = 0
        for row in rows:
            if not isinstance(row, dict):
                continue
            val = None
            for key in ("count", "cnt", "rows", "nanostore_rows", "dc(unmapped._nano_dedup_key)"):
                if key in row and row[key] is not None:
                    val = row[key]
                    break
            if val is None:
                for key, candidate in row.items():
                    if str(key).startswith("dc(") and candidate is not None:
                        val = candidate
                        break
            if val is not None:
                try:
                    total += int(round(float(val)))
                except (TypeError, ValueError) as exc:
                    raise MigrationError(f"invalid numeric count in nanostore search row: {row!r}") from exc
        return total

    def query_migrated_count(
        self,
        *,
        database: str,
        table: str,
        start_iso: str,
        end_iso: str,
    ) -> int:
        query = build_nanostore_reconcile_query(database, table)
        body_obj = {
            "query": query,
            "time_range": {
                "start": start_iso,
                "end": end_iso,
            },
            "limit": 1000,
            "skip_histogram": True,
            "skip_field_stats": True,
            "use_cache": False,
        }
        payload = json.dumps(body_obj, separators=(",", ":")).encode("utf-8")
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Content-Length": str(len(payload)),
        }
        if self.tenant_id:
            headers["X-Tenant-Id"] = self.tenant_id
        if self.search_api_key:
            headers["X-API-Key"] = self.search_api_key
        if self.internal_control_token:
            headers["X-Nano-Internal-Token"] = self.internal_control_token

        last_err = ""
        for attempt in range(self.max_retries + 1):
            conn = self._connect()
            try:
                conn.request("POST", self.search_path, body=payload, headers=headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                if 200 <= resp.status < 300:
                    try:
                        parsed = json.loads(resp_body.decode("utf-8")) if resp_body else {}
                    except ValueError as exc:
                        raise MigrationError(f"invalid JSON from nanostore search reconciliation: {exc}") from exc
                    return self._extract_count_from_response(parsed)
                snippet = resp_body.decode("utf-8", errors="replace")[:300]
                last_err = f"HTTP {resp.status}: {snippet}"
                if resp.status in TRANSIENT_HTTP_STATUSES and attempt < self.max_retries:
                    time.sleep(self.retry_base_secs * (2 ** attempt))
                    continue
                raise MigrationError(f"nanostore search reconciliation query failed: {last_err}")
            except (OSError, http.client.HTTPException) as exc:
                last_err = str(exc)
                if attempt < self.max_retries:
                    time.sleep(self.retry_base_secs * (2 ** attempt))
                    continue
                raise MigrationError(f"nanostore search reconciliation transport failed: {last_err}") from exc
            finally:
                conn.close()
        raise MigrationError(f"nanostore search reconciliation failed after retries: {last_err}")


# --------------------------------------------------------------------------- Row Mapping

def _is_empty_json_value(val: Any) -> bool:
    if val is None:
        return True
    if isinstance(val, bool):
        return False
    if isinstance(val, str):
        return val == ""
    if type(val) is int:
        return val == 0
    if isinstance(val, (list, dict)):
        return len(val) == 0
    return False


def _value_as_non_empty_str(val: Any) -> str:
    if isinstance(val, str):
        return val.strip()
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return str(val)
    return ""


def _value_as_positive_int(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val if val > 0 else None
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        try:
            n = int(s)
            return n if n > 0 else None
        except ValueError:
            return None
    return None


def _parse_json_object_field(val: Any) -> dict[str, Any]:
    if isinstance(val, dict):
        return dict(val)
    if isinstance(val, str) and val.strip():
        try:
            parsed = json.loads(val)
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            return {}
    return {}


def _map_legacy_severity_id(raw: str) -> int:
    s = raw.strip().lower()
    if not s:
        return 0
    # Map only unambiguous textual severity names; never interpret bare numeric strings
    # so legacy syslog priorities (0=emerg .. 7=debug) are never inverted onto OCSF scale.
    if s in ("informational", "info", "debug", "trace", "notice"):
        return 1
    if s == "low":
        return 2
    if s in ("medium", "med", "warn", "warning"):
        return 3
    if s in ("high", "err", "error"):
        return 4
    if s in ("critical", "crit"):
        return 5
    if s in ("fatal", "emergency", "emerg", "alert"):
        return 6
    return 0


def _map_legacy_action_to_ocsf(raw: str) -> tuple[int, int, str, str] | None:
    s = raw.strip().lower()
    if s in ("allow", "allowed", "permit", "permitted", "accept", "accepted", "pass", "passed"):
        return (1, 1, "Allowed", "Allowed")
    if s in ("block", "blocked", "deny", "denied", "drop", "dropped", "reject", "rejected", "quarantine", "quarantined"):
        return (2, 2, "Denied", "Blocked")
    return None


def _fnv1a_64(data: bytes) -> int:
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x0100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def build_dedup_key(database: str, table: str, row_id: str, fallback_seed: str) -> str:
    trimmed = row_id.strip()
    if trimmed:
        return f"ch:{database}:{table}:{trimmed}"
    digest = _fnv1a_64(fallback_seed.encode("utf-8"))
    return f"ch:{database}:{table}:fnv1a64:{digest:016x}"


def _default_parity_wait_secs() -> float:
    raw = os.environ.get("NANO_MIGRATION_PARITY_FLUSH_WAIT_SECS", "").strip()
    if not raw:
        return DEFAULT_PARITY_WAIT_SECS
    try:
        val = float(raw)
    except ValueError:
        return DEFAULT_PARITY_WAIT_SECS
    if not math.isfinite(val) or val < 0:
        return DEFAULT_PARITY_WAIT_SECS
    return min(val, MAX_PARITY_WAIT_SECS)


# `source_type` names nano-spool trusts as platform records, without the `_ocsf` ending.
# drainer.rs has the same list; test_platform_source_types_match_the_drainer compares the two.
PLATFORM_SOURCE_TYPES = frozenset(
    {
        "audit",
        "findings",
        "signals",
        "detection_finding",
        "synthetics",
        "detection_findings",
        "nanosiem_detection",
    }
)
# The two that nano itself writes to ClickHouse; its landing views rewrite them for log senders.
PLATFORM_WRITTEN_SOURCE_TYPES = frozenset({"audit", "findings"})
SPOOF_MARKER = "reserved_spoof"
CLASS_DETECTION_FINDING = 2004


def guard_migrated_source_type(column_value: Any, mapped: str) -> tuple[str, bool, str | None]:
    """Return (source_type, is_platform_record, claimed_name). Matches drainer.rs."""
    if mapped.strip().lower().removesuffix("_ocsf") not in PLATFORM_SOURCE_TYPES:
        return mapped, False, None
    if column_value == mapped and mapped in PLATFORM_WRITTEN_SOURCE_TYPES:
        return mapped, True, None
    return SPOOF_MARKER, False, mapped


def _without_nano_keys(obj: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in obj.items() if not str(k).startswith("_nano_")}


def transform_ocsf_row(
    row: dict[str, Any],
    *,
    database: str,
    table: str,
    source_type_map: dict[str, str],
) -> tuple[dict[str, Any], str]:
    """Convert one ClickHouse `ocsf_logs` JSONEachRow dict into a replay-safe OCSF JSON event."""
    raw_event = row.get("event")
    if isinstance(raw_event, str) and raw_event.strip():
        try:
            event_obj = json.loads(raw_event)
        except ValueError:
            event_obj = {}
    elif isinstance(raw_event, dict):
        event_obj = json.loads(json.dumps(raw_event))
    else:
        event_obj = {}

    if not isinstance(event_obj, dict):
        event_obj = {}

    # Merge promoted OCSF columns (dotted paths become nested objects)
    for col, val in row.items():
        if col in OCSF_META_COLUMNS or val is None:
            continue
        if isinstance(val, str) and val == "":
            continue
        if isinstance(val, list) and not val:
            continue
        if "." in col:
            set_nested_dotted(event_obj, col, val)
        elif col not in event_obj or event_obj[col] in (None, "", 0, []):
            event_obj[col] = val

    # Preserve original event timestamp
    iso_ts, epoch_ms = parse_timestamp_to_iso_and_ms(row.get("timestamp"))
    event_obj["time"] = epoch_ms
    event_obj["time_dt"] = iso_ts
    event_obj["timestamp"] = iso_ts

    # Clean Base-Event class_uid=0 fallback if an unparsed row lacked OCSF class_uid
    # (matches drainer.rs so rows hit nanostore's `is_direct_ocsf_json` fast path).
    if "class_uid" not in event_obj or event_obj.get("class_uid") is None or event_obj.get("class_uid") == "":
        event_obj["class_uid"] = 0
        event_obj.setdefault("category_uid", 0)
        event_obj.setdefault("activity_id", 0)
        event_obj.setdefault("type_uid", 0)

    # Preserve / normalize source_type
    raw_st = str(row.get("source_type") or "").strip()
    if not raw_st and isinstance(event_obj.get("metadata"), dict):
        raw_st = str(event_obj["metadata"].get("log_source") or "").strip()
    mapped_st = source_type_map.get(raw_st.lower(), raw_st or "unknown")
    mapped_st, platform_record, claimed_st = guard_migrated_source_type(row.get("source_type"), mapped_st)
    event_obj["source_type"] = mapped_st
    downgraded_finding = False
    if not platform_record:
        # `_nano_*` keys are engine annotations; from a log sender they are only claims.
        event_obj = _without_nano_keys(event_obj)
        if (
            mapped_st.lower() in ("unknown", SPOOF_MARKER)
            and str(event_obj.get("class_uid")).strip() in ("2004", "2004.0")
        ):
            downgraded_finding = True
            event_obj.update(
                class_uid=0,
                class_name="Base Event",
                category_uid=0,
                category_name="Uncategorized",
                type_uid=0,
            )

    metadata = event_obj.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    elif not platform_record:
        metadata = _without_nano_keys(metadata)
    event_obj["metadata"] = metadata
    # Default missing/empty `metadata.version` to `"1.10.0"` so already-OCSF rows
    # hit nanostore's direct-OCSF fast path (`is_direct_ocsf_json`).
    if not _value_as_non_empty_str(metadata.get("version")):
        metadata["version"] = "1.10.0"
    metadata["log_source"] = mapped_st
    row_id = str(row.get("id") or "").strip()
    if row_id and not metadata.get("original_event_uid"):
        metadata["original_event_uid"] = row_id

    # Preserve unmapped JSON + stamp deterministic replay dedup key
    unmapped_obj = _parse_json_object_field(row.get("unmapped"))
    if isinstance(event_obj.get("unmapped"), dict):
        merged = dict(event_obj["unmapped"])
        merged.update(unmapped_obj)
        unmapped_obj = merged
    if not platform_record:
        unmapped_obj = _without_nano_keys(unmapped_obj)
    if claimed_st is not None:
        unmapped_obj["claimed_source_type"] = claimed_st
    if downgraded_finding:
        unmapped_obj["_downgraded_class_uid"] = CLASS_DETECTION_FINDING
    fallback_seed = f"{iso_ts}|{mapped_st}|{json.dumps(row, separators=(',', ':'), sort_keys=True)}"
    unmapped_obj["_nano_dedup_key"] = build_dedup_key(database, table, row_id, fallback_seed)
    unmapped_obj["_nano_replay"] = True
    unmapped_obj["_nano_replay_source"] = f"{database}.{table}"
    event_obj["unmapped"] = unmapped_obj

    return event_obj, mapped_st


def transform_legacy_log_row(
    row: dict[str, Any],
    *,
    database: str,
    table: str,
    source_type_map: dict[str, str],
) -> tuple[dict[str, Any], str]:
    """Convert one legacy ClickHouse `logs` UDM row into canonical direct-OCSF 1.10.0 JSON.

    Intentional architectural trade-off matching `drainer.rs`: emitting a direct-OCSF Base Event
    (`class_uid: 0`, `metadata.version: "1.10.0"`, `metadata.log_source`) guarantees 100% of
    legacy ClickHouse `logs` rows migrate with zero `unknown_quarantined` rejections while
    preserving `message` and `metadata.log_source` for optional post-migration back-parsing.
    Standard UDM columns map into their canonical OCSF 1.10.0 slots (`src_endpoint`, `dst_endpoint`,
    `device`, `connection_info`, `traffic`, `actor.user`, `user`, `process`, `file`, `http_request`,
    `http_response`, `query`, `action_id`/`disposition_id`), and remaining non-mapped columns are
    retained in `unmapped` capped at 14 KiB so `_nano_dedup_key`/`_nano_replay_source` are never
    truncated.
    """
    iso_ts, epoch_ms = parse_timestamp_to_iso_and_ms(row.get("timestamp"))
    raw_st = str(row.get("source_type") or "unknown").strip()
    mapped_st = source_type_map.get(raw_st.lower(), raw_st or "unknown")
    mapped_st, _platform_record, claimed_st = guard_migrated_source_type(row.get("source_type"), mapped_st)
    row_id = str(row.get("id") or "").strip()

    message = row.get("message")
    if not isinstance(message, str) or not message.strip():
        structured = {
            k: v
            for k, v in row.items()
            if k not in LEGACY_INTERNAL_COLUMNS and not _is_empty_json_value(v)
        }
        message = json.dumps(structured, separators=(",", ":"), sort_keys=True)

    mapped_cols: set[str] = set()

    severity_str = _value_as_non_empty_str(row.get("severity"))
    event_obj: dict[str, Any] = {
        "class_uid": 0,
        "category_uid": 0,
        "activity_id": 0,
        "type_uid": 0,
        "severity_id": _map_legacy_severity_id(severity_str),
        "time": epoch_ms,
        "time_dt": iso_ts,
        "timestamp": iso_ts,
        "source_type": mapped_st,
        "message": message,
    }
    if severity_str:
        event_obj["severity"] = severity_str
        mapped_cols.add("severity")

    # OCSF semantics: UDM `action` (allow/deny/block) maps to `action_id`/`disposition_id`,
    # NEVER to `activity_name`. Non-allow/block values remain in `unmapped.action`.
    action_raw = _value_as_non_empty_str(row.get("action"))
    if action_raw:
        mapped_action = _map_legacy_action_to_ocsf(action_raw)
        if mapped_action is not None:
            action_id, disposition_id, action_label, disp_label = mapped_action
            event_obj["action_id"] = action_id
            event_obj["action"] = action_label
            event_obj["disposition_id"] = disposition_id
            event_obj["disposition"] = disp_label
            mapped_cols.add("action")

    for status_col in ("status", "auth_result", "result"):
        if status_val := _value_as_non_empty_str(row.get(status_col)):
            event_obj["status"] = status_val
            mapped_cols.add(status_col)
            break

    metadata: dict[str, Any] = {
        "version": "1.10.0",
        "log_source": mapped_st,
    }
    if row_id:
        metadata["uid"] = row_id
        metadata["original_event_uid"] = row_id
    event_obj["metadata"] = metadata

    # Map legacy ClickHouse `logs` UDM columns into standard OCSF 1.10.0 objects.
    src_ep: dict[str, Any] = {}
    if v := _value_as_non_empty_str(row.get("src_ip")):
        src_ep["ip"] = v
        mapped_cols.add("src_ip")
    if v := _value_as_non_empty_str(row.get("src_host")):
        src_ep["hostname"] = v
        mapped_cols.add("src_host")
    if (p := _value_as_positive_int(row.get("src_port"))) is not None:
        src_ep["port"] = p
        mapped_cols.add("src_port")
    if v := _value_as_non_empty_str(row.get("src_mac")):
        src_ep["mac"] = v
        mapped_cols.add("src_mac")
    if src_ep:
        event_obj["src_endpoint"] = src_ep

    dst_ep: dict[str, Any] = {}
    for col in ("dest_ip", "dst_ip"):
        if v := _value_as_non_empty_str(row.get(col)):
            dst_ep["ip"] = v
            mapped_cols.add(col)
            break
    for col in ("dest_host", "dst_host"):
        if v := _value_as_non_empty_str(row.get(col)):
            dst_ep["hostname"] = v
            mapped_cols.add(col)
            break
    for col in ("dest_port", "dst_port"):
        if (p := _value_as_positive_int(row.get(col))) is not None:
            dst_ep["port"] = p
            mapped_cols.add(col)
            break
    for col in ("dest_mac", "dst_mac"):
        if v := _value_as_non_empty_str(row.get(col)):
            dst_ep["mac"] = v
            mapped_cols.add(col)
            break
    if dst_ep:
        event_obj["dst_endpoint"] = dst_ep

    device: dict[str, Any] = {}
    for col in ("dvc", "host"):
        if v := _value_as_non_empty_str(row.get(col)):
            device["hostname"] = v
            mapped_cols.add(col)
            break
    if v := _value_as_non_empty_str(row.get("dvc_ip")):
        device["ip"] = v
        mapped_cols.add("dvc_ip")
    if v := _value_as_non_empty_str(row.get("dvc_mac")):
        device["mac"] = v
        mapped_cols.add("dvc_mac")
    if device:
        event_obj["device"] = device

    conn_info: dict[str, Any] = {}
    if v := _value_as_non_empty_str(row.get("protocol")):
        conn_info["protocol_name"] = v
        mapped_cols.add("protocol")
    if v := _value_as_non_empty_str(row.get("direction")):
        conn_info["direction"] = v
        mapped_cols.add("direction")
    if conn_info:
        event_obj["connection_info"] = conn_info

    traffic: dict[str, Any] = {}
    for col in ("bytes_in", "bytes_out", "packets_in", "packets_out"):
        if (n := _value_as_positive_int(row.get(col))) is not None:
            traffic[col] = n
            mapped_cols.add(col)
    if traffic:
        event_obj["traffic"] = traffic

    # Preserve actor (`src_user` -> `actor.user.name`) separately from target/subject account
    # (`user_name` / `user` / `dest_user` -> `user.name`).
    if v := _value_as_non_empty_str(row.get("src_user")):
        event_obj["actor"] = {"user": {"name": v}}
        mapped_cols.add("src_user")

    user: dict[str, Any] = {}
    for col in ("user_name", "user", "dest_user"):
        if v := _value_as_non_empty_str(row.get(col)):
            user["name"] = v
            mapped_cols.add(col)
            break
    if v := _value_as_non_empty_str(row.get("user_id")):
        user["uid"] = v
        mapped_cols.add("user_id")
    if v := _value_as_non_empty_str(row.get("user_domain")):
        user["domain"] = v
        mapped_cols.add("user_domain")
    if v := _value_as_non_empty_str(row.get("user_type")):
        user["type"] = v
        mapped_cols.add("user_type")
    if user:
        event_obj["user"] = user

    process: dict[str, Any] = {}
    if v := _value_as_non_empty_str(row.get("process_name")):
        process["name"] = v
        mapped_cols.add("process_name")
    if (n := _value_as_positive_int(row.get("process_id"))) is not None:
        process["pid"] = n
        mapped_cols.add("process_id")
    if v := _value_as_non_empty_str(row.get("command_line")):
        process["cmd_line"] = v
        mapped_cols.add("command_line")
    if v := _value_as_non_empty_str(row.get("process_path")):
        set_nested_dotted(process, "file.path", v)
        mapped_cols.add("process_path")
    if (n := _value_as_positive_int(row.get("parent_process_id"))) is not None:
        set_nested_dotted(process, "parent_process.pid", n)
        mapped_cols.add("parent_process_id")
    if v := _value_as_non_empty_str(row.get("parent_command_line")):
        set_nested_dotted(process, "parent_process.cmd_line", v)
        mapped_cols.add("parent_command_line")
    if v := _value_as_non_empty_str(row.get("parent_process_path")):
        set_nested_dotted(process, "parent_process.file.path", v)
        mapped_cols.add("parent_process_path")
    if process:
        event_obj["process"] = process

    file_obj: dict[str, Any] = {}
    if v := _value_as_non_empty_str(row.get("file_path")):
        file_obj["path"] = v
        mapped_cols.add("file_path")
    if v := _value_as_non_empty_str(row.get("file_name")):
        file_obj["name"] = v
        mapped_cols.add("file_name")
    if (n := _value_as_positive_int(row.get("file_size"))) is not None:
        file_obj["size"] = n
        mapped_cols.add("file_size")
    if file_obj:
        event_obj["file"] = file_obj

    http_req: dict[str, Any] = {}
    if v := _value_as_non_empty_str(row.get("http_method")):
        http_req["http_method"] = v
        mapped_cols.add("http_method")
    for col in ("http_user_agent", "user_agent"):
        if v := _value_as_non_empty_str(row.get(col)):
            http_req["user_agent"] = v
            mapped_cols.add(col)
            break
    if v := _value_as_non_empty_str(row.get("http_referrer")):
        http_req["referrer"] = v
        mapped_cols.add("http_referrer")
    if v := _value_as_non_empty_str(row.get("url")):
        set_nested_dotted(http_req, "url.url_string", v)
        mapped_cols.add("url")
    if v := _value_as_non_empty_str(row.get("url_domain")):
        set_nested_dotted(http_req, "url.hostname", v)
        mapped_cols.add("url_domain")
    if v := _value_as_non_empty_str(row.get("uri_path")):
        set_nested_dotted(http_req, "url.path", v)
        mapped_cols.add("uri_path")
    if http_req:
        event_obj["http_request"] = http_req

    if (code := _value_as_positive_int(row.get("http_status_code"))) is not None:
        event_obj["http_response"] = {"code": code}
        mapped_cols.add("http_status_code")

    dns_query: dict[str, Any] = {}
    if v := _value_as_non_empty_str(row.get("query")):
        dns_query["hostname"] = v
        mapped_cols.add("query")
    if v := _value_as_non_empty_str(row.get("query_type")):
        dns_query["type"] = v
        mapped_cols.add("query_type")
    if dns_query:
        event_obj["query"] = dns_query

    # Stamp reserved replay keys FIRST so the 14 KiB cap never drops or truncates them.
    fallback_seed = f"{iso_ts}|{mapped_st}|{message}"
    unmapped: dict[str, Any] = {
        "_nano_dedup_key": build_dedup_key(database, table, row_id, fallback_seed),
        "_nano_replay": True,
        "_nano_replay_source": f"{database}.{table}",
    }

    if claimed_st is not None:
        unmapped["claimed_source_type"] = claimed_st

    candidates: dict[str, Any] = {}
    for k, v in _parse_json_object_field(row.get("unmapped")).items():
        if not str(k).startswith("_nano_") and not _is_empty_json_value(v):
            candidates[str(k)] = v
    for k, v in _parse_json_object_field(row.get("ext")).items():
        if not str(k).startswith("_nano_") and not _is_empty_json_value(v) and str(k) not in candidates:
            candidates[str(k)] = v
    for k, v in row.items():
        if (
            k in LEGACY_INTERNAL_COLUMNS
            or k in mapped_cols
            or k in ("unmapped", "ext")
            or str(k).startswith("_nano_")
            or _is_empty_json_value(v)
        ):
            continue
        if k not in candidates:
            candidates[k] = v

    # Reserve 32 bytes for `,"_nano_unmapped_truncated":true` so even truncated unmapped
    # stays strictly <= LEGACY_UNMAPPED_MAX_BYTES (14 KiB) in both UTF-8 and ASCII JSON.
    max_body_bytes = LEGACY_UNMAPPED_MAX_BYTES - 32
    current_bytes = len(json.dumps(unmapped, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    truncated = False
    for k in sorted(candidates.keys()):
        if k in unmapped:
            continue
        v = candidates[k]
        key_bytes = len(json.dumps(k, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
        val_bytes = len(json.dumps(v, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
        entry_bytes = 1 + key_bytes + 1 + val_bytes
        if current_bytes + entry_bytes > max_body_bytes:
            truncated = True
            continue
        unmapped[k] = v
        current_bytes += entry_bytes
    if truncated:
        unmapped["_nano_unmapped_truncated"] = True

    event_obj["unmapped"] = unmapped
    return event_obj, mapped_st


# --------------------------------------------------------------------------- Migration Driver

@dataclass
class MigrationConfig:
    ch_url: str
    nanostore_url: str
    database: str = "nanosiem"
    table: str = "ocsf_logs"
    ch_user: str = ""
    ch_password: str = ""
    ingest_token: str = ""
    internal_control_token: str = ""
    search_url: str = ""
    search_api_key: str = ""
    tenant_id: str = ""
    from_time: str = ""
    to_time: str = ""
    chunk_size: int = 5000
    batch_size: int = 1000
    checkpoint_path: pathlib.Path | None = None
    dry_run: bool = False
    max_eps: float = 0.0
    reconcile: bool = True
    source_type_map: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_LEGACY_SOURCE_TYPE_MAP))
    max_retries: int = 5
    retry_base_secs: float = 0.25
    parity_wait_secs: float = DEFAULT_PARITY_WAIT_SECS
    parity_poll_interval_secs: float = DEFAULT_PARITY_POLL_INTERVAL_SECS


def _build_time_where_clauses(from_time: str, to_time: str) -> list[str]:
    clauses: list[str] = []
    if from_time:
        clauses.append(f"timestamp >= parseDateTime64BestEffort({sql_quote_str(from_time)}, 9, 'UTC')")
    if to_time:
        clauses.append(f"timestamp <= parseDateTime64BestEffort({sql_quote_str(to_time)}, 9, 'UTC')")
    return clauses


def _build_chunk_sql(
    database: str,
    table: str,
    base_where: list[str],
    cursor_ts: str,
    cursor_id: str,
    chunk_size: int,
) -> str:
    clauses = list(base_where)
    if cursor_ts:
        ts_lit = sql_quote_str(cursor_ts)
        raw_id = (cursor_id or "").strip() or "00000000-0000-0000-0000-000000000000"
        id_lit = sql_quote_str(raw_id)
        # Native ClickHouse binary UUID comparison (`id > toUUID(...)`) matches
        # `ORDER BY timestamp ASC, id ASC` without ASCII-vs-UUID tie ordering drift.
        clauses.append(
            f"(timestamp > parseDateTime64BestEffort({ts_lit}, 9, 'UTC') OR "
            f"(timestamp = parseDateTime64BestEffort({ts_lit}, 9, 'UTC') AND id > toUUID({id_lit})))"
        )
    where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
    return (
        f"SELECT * FROM {database}.{table}{where_sql} "
        f"ORDER BY timestamp ASC, id ASC LIMIT {int(chunk_size)} FORMAT JSONEachRow"
    )


def run_migration(cfg: MigrationConfig) -> dict[str, Any]:
    """Stream ClickHouse chunks to nanostore with atomic per-batch checkpointing and reconciliation."""
    database = validate_sql_ident(cfg.database, "database")
    table = validate_sql_ident(cfg.table, "table")
    if cfg.chunk_size <= 0:
        raise MigrationError("--chunk-size must be positive")
    if cfg.batch_size <= 0:
        raise MigrationError("--batch-size must be positive")
    if not math.isfinite(cfg.parity_wait_secs) or cfg.parity_wait_secs < 0:
        raise MigrationError("--reconcile-timeout-secs / --parity-wait-secs must be a non-negative finite number")

    ch = ClickHouseHttpClient(
        cfg.ch_url,
        database=database,
        user=cfg.ch_user,
        password=cfg.ch_password,
    )
    ns = NanostoreIngestClient(
        cfg.nanostore_url,
        ingest_token=cfg.ingest_token,
        internal_control_token=cfg.internal_control_token,
        tenant_id=cfg.tenant_id,
        max_retries=cfg.max_retries,
        retry_base_secs=cfg.retry_base_secs,
    )
    limiter = TokenBucketLimiter(cfg.max_eps, burst=cfg.batch_size)

    if cfg.checkpoint_path is not None and not cfg.dry_run:
        state = CheckpointState.load(
            cfg.checkpoint_path,
            database=database,
            table=table,
            from_time=cfg.from_time,
            to_time=cfg.to_time,
        )
    else:
        state = CheckpointState(
            database=database,
            table=table,
            from_time=cfg.from_time,
            to_time=cfg.to_time,
        )

    resumed_from_rows = state.exported_rows
    base_where = _build_time_where_clauses(cfg.from_time, cfg.to_time)
    started = time.monotonic()

    def flush_batch(
        events: list[dict[str, Any]],
        source_types: set[str],
        last_ts: str,
        last_id: str,
    ) -> None:
        if not events:
            return
        limiter.acquire(len(events))
        if cfg.dry_run:
            state.exported_rows += len(events)
            state.batches_completed += 1
            state.cursor_timestamp = last_ts
            state.cursor_id = last_id
            return

        hint = next(iter(source_types)) if len(source_types) == 1 else ""
        res = ns.post_ndjson_batch(events, source_type_hint=hint)
        state.exported_rows += len(events)
        state.posted_rows += len(events)
        state.accepted_rows += res.accepted
        state.quarantined_rows += res.unknown_quarantined
        state.malformed_rows += res.malformed_events
        state.oversize_rejected_rows += res.oversize_rejected_events
        state.batches_completed += 1
        state.cursor_timestamp = last_ts
        state.cursor_id = last_id
        if cfg.checkpoint_path is not None:
            state.save(cfg.checkpoint_path)

    is_legacy = table == "logs"
    unmapped_truncated_rows = 0

    while True:
        sql = _build_chunk_sql(
            database,
            table,
            base_where,
            state.cursor_timestamp,
            state.cursor_id,
            cfg.chunk_size,
        )
        chunk_rows = 0
        pending_events: list[dict[str, Any]] = []
        pending_sts: set[str] = set()
        batch_last_ts = state.cursor_timestamp
        batch_last_id = state.cursor_id

        for row in ch.stream_json_each_row(sql):
            chunk_rows += 1
            raw_ts = str(row.get("timestamp", ""))
            raw_id = str(row.get("id", ""))
            if is_legacy:
                ev, mapped_st = transform_legacy_log_row(
                    row, database=database, table=table, source_type_map=cfg.source_type_map
                )
            else:
                ev, mapped_st = transform_ocsf_row(
                    row, database=database, table=table, source_type_map=cfg.source_type_map
                )
            if isinstance(ev.get("unmapped"), dict) and ev["unmapped"].get("_nano_unmapped_truncated"):
                unmapped_truncated_rows += 1
            pending_events.append(ev)
            pending_sts.add(mapped_st)
            batch_last_ts = raw_ts
            batch_last_id = raw_id

            if len(pending_events) >= cfg.batch_size:
                flush_batch(pending_events, pending_sts, batch_last_ts, batch_last_id)
                pending_events = []
                pending_sts = set()

        if pending_events:
            flush_batch(pending_events, pending_sts, batch_last_ts, batch_last_id)

        if chunk_rows < cfg.chunk_size:
            break

    elapsed_secs = max(0.0001, time.monotonic() - started)

    reconciliation: dict[str, Any] = {"checked": False, "ok": True}
    if cfg.reconcile:
        source_count = ch.query_count(table, base_where)
        mismatches: list[str] = []
        live_nanostore_count: int | None = None
        live_search_verified = False
        reconcile_warning: str | None = None

        if state.exported_rows != source_count:
            mismatches.append(
                f"exported_rows ({state.exported_rows}) != ClickHouse source_count ({source_count})"
            )
        if not cfg.dry_run:
            if state.accepted_rows != source_count:
                mismatches.append(
                    f"accepted_rows ({state.accepted_rows}) != ClickHouse source_count ({source_count})"
                )
            if state.malformed_rows > 0:
                mismatches.append(f"malformed_rows={state.malformed_rows} (> 0)")
            if state.oversize_rejected_rows > 0:
                mismatches.append(f"oversize_rejected_rows={state.oversize_rejected_rows} (> 0)")

            if cfg.search_url:
                search_client = NanostoreSearchClient(
                    cfg.search_url,
                    search_api_key=cfg.search_api_key,
                    internal_control_token=cfg.internal_control_token,
                    tenant_id=cfg.tenant_id,
                    max_retries=cfg.max_retries,
                    retry_base_secs=cfg.retry_base_secs,
                )
                if cfg.from_time and cfg.to_time:
                    start_iso, _ = parse_timestamp_to_iso_and_ms(cfg.from_time)
                    _, to_ms = parse_timestamp_to_iso_and_ms(cfg.to_time)
                    end_dt = dt.datetime.fromtimestamp((to_ms + 1000) / 1000.0, tz=dt.timezone.utc)
                    end_iso = end_dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{end_dt.microsecond // 1000:03d}Z"
                else:
                    bounds = ch.query_time_bounds(table, base_where)
                    if bounds is not None:
                        start_iso, end_iso = bounds
                    else:
                        now_iso = utc_now_iso()
                        start_iso = cfg.from_time or "1970-01-01T00:00:00.000Z"
                        end_iso = cfg.to_time or now_iso
                live_nanostore_count = search_client.query_migrated_count(
                    database=database,
                    table=table,
                    start_iso=start_iso,
                    end_iso=end_iso,
                )
                # Poll bounded flush-convergence window when indexed count lags ClickHouse
                # (nano-spool may hold newly replayed rows in memtable up to NANO_OCSF_FLUSH_SECS).
                if live_nanostore_count < source_count and cfg.parity_wait_secs > 0:
                    deadline = time.monotonic() + min(cfg.parity_wait_secs, MAX_PARITY_WAIT_SECS)
                    poll_interval = max(0.01, cfg.parity_poll_interval_secs)
                    while live_nanostore_count < source_count:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        time.sleep(min(poll_interval, remaining))
                        try:
                            live_nanostore_count = search_client.query_migrated_count(
                                database=database,
                                table=table,
                                start_iso=start_iso,
                                end_iso=end_iso,
                            )
                        except MigrationError as exc:
                            print(
                                f"WARNING: transient search error during flush-convergence poll: {exc}",
                                file=sys.stderr,
                            )
                live_search_verified = True
                if live_nanostore_count != source_count:
                    mismatches.append(
                        f"live nanostore indexed_count ({live_nanostore_count}) != "
                        f"ClickHouse source_count ({source_count})"
                    )
            else:
                reconcile_warning = (
                    "live nanostore search verification skipped (--search-url not configured); "
                    "pass --search-url to compare live indexed nanostore counts against ClickHouse"
                )

        reconciliation = {
            "checked": True,
            "ok": len(mismatches) == 0,
            "source_count": source_count,
            "exported_rows": state.exported_rows,
            "accepted_rows": state.accepted_rows,
            "live_search_verified": live_search_verified,
            "nanostore_indexed_count": live_nanostore_count,
            "mismatches": mismatches,
        }
        if reconcile_warning:
            reconciliation["warning"] = reconcile_warning
        if mismatches:
            raise ReconciliationError(
                "post-migration reconciliation failed: " + "; ".join(mismatches)
            )

    return {
        "status": "ok",
        "dry_run": cfg.dry_run,
        "database": database,
        "table": table,
        "resumed_from_rows": resumed_from_rows,
        "exported_rows": state.exported_rows,
        "posted_rows": state.posted_rows,
        "accepted_rows": state.accepted_rows,
        "quarantined_rows": state.quarantined_rows,
        "malformed_rows": state.malformed_rows,
        "oversize_rejected_rows": state.oversize_rejected_rows,
        "unmapped_truncated_rows": unmapped_truncated_rows,
        "batches_completed": state.batches_completed,
        "elapsed_secs": round(elapsed_secs, 3),
        "effective_eps": round(state.exported_rows / elapsed_secs, 2),
        "checkpoint": str(cfg.checkpoint_path) if cfg.checkpoint_path else None,
        "reconciliation": reconciliation,
    }


# --------------------------------------------------------------------------- CLI

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="nano-ch-to-nanostore.py",
        description="Stream ClickHouse ocsf_logs / legacy logs into NanoSIEM nanostore /ingest.",
    )
    p.add_argument(
        "--ch-url",
        default=os.environ.get("CLICKHOUSE_URL", "http://127.0.0.1:8123"),
        help="ClickHouse HTTP URL (default: $CLICKHOUSE_URL or http://127.0.0.1:8123)",
    )
    p.add_argument(
        "--ch-database",
        default=os.environ.get("CLICKHOUSE_DATABASE", "nanosiem"),
        help="ClickHouse database name (default: nanosiem)",
    )
    p.add_argument(
        "--table",
        choices=("ocsf_logs", "logs"),
        default="ocsf_logs",
        help="Source ClickHouse table: ocsf_logs or legacy logs (default: ocsf_logs)",
    )
    p.add_argument(
        "--ch-user",
        default=os.environ.get("CLICKHOUSE_USER", ""),
        help="ClickHouse username (or $CLICKHOUSE_USER)",
    )
    p.add_argument(
        "--ch-password-file",
        default="",
        help="File containing ClickHouse password (or set $CLICKHOUSE_PASSWORD env var)",
    )
    p.add_argument(
        "--nanostore-url",
        default=os.environ.get("NANO_OCSF_INGEST_URL", "http://127.0.0.1:18080"),
        help="Target nanostore ingest base URL (default: $NANO_OCSF_INGEST_URL or http://127.0.0.1:18080)",
    )
    p.add_argument(
        "--ingest-token-file",
        default="",
        help="File containing X-Nano-Ingest-Token (or set $NANO_INGEST_TOKEN env var)",
    )
    p.add_argument(
        "--internal-control-token-file",
        default="",
        help="File containing X-Nano-Internal-Token required for X-Nano-Replay: true (or set $NANO_INTERNAL_CONTROL_TOKEN)",
    )
    p.add_argument(
        "--search-url",
        default=os.environ.get("NANO_OCSF_SEARCH_URL") or os.environ.get("SEARCH_SERVICE_URL") or "",
        help="nanosiem-search base URL for live post-migration count reconciliation (or $NANO_OCSF_SEARCH_URL / $SEARCH_SERVICE_URL)",
    )
    p.add_argument(
        "--search-api-key-file",
        default="",
        help="File containing X-API-Key for --search-url reconciliation (or set $NANO_SEARCH_API_KEY / $NANO_MIGRATION_API_KEY)",
    )
    # Deprecated plaintext secret flags kept solely to fail closed with an actionable security error.
    p.add_argument("--ch-password", default=None, help=argparse.SUPPRESS)
    p.add_argument("--ingest-token", default=None, help=argparse.SUPPRESS)
    p.add_argument("--internal-control-token", default=None, help=argparse.SUPPRESS)
    p.add_argument("--search-api-key", default=None, help=argparse.SUPPRESS)
    p.add_argument("--tenant-id", default="", help="Optional X-Tenant-Id header value")
    p.add_argument("--from", dest="from_time", default="", help="Inclusive UTC start timestamp (ISO-8601)")
    p.add_argument("--to", dest="to_time", default="", help="Inclusive UTC end timestamp (ISO-8601)")
    p.add_argument("--chunk-size", type=int, default=5000, help="Rows fetched per ClickHouse chunk (default: 5000)")
    p.add_argument("--batch-size", type=int, default=1000, help="Events posted per nanostore batch (default: 1000)")
    p.add_argument("--checkpoint", default="", help="Path to resumable atomic JSON checkpoint file")
    p.add_argument("--dry-run", action="store_true", help="Stream and count from ClickHouse without POSTing to nanostore")
    p.add_argument("--max-eps", type=float, default=0.0, help="Max events/sec rate limit (0 = unlimited)")
    p.add_argument("--source-type-map", default="", help="JSON file or comma-separated old=new source_type mapping")
    p.add_argument("--no-reconcile", action="store_true", help="Skip post-migration ClickHouse row-count reconciliation")
    p.add_argument(
        "--reconcile-timeout-secs",
        "--parity-wait-secs",
        dest="parity_wait_secs",
        type=float,
        default=_default_parity_wait_secs(),
        help="Max seconds to poll --search-url for nanostore memtable flush convergence (default: $NANO_MIGRATION_PARITY_FLUSH_WAIT_SECS or 30, capped at 300)",
    )
    p.add_argument("--max-retries", type=int, default=5, help="Max transient HTTP retries per batch (default: 5)")
    p.add_argument("--json", action="store_true", help="Emit JSON output")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        reject_url_embedded_password(args.ch_url, "--ch-url")
        if args.search_url:
            reject_url_embedded_password(args.search_url, "--search-url")
        ch_password = resolve_secret(
            cli_plaintext=args.ch_password,
            file_path=args.ch_password_file,
            env_var="CLICKHOUSE_PASSWORD",
            flag_name="--ch-password",
        )
        ingest_token = resolve_secret(
            cli_plaintext=args.ingest_token,
            file_path=args.ingest_token_file,
            env_var="NANO_INGEST_TOKEN",
            flag_name="--ingest-token",
        )
        internal_control_token = resolve_secret(
            cli_plaintext=args.internal_control_token,
            file_path=args.internal_control_token_file,
            env_var="NANO_INTERNAL_CONTROL_TOKEN",
            flag_name="--internal-control-token",
        )
        search_api_key = resolve_secret(
            cli_plaintext=args.search_api_key,
            file_path=args.search_api_key_file,
            env_var="NANO_SEARCH_API_KEY",
            flag_name="--search-api-key",
        ) or os.environ.get("NANO_MIGRATION_API_KEY", "").strip()

        st_map = parse_source_type_map(args.source_type_map or None)
        cfg = MigrationConfig(
            ch_url=args.ch_url,
            nanostore_url=args.nanostore_url,
            database=args.ch_database,
            table=args.table,
            ch_user=args.ch_user,
            ch_password=ch_password,
            ingest_token=ingest_token,
            internal_control_token=internal_control_token,
            search_url=args.search_url,
            search_api_key=search_api_key,
            tenant_id=args.tenant_id,
            from_time=args.from_time,
            to_time=args.to_time,
            chunk_size=args.chunk_size,
            batch_size=args.batch_size,
            checkpoint_path=pathlib.Path(args.checkpoint) if args.checkpoint else None,
            dry_run=args.dry_run,
            max_eps=args.max_eps,
            reconcile=not args.no_reconcile,
            source_type_map=st_map,
            max_retries=args.max_retries,
            parity_wait_secs=args.parity_wait_secs,
        )
        result = run_migration(cfg)
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            mode = "DRY-RUN" if result["dry_run"] else "MIGRATED"
            print(
                f"{mode} OK: {result['database']}.{result['table']} -> "
                f"exported={result['exported_rows']} accepted={result['accepted_rows']} "
                f"batches={result['batches_completed']} ({result['effective_eps']} EPS)"
            )
        return 0
    except ReconciliationError as exc:
        if args.json:
            print(json.dumps({"status": "reconciliation_failed", "error": str(exc)}, indent=2, sort_keys=True))
        else:
            print(f"RECONCILIATION ERROR: {exc}", file=sys.stderr)
        return 2
    except MigrationError as exc:
        if args.json:
            print(json.dumps({"status": "error", "error": str(exc)}, indent=2, sort_keys=True))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
