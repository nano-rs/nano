#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""nano support bundle: one redacted .tar.gz for nano support.

  scripts/nano support-bundle [--since 24h] [--max-log-mb 20] [--out-dir DIR]
                              [--inventory FILE] [--remote-install-dir DIR] [--local-only]
  python3 nano/scripts/nano-support-bundle --kubernetes [--namespace nano]
                              [--release nano] [--context CTX] [--since 24h]

Compose (single node or role split): run it on ANY one host of the install.
On a role-split cluster it reads the host inventory (--inventory, default
/etc/nano/inventory.yaml) and collects every other host over SSH, the same
BatchMode SSH that `scripts/nano backup-set` uses: this script is streamed to
each host on stdin, so the other hosts need only python3. Helm: run it from
any machine with kubectl (and helm) access to the release's namespace.

Collected: versions and release markers, the install ID, host facts, clock
skew between hosts, disk and mount state (whether data directories are
mountpoints), Compose service state and health, cluster-health output, Patroni
/ etcd / Sentinel / Valkey roles, HAProxy backend states, ClickHouse
diagnostics (recent system.errors, replication queue, read-only replicas,
parts counts, disks, mutations, dictionaries), Vector component errors and
buffer metrics, the nano services' own logs since --since (size-capped),
recent configuration-change audit entries (action and object only), and, on
Helm, pods, events, describe output, logs and the release values.

NEVER collected: event data, raw logs your sources sent to nano, search or
query results, .env values of secret keys, private keys, license files.

Every file is redacted before it is written (secret .env values, tokens,
JWTs, PEM blocks, passwords in URLs, the license token, Authorization and
Cookie headers, key=value secrets, ingest tokens). Logs of the ingest data
plane (Vector, ClickHouse, Tenzir, connector-runner) keep warning and error
lines only, with payload fragments removed; in nano's own service logs, quoted
SQL literals in database errors and search text in request URIs are removed
(search terms are customer data). The archive is mode 0600: review
it before you send it (`tar -xzf FILE -O | less`).
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as _dt
import hashlib
import io
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
from bisect import bisect_left

TOOL_VERSION = "1"
DEFAULT_SINCE = "24h"
DEFAULT_MAX_LOG_MB = 20
DEFAULT_INVENTORY = "/etc/nano/inventory.yaml"
SSH_HOST_TIMEOUT = 900

# --------------------------------------------------------------------------------------------
# Redaction
# --------------------------------------------------------------------------------------------

# .env / env keys whose VALUES are secret. Keys with a descriptive suffix (a mode, a path, an
# id, a port) are not, even when they contain a secret-looking word (NANO_LICENSE_MODE).
SECRET_KEY_RE = re.compile(
    r"(PASSWORD|PASSWD|PASSPHRASE|_PASS$|^PASS_|TOKEN|SECRET|_KEY$|_KEY_|APIKEY|API_KEY|PRIVATE"
    r"|CREDENTIAL|COOKIE|SALT|DSN|AUTH|LICEN[CS]E$|SIGNING|ENCRYPTION|WEBHOOK)",
    re.I,
)
NON_SECRET_SUFFIX_RE = re.compile(
    r"_(MODE|FILE|PATH|DIR|ENABLED|ENABLE|REQUIRED|ID|GID|UID|PORT|HOST|USER|USERNAME|TTL|DAYS"
    r"|SECONDS|EXPIRY|ALGORITHM|TYPE|NAME|URL_ALLOWLIST|STRICT|PROVIDER|ISSUER|AUDIENCE)$",
    re.I,
)

_KV_WORDS = (
    r"password|passwd|passphrase|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key"
    r"|client[_-]?secret|credential|cookie|session[_-]?id|licen[cs]e|signature|x-api-key"
    r"|account[_-]?key|storage[_-]?key|shared[_-]?key|azure[_-]?key"
)

# Log text is written by whoever can reach the server, so redaction must take time proportional
# to its size. PEM blocks and JWTs are matched by the two functions below: as one regex each,
# they rescan the rest of the text from every unfinished start.
_PEM_BEGIN_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----")
_PEM_END_RE = re.compile(r"-----END ([A-Z0-9 ]+)-----")
_PEM_CUT_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:\s*[A-Za-z0-9+/=]{8,})*")
# A whole first segment (matched once, never retried from inside) followed by a second one.
_JWT_HEAD_RE = re.compile(r"(?<![A-Za-z0-9_-])(?=([A-Za-z0-9_-]+))\1(?=\.[A-Za-z0-9_-]{5,}\.)")
_JWT_START_RE = re.compile(r"\beyJ(?=[A-Za-z0-9_-]{5})")
_JWT_TAIL_RE = re.compile(r"\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")


def redact_pem(text: str) -> tuple:
    """(text, count): PEM blocks (keys, certificates, CSRs), and a private key cut off
    before its END line."""
    ends: dict = {}
    for m in _PEM_END_RE.finditer(text):
        starts, stops = ends.setdefault(m.group(1), ([], []))
        starts.append(m.start())
        stops.append(m.end())
    out, pos, count = [], 0, 0
    for m in _PEM_BEGIN_RE.finditer(text) if ends else ():
        if m.start() < pos:
            continue
        starts, stops = ends.get(m.group(1), ((), ()))
        i = bisect_left(starts, m.end())
        if i < len(starts):
            out += [text[pos:m.start()], f"[REDACTED:PEM {m.group(1)}]"]
            pos = stops[i]
            count += 1
    text, cut = _PEM_CUT_KEY_RE.subn("[REDACTED:PEM PRIVATE KEY]", "".join(out) + text[pos:])
    return text, count + cut


def redact_jwt(text: str) -> tuple:
    """(text, count): JSON Web Tokens."""
    out, pos, count = [], 0, 0
    for m in _JWT_HEAD_RE.finditer(text):
        if m.start() < pos:
            continue
        start = _JWT_START_RE.search(text, m.start(), m.end())
        if start:
            out += [text[pos:start.start()], "[REDACTED:JWT]"]
            pos = _JWT_TAIL_RE.match(text, m.end()).end()
            count += 1
    return "".join(out) + text[pos:], count


PATTERNS = [
    # Authorization / Proxy-Authorization headers with any scheme (Bearer, Basic, HEC schemes).
    (re.compile(r"(?i)(\b(?:proxy-)?authorization\b[\"']?\s*[:=]\s*[\"']?)(?:[A-Za-z][A-Za-z0-9_-]*\s+)?(?!\[REDACTED)[^\s\"',;]+"),
     r"\1[REDACTED]"),
    (re.compile(r"(?i)\bbearer\s+(?!\[REDACTED)[A-Za-z0-9._~+/=-]{8,}"), "Bearer [REDACTED]"),
    (re.compile(r"(?i)(\b(?:set-)?cookie\b[\"']?\s*[:=]\s*)[^\r\n]+"), r"\1[REDACTED]"),
    # Credentials in URLs: scheme://user:password@host (anchored on "://", not on the scheme).
    (re.compile(r"(?i)(?<=[a-z0-9+.-])(://[^:/@\s\"']*):(?!\[REDACTED)([^@/\s\"']+)@"), r"\1:[REDACTED]@"),
    # Secrets in query strings.
    (re.compile(r"(?i)([?&](?:token|access_token|id_token|refresh_token|api_key|apikey|key|sig|signature"
                r"|password|code|client_secret|x-amz-signature|x-amz-credential|sv|se)=)(?!\[REDACTED)[^&\s\"'#]+"),
     r"\1[REDACTED]"),
    # key=value / "key": "value" / `KEY:  value` pairs whose key names a secret: see _kv_sub.
    # The key starts at a token boundary, and three shapes are not keys at all (the
    # match moves on, so a real secret later on the same line is still redacted):
    #   a Rust log target, lowercase after "::" then ": " (`nanosiem_core::ingest_tokens: ...`);
    #   a path segment followed by "::" (`ingest_tokens::cache: ...`);
    #   a Rust source location (`src/ingest_tokens.rs:42:9:`).
    # `foo::token=X`, `foo::token:X` and `{"foo::token": "X"}` stay key/value pairs.
    # The key is taken whole (lookahead + backreference), so a long key-like run is read once.
    (re.compile(r"(?i)(?<![A-Za-z0-9_.-])"
                r"(?!(?-i:(?<=::)[a-z0-9_]+:[ \t]))"
                r"(?![A-Za-z0-9_.-]*::[A-Za-z0-9_])"
                r"(?![A-Za-z0-9_.-]*\.rs:\d+(?::\d+)?(?::|\s|$))"
                r"(?=[A-Za-z0-9_.-]*(?:" + _KV_WORDS + r"))(?=([A-Za-z0-9_.-]+))\1"
                r"([\"']?[ \t]*[:=][ \t]*)"
                r"(\"(?:[^\"\\\r\n]|\\.)*\"?|'[^'\r\n]*'?|[^\s\"'][^\r\n\t&]*)"), None),
    # Well-known token shapes.
    (re.compile(r"\bnit_[A-Za-z0-9_-]{8,}"), "[REDACTED:INGEST_TOKEN]"),
    (re.compile(r"\bnal_[A-Za-z0-9_-]{8,}"), "[REDACTED:AGENTLANE_TOKEN]"),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "[REDACTED:AWS_KEY_ID]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), "[REDACTED:GITHUB_TOKEN]"),
    (re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"), "[REDACTED:CHAT_TOKEN]"),
    (re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}"), "[REDACTED:AI_KEY]"),
]

# Secret despite a non-secret-looking suffix: object-store access key ids (an
# access key id is half of the credential pair for storage tiering).
ALWAYS_SECRET_KEYS = frozenset({
    "NANO_TIERING_ACCESS_KEY_ID",
    "NANO_TIERING_SECRET_ACCESS_KEY",
    "NANO_TIERING_AZURE_ACCOUNT_KEY",
    "NANO_COLD_TIER_ACCESS_KEY_ID",
    "COLD_ACCESS_KEY_ID",
    "COLD_SECRET_ACCESS_KEY",
    "COLD_ACCOUNT_KEY",
    "AWS_ACCESS_KEY_ID",
})


def _always_secret(key: str) -> bool:
    return key.strip("\"' ").upper() in ALWAYS_SECRET_KEYS


def is_secret_key(key: str) -> bool:
    if _always_secret(key):
        return True
    return bool(SECRET_KEY_RE.search(key)) and not NON_SECRET_SUFFIX_RE.search(key)


def _kv_sub(m) -> str:
    """Redact a secret-keyed value to its END: a quoted value whole (quotes kept),
    an unquoted one to the end of the line or tab-separated field."""
    key, sep, value = m.group(1), m.group(2), m.group(3)
    if (NON_SECRET_SUFFIX_RE.search(key) and not _always_secret(key)) or value.lstrip("\"'").startswith("[REDACTED"):
        return m.group(0)
    if value[0] in "\"'":
        return f"{key}{sep}{value[0]}[REDACTED]{value[0]}"
    return f"{key}{sep}[REDACTED]"


_FILE_PATH_RE = re.compile(
    r"/(?:etc|var|opt|run|srv|home|root|tmp|usr|mnt|data|app|secrets|Users)/[^\s+=]*"
    r"|/[^\s+=]*\.(?:key|pem|crt|cer|p12|pfx|jwt|json|txt|env|conf)")


def is_file_path(value: str) -> bool:
    """A path to a secret file, not the secret. A leading "/" is no proof: one base64
    secret in 64 starts with one."""
    return bool(_FILE_PATH_RE.fullmatch(value))


def _scrubbable(value: str) -> bool:
    """A value long and random enough to replace verbatim wherever it appears."""
    if len(value) < 8 or is_file_path(value):
        return False
    if re.fullmatch(r"[a-z]+|[0-9]+|true|false|null|none", value, re.I):
        return False
    return True


URL_CRED_KEYS = frozenset({
    "DATABASE_URL",
    "NANO_CATALOG_URL",
    "NANO_INGEST_SHARED_STATE_URL",
    "REDIS_URL",
    "VALKEY_URL",
})


class Redactor:
    """Replaces known secret values, then every pattern above. Counts replacements."""

    def __init__(self, secrets: dict | None = None):
        self.secrets: dict = {}
        self.count = 0
        for value, key in (secrets or {}).items():
            self.add(value, key)

    def add(self, value: str, key: str) -> None:
        if not isinstance(value, str) or not _scrubbable(value):
            return
        self.secrets[value] = key
        quoted = urllib.parse.quote(value, safe="")
        if quoted != value:
            self.secrets[quoted] = key

    def add_env(self, env: dict) -> None:
        for key, value in env.items():
            if is_secret_key(key):
                self.add(value, key)
            elif isinstance(value, str) and "://" in value and (
                key.upper() in URL_CRED_KEYS or key.upper().endswith("_URL")
            ):
                for m in re.finditer(r"://[^:/@\s,]*:([^@/\s,]+)@", value):
                    pw = m.group(1)
                    self.add(pw, f"{key}_PASSWORD")
                    unquoted = urllib.parse.unquote(pw)
                    if unquoted != pw:
                        self.add(unquoted, f"{key}_PASSWORD")

    def __call__(self, text: str) -> str:
        if not text:
            return text
        # PEM first: a key block must go whole, before value scrubbing splits it.
        text, n = redact_pem(text)
        self.count += n
        for value in sorted(self.secrets, key=len, reverse=True):
            if value in text:
                self.count += text.count(value)
                text = text.replace(value, f"[REDACTED:{self.secrets[value]}]")
        text, n = redact_jwt(text)
        self.count += n
        for rx, rep in PATTERNS:
            if rep is None:          # key/value pairs: count only the ones actually redacted
                text = rx.sub(self._kv_counted, text)
                continue
            text, n = rx.subn(rep, text)
            self.count += n
        return text

    def _kv_counted(self, m) -> str:
        out = _kv_sub(m)
        if out != m.group(0):
            self.count += 1
        return out


# Logs of the ingest data plane can quote fragments of a customer's events inside an error
# (a ClickHouse or nano/spool parse error prints the bytes it choked on). Keep warning/error
# lines only and cut anything that looks like payload.
DATA_PLANE_SERVICES = (
    "clickhouse", "vector", "tenzir", "connector-runner", "connector",
    "nano-ocsf", "nano-ingest", "nanosiem-ingest", "nanostore-ingest",
    "nano-compactor", "nanostore-compactor",
)
EXCLUDED_SERVICES = ("vector-tap",)        # vector-tap prints sampled events by design
LEVEL_RE = re.compile(r"(?i)\b(warn|warning|error|err|fatal|panic|critical|crit|exception)\b|<(Error|Warning|Fatal)>")
PAYLOAD_RES = [
    (re.compile(r"(?i)\b(before|parsed text|value|event|raw|payload|record|row data|input)(\s*[:=]\s*).*$"),
     r"\1\2[REDACTED:payload]"),
    (re.compile(r"\{[^{}]{40,}\}"), "{[REDACTED:payload]}"),
    (re.compile(r"\"[^\"]{120,}\""), "\"[REDACTED:long string]\""),
    (re.compile(r"'[^']{120,}'"), "'[REDACTED:long string]'"),
]
DATA_PLANE_LINE_MAX = 400


def scrub_payload(line: str) -> str:
    for rx, rep in PAYLOAD_RES:
        line = rx.sub(rep, line)
    if len(line) > DATA_PLANE_LINE_MAX:
        line = line[:DATA_PLANE_LINE_MAX] + " [truncated]"
    return line


# nano's own services (api, search, jobs) log ClickHouse/PostgreSQL errors that quote the SQL
# of a search, and request URIs that carry the search text: hunt literals are customer data.
SQL_HINT_RE = re.compile(r"(?i)\b(select|insert|where|from|ilike|DB::Exception|Code: \d+|syntax error|query)\b")
SQL_LITERAL_RE = re.compile(r"'(?:[^'\\\r\n]|\\.)*'")
SEARCH_PARAM_RE = re.compile(r"(?i)([?&](?:q|query|search|npl|filter|expr|term|value|values)=)[^&\s\"']+")


def scrub_app_line(line: str) -> str:
    line = SEARCH_PARAM_RE.sub(r"\1[REDACTED:search]", line)
    if SQL_HINT_RE.search(line):
        line = SQL_LITERAL_RE.sub("'[REDACTED:literal]'", line)
        for rx, rep in PAYLOAD_RES[1:]:
            line = rx.sub(rep, line)
    return line


def filter_app_log(text: str) -> str:
    return "\n".join(scrub_app_line(line) for line in text.splitlines()) + ("\n" if text else "")


def filter_data_plane(text: str) -> str:
    kept = [scrub_payload(line) for line in text.splitlines() if LEVEL_RE.search(line)]
    return "\n".join(kept) + ("\n" if kept else "")


def is_data_plane(name: str) -> bool:
    n = name.lower()
    return any(s in n for s in DATA_PLANE_SERVICES) and "proxy" not in n and "migrate" not in n


def is_excluded(name: str) -> bool:
    n = name.lower()
    return any(s in n for s in EXCLUDED_SERVICES)


# --------------------------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------------------------

def read_env(path: str) -> dict:
    out: dict = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                if key.startswith("export "):
                    key = key[7:].strip()
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] == '"':
                    # Compose double quotes: \\ \" \$ and $$ (scripts/nano-tiering.py
                    # writes a secret holding a single quote this way).
                    value = re.sub(r'\\([\\"$])|\$\$', lambda m: m.group(1) or "$", value[1:-1])
                elif len(value) >= 2 and value[0] == value[-1] == "'":
                    value = value[1:-1]
                out[key] = value
    except (FileNotFoundError, PermissionError, IsADirectoryError):
        pass
    return out


def describe_env(env: dict) -> str:
    """KEY=value lines; values of secret keys are replaced (paths to secret files are shown)."""
    lines = []
    for key in sorted(env):
        value = env[key]
        if is_secret_key(key) and not is_file_path(value):
            value = "[REDACTED]" if value else "[empty]"
        lines.append(f"{key}={value}")
    return "\n".join(lines) + "\n"


def run(cmd: list, timeout: int = 60, input_text: str | None = None) -> tuple:
    """(returncode, stdout+stderr). Never raises."""
    try:
        p = subprocess.run(cmd, input=input_text, capture_output=True, text=True, timeout=timeout,
                           errors="replace", **({} if input_text is not None else {"stdin": subprocess.DEVNULL}))
        out = p.stdout or ""
        if p.stderr and p.stderr.strip():
            out += ("\n" if out and not out.endswith("\n") else "") + "[stderr] " + p.stderr
        return p.returncode, out
    except FileNotFoundError:
        return 127, f"[not available: {cmd[0]} not found]\n"
    except subprocess.TimeoutExpired:
        return 124, f"[timed out after {timeout}s: {' '.join(cmd[:4])} ...]\n"
    except OSError as err:
        return 126, f"[failed: {err}]\n"


def run_split(cmd: list, timeout: int = 60) -> tuple:
    """(returncode, stdout, stderr), the streams kept apart. Never raises. For output that must
    never be written whole (docker inspect JSON carries each container's Env)."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace",
                           stdin=subprocess.DEVNULL)
        return p.returncode, p.stdout or "", p.stderr or ""
    except FileNotFoundError:
        return 127, "", f"{cmd[0]} not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {timeout}s"
    except OSError as err:
        return 126, "", f"failed: {err}"


def out_of(cmd: list, timeout: int = 60, input_text: str | None = None) -> str:
    return run(cmd, timeout, input_text)[1]


def section(title: str, body: str) -> str:
    return f"## {title}\n{body.rstrip()}\n\n"


def parse_since(text: str) -> int:
    m = re.fullmatch(r"\s*(\d+)\s*([smhd]?)\s*", text or "")
    if not m:
        raise argparse.ArgumentTypeError("use a duration such as 90m, 24h or 3d")
    value = int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    if not 60 <= value <= 30 * 86400:
        raise argparse.ArgumentTypeError("--since must be between 1m and 30d")
    return value


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def tail_bytes(cmd: list, cap: int, timeout: int = 180) -> tuple:
    """Run cmd, keep only the LAST `cap` bytes of stdout+stderr. Returns (text, total, truncated)."""
    buf = bytearray()
    total = 0
    try:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    except OSError as err:
        return f"[failed: {err}]\n", 0, False
    deadline = time.monotonic() + timeout
    assert proc.stdout is not None
    try:
        while True:
            if time.monotonic() > deadline:
                proc.kill()
                buf += f"\n[timed out after {timeout}s]\n".encode()
                break
            chunk = proc.stdout.read(65536)
            if not chunk:
                break
            total += len(chunk)
            buf += chunk
            if len(buf) > cap * 2:
                del buf[: len(buf) - cap]
    finally:
        with contextlib.suppress(Exception):
            proc.wait(timeout=10)
    truncated = len(buf) > cap
    if truncated:
        del buf[: len(buf) - cap]
        cut = buf.find(b"\n")
        if 0 <= cut < 4096:
            del buf[: cut + 1]
    return buf.decode("utf-8", "replace"), total, truncated


TYPEID_ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz"


def install_typeid(uuid_text: str) -> str:
    """inst_<26 Crockford base32> exactly as nanosiem-core's typeid::encode."""
    n = int(uuid_text.replace("-", "").strip(), 16)
    return "inst_" + "".join(TYPEID_ALPHABET[(n >> (5 * (25 - i))) & 0x1F] for i in range(26))


# --------------------------------------------------------------------------------------------
# Shared database diagnostics (Compose and Kubernetes provide the runners)
# --------------------------------------------------------------------------------------------

# Which audit actions count as configuration changes (reads, searches and sessions do not).
AUDIT_CONFIG_ACTIONS = ("(setting|config|creat|updat|delet|deploy|publish|enabl|disabl|licen|role|permission"
                        "|api_key|token|install|upgrade|restore|backup|retention|source|parser|rule|pipeline)")
AUDIT_READ_ACTIONS = "(search|query|login|logout|view|read|list|export)"


def clickhouse_queries(since_s: int) -> list:
    s = int(since_s)
    return [
        ("version", "SELECT version() AS version, uptime() AS uptime_s, hostName() AS host"),
        ("clusters", "SELECT cluster, shard_num, replica_num, host_name, port, is_local, errors_count, "
                     "slowdowns_count FROM system.clusters ORDER BY cluster, shard_num, replica_num"),
        ("errors-recent", "SELECT name, code, value, last_error_time, remote, "
                          "substring(replaceAll(last_error_message, '\\n', ' '), 1, 300) AS last_error_message "
                          f"FROM system.errors WHERE last_error_time > now() - INTERVAL {s} SECOND "
                          "ORDER BY last_error_time DESC LIMIT 100"),
        ("replicas", "SELECT database, table, is_readonly, is_session_expired, is_leader, absolute_delay, "
                     "queue_size, inserts_in_queue, merges_in_queue, log_pointer, last_queue_update "
                     "FROM system.replicas ORDER BY is_readonly DESC, absolute_delay DESC LIMIT 200"),
        ("replicas-readonly", "SELECT database, table, zookeeper_path, replica_name "
                              "FROM system.replicas WHERE is_readonly OR is_session_expired"),
        ("replication-queue", "SELECT database, table, type, count() AS entries, max(num_tries) AS max_tries, "
                              "min(create_time) AS oldest, any(substring(replaceAll(last_exception, '\\n', ' '), 1, 200)) "
                              "AS sample_exception FROM system.replication_queue GROUP BY database, table, type "
                              "ORDER BY entries DESC LIMIT 100"),
        ("distribution-queue", "SELECT database, table, is_blocked, error_count, data_files, "
                               "formatReadableSize(data_compressed_bytes) AS bytes, "
                               "substring(replaceAll(last_exception, '\\n', ' '), 1, 200) AS last_exception "
                               "FROM system.distribution_queue ORDER BY data_files DESC LIMIT 100"),
        ("distributed-ddl-queue", "SELECT cluster, status, count() AS entries, max(query_create_time) AS newest "
                                  "FROM system.distributed_ddl_queue GROUP BY cluster, status"),
        ("parts-by-table", "SELECT database, table, count() AS active_parts, sum(rows) AS rows, "
                           "formatReadableSize(sum(bytes_on_disk)) AS on_disk, max(level) AS max_level, "
                           "uniqExact(partition) AS partitions FROM system.parts WHERE active "
                           "GROUP BY database, table ORDER BY active_parts DESC LIMIT 60"),
        ("parts-hot-partitions", "SELECT database, table, partition, count() AS active_parts FROM system.parts "
                                 "WHERE active GROUP BY database, table, partition ORDER BY active_parts DESC LIMIT 25"),
        ("merges", "SELECT database, table, round(elapsed) AS elapsed_s, round(progress, 2) AS progress, "
                   "num_parts, formatReadableSize(total_size_bytes_compressed) AS size, is_mutation "
                   "FROM system.merges ORDER BY elapsed DESC LIMIT 50"),
        ("mutations-pending", "SELECT database, table, mutation_id, create_time, parts_to_do, is_done, "
                              "substring(replaceAll(latest_fail_reason, '\\n', ' '), 1, 200) AS latest_fail_reason "
                              "FROM system.mutations WHERE NOT is_done ORDER BY create_time LIMIT 50"),
        ("disks", "SELECT name, path, formatReadableSize(free_space) AS free, formatReadableSize(total_space) AS total, "
                  "round(100 * (1 - free_space / greatest(total_space, 1)), 1) AS used_pct, type FROM system.disks"),
        ("dictionaries", "SELECT database, name, status, element_count, last_successful_update_time, "
                         "substring(replaceAll(last_exception, '\\n', ' '), 1, 200) AS last_exception "
                         "FROM system.dictionaries ORDER BY status, name"),
        ("metrics", "SELECT metric, value FROM system.metrics WHERE metric IN ('Query', 'Merge', "
                    "'PartMutation', 'ReplicatedFetch', 'ReplicatedSend', 'DelayedInserts', 'ReadonlyReplica', "
                    "'MemoryTracking', 'TCPConnection', 'HTTPConnection', 'ZooKeeperSession', "
                    "'DistributedFilesToInsert', 'BackgroundMergesAndMutationsPoolTask')"),
        # Configuration changes from the audit trail (OCSF API Activity, class_uid 6003, which leads
        # the ocsf_logs ORDER BY with source_type and timestamp): action, service and outcome
        # only, never the actor, source address, message or details.
        ("audit-config-changes", "SELECT timestamp, `api.operation` AS action, `api.service.name` AS service, "
                                 "if(status_id = 1, 'success', 'failure') AS status FROM nanosiem.ocsf_logs "
                                 f"WHERE timestamp > now() - INTERVAL {s} SECOND AND class_uid = 6003 AND source_type = 'audit' "
                                 f"AND match(lower(`api.operation`), '{AUDIT_CONFIG_ACTIONS}') "
                                 f"AND NOT match(lower(`api.operation`), '{AUDIT_READ_ACTIONS}') "
                                 "ORDER BY timestamp DESC LIMIT 200"),
        ("asynchronous-metrics", "SELECT metric, value FROM system.asynchronous_metrics WHERE metric LIKE "
                                 "'%MaxPartCountForPartition%' OR metric IN ('Uptime', 'ReplicasMaxAbsoluteDelay', "
                                 "'ReplicasMaxQueueSize', 'OSMemoryAvailable', 'OSMemoryTotal', "
                                 "'NumberOfTables') ORDER BY metric"),
    ]


def collect_clickhouse(run_sql, since_s: int) -> str:
    """run_sql(sql) -> (ok, text) as TSVWithNames. Message columns are payload-scrubbed."""
    body = ""
    for name, sql in clickhouse_queries(since_s):
        ok, text = run_sql(sql)
        lines = text.splitlines()
        if len(lines) > 201:
            lines = lines[:201] + [f"[{len(lines) - 201} more rows omitted]"]
        # Error and exception columns can quote the bytes a parse choked on: scrub every row.
        text = "\n".join(scrub_payload(line) for line in lines)
        body += section(f"{name}{'' if ok else ' (FAILED)'}", text or "(no rows)")
    return body


def postgres_queries(since_s: int) -> list:
    s = int(since_s)
    return [
        ("server", "SELECT version(), pg_is_in_recovery() AS in_recovery, now() AS now, "
                   "pg_size_pretty(pg_database_size(current_database())) AS db_size"),
        ("migrations", "SELECT count(*) AS applied, max(version) AS head, "
                       "count(*) FILTER (WHERE NOT success) AS failed FROM _sqlx_migrations"),
        ("replication", "SELECT application_name, client_addr, state, sync_state, write_lag, flush_lag, "
                        "replay_lag FROM pg_stat_replication"),
        ("wal-receiver", "SELECT status, sender_host, slot_name, latest_end_time FROM pg_stat_wal_receiver"),
        ("activity", "SELECT state, wait_event_type, count(*) FROM pg_stat_activity GROUP BY 1, 2 ORDER BY 3 DESC"),
        # No query text: statements can carry literal values.
        ("long-running", "SELECT pid, state, now() - xact_start AS xact_age, wait_event_type, wait_event, "
                         "backend_type FROM pg_stat_activity "
                         "WHERE xact_start < now() - interval '5 minutes' ORDER BY xact_start LIMIT 20"),
        # Configuration changes: action and object only (no details, user agent or source address).
        ("audit-config-changes", "SELECT \"timestamp\", action, resource_type, resource_id, success FROM audit_logs "
                                 f"WHERE \"timestamp\" > now() - interval '{s} seconds' "
                                 f"AND action ~* '{AUDIT_CONFIG_ACTIONS}' AND action !~* '{AUDIT_READ_ACTIONS}' "
                                 "ORDER BY \"timestamp\" DESC LIMIT 200"),
    ]


def collect_postgres(run_sql, since_s: int, storage_engine: str = "clickhouse") -> tuple:
    """(text, install_id or None)."""
    body = ""
    install_id = None
    ok, text = run_sql("SELECT install_id::text, created_at FROM install_identity LIMIT 1")
    # psql -A prints a header and a "(1 row)" footer around the row;
    # reading the last line found the footer, so every bundle said None.
    first = next((line for line in (text.splitlines() if ok else [])
                  if re.match(r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}\t", line)), "")
    m = re.match(r"([0-9a-fA-F-]{36})", first)
    if m:
        install_id = install_typeid(m.group(1))
        body += section("install-identity", f"install_id={install_id}\ncreated_at={first.split(chr(9))[-1]}")
    else:
        body += section("install-identity", "not available (install_identity table absent or unreadable)")
    for name, sql in postgres_queries(since_s):
        table = PG_QUERY_REQUIRES.get(name)
        if table and not _pg_table_exists(run_sql, table):
            where = ("nano/spool engine: audit events are stored in nanostore segments"
                     if storage_engine == "nanostore"
                     else "the audit trail is in ClickHouse: see clickhouse.txt audit-config-changes")
            body += section(name, f"skipped: no {table} table on this install ({where})")
            continue
        ok, text = run_sql(sql)
        body += section(f"{name}{'' if ok else ' (FAILED)'}", text or "(no rows)")
    return body, install_id


# Queries that read a table some installs do not have. PostgreSQL `audit_logs` was
# dropped (migration 216) and never exists on a fresh install; only older databases
# still carry it. The table name is a constant, never input.
PG_QUERY_REQUIRES = {"audit-config-changes": "public.audit_logs"}


def _pg_table_exists(run_sql, table: str) -> bool:
    ok, text = run_sql(f"SELECT to_regclass('{table}') IS NOT NULL AS present")
    return ok and any(line.strip() == "t" for line in text.splitlines())


VECTOR_METRIC_RE = re.compile(
    r"^(# (HELP|TYPE) )?[a-z_]*(component_errors_total|component_discarded_events_total|buffer_byte_size"
    r"|buffer_events|buffer_max_byte_size|buffer_max_event_size"
    # Vector 0.62 (vectordotdev/vector#27076) names the buffer gauges
    # buffer_size_{bytes,events} and buffer_max_size_{bytes,events}; keep both.
    r"|buffer_size_bytes|buffer_size_events|buffer_max_size_bytes|buffer_max_size_events|buffer_discarded_events_total|buffer_received"
    r"|buffer_sent|component_received_events_total|component_sent_events_total|utilization|http_client_errors"
    r"|http_client_responses_total|config_reload|reload|started_total|stopped_total|uptime_seconds"
    r"|build_info)"
)


def filter_vector_metrics(text: str) -> str:
    keep = [line for line in text.splitlines() if VECTOR_METRIC_RE.search(line)]
    return "\n".join(keep) + "\n" if keep else text[:2000]


# The Vector image (Debian) has no wget or curl, only bash. Ask from vector-netns
# (nginx:alpine, busybox wget; it shares Vector's network namespace on Compose) when it runs,
# else from Vector itself over bash's /dev/tcp. A /dev/tcp answer carries the HTTP header,
# which filter_vector_metrics drops.
VECTOR_METRICS_SH = (
    "(wget -qO- -T 5 http://127.0.0.1:9598/metrics || curl -fsS -m 5 http://127.0.0.1:9598/metrics)"
    " || bash -c 'exec 3<>/dev/tcp/127.0.0.1/9598 && printf \"GET /metrics HTTP/1.0\\r\\nHost: 127.0.0.1"
    "\\r\\n\\r\\n\" >&3 && cat <&3'"
)


# --------------------------------------------------------------------------------------------
# nano/spool (nanostore) detection & sanitized diagnostics
# --------------------------------------------------------------------------------------------

NANOSTORE_INGEST_MARKERS = ("nano-spool", "nano-ocsf-poc", "nano-ocsf-ingest", "nano-ingest", "nanosiem-ingest", "nanostore-ingest")
NANOSTORE_COMPACTOR_MARKERS = ("nano-ocsf-compactor", "nano-compactor", "nanostore-compactor")
NANOSTORE_AGENTLANE_MARKERS = ("nanosiem-agentlane", "nano-agentlane", "nanostore-agentlane")
NANOSTORE_ANY_MARKERS = (
    *NANOSTORE_INGEST_MARKERS, *NANOSTORE_COMPACTOR_MARKERS, *NANOSTORE_AGENTLANE_MARKERS,
    "nano-ocsf", "nanostore-single",
)

# Safe aggregate numeric counters exposed by nano-ocsf /stats (never raw logs or secrets).
NANOSTORE_STATS_SCALAR_KEYS = (
    "total_events", "direct_ocsf_events", "vrl_events", "unknown_events", "vrl_error_events",
    "parsers_loaded", "unknown_quarantine_fingerprints", "unknown_quarantined_events",
    "hot_reload_gen", "clock_skew_clamped_events", "oversize_rejected_events",
    "raw_data_truncated_events", "vrl_slow_events", "vrl_breaker_skipped_events",
    "vrl_breaker_trips", "pipeline_dropped_events",
    "vector_native_requests_total", "vector_native_events_ingested_total", "vector_native_rejected_total",
)

# Container-local HTTP GET without ever putting bearer tokens on argv or writing temp files:
# reads optional $NANO_INTERNAL_CONTROL_TOKEN via stdin (`curl -K -`) and preserves HTTP 503
# diagnostic JSON bodies by emitting status on a sentinel trailer instead of `curl -f`.
NANOSTORE_HTTP_SH = r'''
port="$1"; path="$2"; use_auth="${3:-0}"
scheme="${NANO_INTERNAL_SCHEME:-http}"
url="${scheme}://127.0.0.1:${port}${path}"
if command -v curl >/dev/null 2>&1; then
    set -- -sS -m 10 -k -w '\n__HTTP_STATUS__:%{http_code}'
    if [ -n "${NANO_INTERNAL_TLS_CLIENT_CERT_FILE:-}" ] && [ -n "${NANO_INTERNAL_TLS_CLIENT_KEY_FILE:-}" ]; then
        set -- "$@" --cert "$NANO_INTERNAL_TLS_CLIENT_CERT_FILE" --key "$NANO_INTERNAL_TLS_CLIENT_KEY_FILE"
    fi
    if [ "$use_auth" = "1" ]; then
        if [ -z "${NANO_INTERNAL_CONTROL_TOKEN:-}" ]; then
            echo "[unavailable: NANO_INTERNAL_CONTROL_TOKEN not set in container]"
            exit 2
        fi
        tok=$(printf '%s' "$NANO_INTERNAL_CONTROL_TOKEN" | tr -d '\r\n' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')
        printf 'header = "Authorization: Bearer %s"\n' "$tok" | exec curl "$@" -K - "$url"
        exit $?
    fi
    exec curl "$@" "$url"
fi
if [ "$use_auth" = "1" ]; then
    echo "[unavailable: curl not installed in container for authenticated endpoint]"
    exit 2
fi
if command -v wget >/dev/null 2>&1; then
    exec wget -qO- -T 10 "$url"
fi
echo "[unavailable: neither curl nor wget in container]"
exit 127
'''

# Summarizes <data_dir>/manifest.json inside a container or host directory using only
# aggregate structural counts (never dumping raw tenant IDs, filenames, or event data).
NANOSTORE_MANIFEST_SH = r'''
dir="${1:-/var/lib/nanostore}"
[ -d "$dir" ] || { echo "[data dir not present: $dir]"; exit 1; }
manifest="$dir/manifest.json"
if [ ! -f "$manifest" ]; then
    seg_cnt=$(find "$dir" -maxdepth 2 -name '*.seg' 2>/dev/null | wc -l | tr -d ' ')
    wal_cnt=$(find "$dir" -maxdepth 2 -name '*.wal*' 2>/dev/null | wc -l | tr -d ' ')
    printf 'manifest=absent\nseg_files=%s\nwal_files=%s\n' "$seg_cnt" "$wal_cnt"
    exit 0
fi
cat "$manifest"
'''

NANOSTORE_CATALOG_SQL = (
    "SELECT tier, compaction_level, format, count(*) AS segments, "
    "coalesce(sum(row_count), 0) AS rows, coalesce(sum(bytes), 0) AS bytes, "
    "count(*) FILTER (WHERE tombstoned_at_ms IS NOT NULL) AS tombstoned "
    "FROM nanostore_segments GROUP BY 1, 2, 3 ORDER BY 1, 2, 3"
)


def normalize_storage_engine(raw: str | None) -> str:
    val = (raw or "").strip().lower()
    if val in ("nanostore", "spool", "nano/spool", "nano-spool", "ocsf", "nano-ocsf"):
        return "nanostore"
    if val in ("clickhouse", "ch", "legacy"):
        return "clickhouse"
    return ""


def _matches_any(name: str, markers: tuple) -> bool:
    low = (name or "").lower()
    return any(m in low for m in markers)


def is_nanostore_name(name: str) -> bool:
    return _matches_any(name, NANOSTORE_ANY_MARKERS)


def is_nanostore_ingest_name(name: str) -> bool:
    return _matches_any(name, NANOSTORE_INGEST_MARKERS)


def is_nanostore_compactor_name(name: str) -> bool:
    return _matches_any(name, NANOSTORE_COMPACTOR_MARKERS)


def is_agentlane_name(name: str) -> bool:
    return _matches_any(name, NANOSTORE_AGENTLANE_MARKERS)


def _has_nanostore_compose_only(install_dir: str | None) -> bool:
    if not install_dir or not os.path.isdir(install_dir):
        return False
    if os.path.isfile(os.path.join(install_dir, "docker-compose.opensource.yml")):
        return False
    if os.path.isfile(os.path.join(install_dir, ".nano-role.env")):
        return False
    for rel in (
        "docker-compose.nanostore.yml",
        "docker-compose.nanostore-multivm.yml",
        os.path.join("deploy", "compose", "docker-compose.nanostore.yml"),
        os.path.join("deploy", "compose", "docker-compose.nanostore-multivm.yml"),
    ):
        if os.path.isfile(os.path.join(install_dir, rel)):
            return True
    return False


def detect_storage_engine(
    env: dict | None = None,
    role: dict | None = None,
    containers: list | None = None,
    install_dir: str | None = None,
    explicit: str | None = None,
    urls_given: bool = False,
    helm_values: dict | None = None,
) -> str:
    """Return 'nanostore' (nano/spool) or 'clickhouse'."""
    if explicit and explicit.strip().lower() != "auto":
        return normalize_storage_engine(explicit) or "clickhouse"
    env = env or {}
    role = role or {}
    from_env = normalize_storage_engine(
        env.get("NANO_STORAGE_ENGINE") or role.get("NANO_STORAGE_ENGINE")
        or (os.environ.get("NANO_STORAGE_ENGINE") if not env and not role else "")
    )
    if from_env:
        return from_env
    if isinstance(helm_values, dict):
        ns_val = helm_values.get("nanostore")
        if isinstance(ns_val, dict):
            se = normalize_storage_engine(str(ns_val.get("storageEngine") or ""))
            if se:
                return se
            mode = str(ns_val.get("mode") or "").strip().lower()
            if mode == "pure" or (bool(ns_val.get("enabled")) and not bool(ns_val.get("migrationDualEngine")) and mode not in ("off", "dual", "connector-only")):
                return "nanostore"
    if containers:
        has_ns = any(
            is_nanostore_name(c.get("service", "")) or is_nanostore_name(c.get("name", ""))
            or any(is_nanostore_name(cn) for cn, _img in c.get("containers", []))
            for c in containers
        )
        has_ch = any(
            (c.get("service", "") or "").lower() in ("clickhouse", "vector", "keeper")
            or any(k in (c.get("name", "") or "").lower() for k in ("clickhouse", "vector"))
            or any("clickhouse-server" in img or cn in ("clickhouse", "vector")
                   for cn, img in c.get("containers", []))
            for c in containers
        )
        if has_ns and not has_ch:
            return "nanostore"
        if has_ch and not has_ns:
            return "clickhouse"
    if urls_given:
        return "nanostore"
    if (env.get("NANO_OCSF_DATA_DIR") or "").strip():
        return "nanostore"
    for key in ("NANO_COMPOSE_FILE", "COMPOSE_FILE"):
        if "nanostore" in (env.get(key) or "").lower():
            return "nanostore"
    if _has_nanostore_compose_only(install_dir):
        return "nanostore"
    return "clickhouse"


def detect_nanostore_topology(
    env: dict | None = None,
    containers: list | None = None,
    helm_values: dict | None = None,
) -> str:
    """Return 'multi-vm' or 'single-vm'."""
    if isinstance(helm_values, dict):
        ns_val = helm_values.get("nanostore")
        if isinstance(ns_val, dict):
            topo = str(ns_val.get("topology") or "").strip().lower()
            if "multi" in topo:
                return "multi-vm"
            if "single" in topo:
                return "single-vm"
    env = env or {}
    topo_env = (env.get("NANO_NANOSTORE_TOPOLOGY") or "").strip().lower()
    if "multi" in topo_env:
        return "multi-vm"
    if "single" in topo_env:
        return "single-vm"
    if containers:
        for c in containers:
            names = [c.get("service", ""), c.get("name", "")] + [cn for cn, _ in c.get("containers", [])]
            for nm in names:
                low = (nm or "").lower()
                if any(k in low for k in ("nano-ocsf-ingest", "nanostore-ingest", "compactor", "agentlane", "rustfs")):
                    return "multi-vm"
    if (env.get("NANO_CATALOG_URL") or "").strip():
        return "multi-vm"
    for key in ("NANO_COMPOSE_FILE", "COMPOSE_FILE"):
        if "multivm" in (env.get(key) or "").lower():
            return "multi-vm"
    return "single-vm"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Never follow HTTP redirects (prevents bearer token leakage and redirect SSRF)."""

    def http_error_302(self, req, fp, code, msg, headers):
        raise urllib.error.HTTPError(req.full_url, code, f"redirect refused ({msg})", headers, fp)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def sanitize_url_display(url: str) -> str:
    """Strip any userinfo, query, and fragment from a URL before display or forwarding."""
    raw = (url or "").strip()
    if not raw:
        return ""
    parsed = urllib.parse.urlsplit(raw)
    host = parsed.hostname or ""
    if not host:
        return re.sub(r"(?i)([a-z][a-z0-9+.-]*://)[^@/\s]+@", r"\1", raw.split("?", 1)[0].split("#", 1)[0])
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        port = None
    netloc = f"{host}:{port}" if port else host
    scheme = parsed.scheme or "http"
    path = parsed.path or ""
    return f"{scheme}://{netloc}{path}"


def _scrub_url_credentials(text: str, raw_url: str = "") -> str:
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


def _is_loopback_host(host: str | None) -> bool:
    h = (host or "").strip().lower().strip("[]")
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _sanitize_json_diagnostic(obj, depth: int = 0):
    if depth > 4:
        return "[truncated]"
    if isinstance(obj, dict):
        return {str(k)[:80]: _sanitize_json_diagnostic(v, depth + 1) for k, v in list(obj.items())[:64]}
    if isinstance(obj, list):
        return [_sanitize_json_diagnostic(v, depth + 1) for v in obj[:32]]
    if isinstance(obj, str):
        return obj if len(obj) <= 240 else obj[:240] + " [truncated]"
    return obj


def _format_http_error_body(status: int, body: str) -> str:
    """Preserve JSON diagnostic bodies on non-2xx (e.g. HTTP 503 health/readyz); scrub non-JSON."""
    text = (body or "").strip()
    if text.startswith("{"):
        try:
            doc = json.loads(text)
            if isinstance(doc, dict):
                return json.dumps(_sanitize_json_diagnostic(doc), sort_keys=True)
        except ValueError:
            pass
    if text:
        return f"HTTP {status}: {scrub_payload(text[:400])}"
    return f"HTTP {status}"


def _parse_container_http(rc: int, out: str) -> tuple:
    """Parse NANOSTORE_HTTP_SH output into (ok, http_status_or_None, body_text)."""
    raw = out or ""
    if raw.startswith("[stderr] "):
        stdout, stderr = "", raw[len("[stderr] "):].strip()
    elif "\n[stderr] " in raw:
        stdout, stderr = raw.split("\n[stderr] ", 1)
        stderr = stderr.strip()
    else:
        stdout, stderr = raw, ""
    m = re.search(r"(?:\r?\n)?__HTTP_STATUS__:(\d{3})\s*$", stdout)
    if m:
        status = int(m.group(1))
        body = stdout[:m.start()].strip()
        if rc == 0 and 200 <= status < 300:
            return True, status, body
        if status == 0:
            msg = "\n".join(part for part in (body, stderr) if part).strip()
            return False, None, msg or f"[curl failed, rc={rc}]"
        return False, status, _format_http_error_body(status, body)
    return rc == 0, (200 if rc == 0 else None), raw.strip()


def http_get_text(url: str, bearer_token: str = "", timeout: int = 10, insecure_tls: bool = False) -> tuple:
    """(ok, status_code, body_text). Never logs or returns bearer_token; never follows redirects."""
    parsed = urllib.parse.urlsplit(url or "")
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return False, 0, f"invalid URL scheme: {sanitize_url_display(url)!r}"
    if bearer_token and scheme == "http" and not _is_loopback_host(parsed.hostname):
        return False, 0, f"refused to attach bearer token over plaintext http:// to non-loopback host {parsed.hostname!r}"
    headers = {"Accept": "application/json, text/plain"}
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"
    handlers: list = [_NoRedirectHandler()]
    if scheme == "https" and insecure_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, method="GET", headers=headers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return True, resp.status, resp.read(256 * 1024).decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        body = ""
        try:
            body = err.read(8192).decode("utf-8", "replace")
        except Exception:
            pass
        finally:
            with contextlib.suppress(Exception):
                err.close()
        return False, err.code, _format_http_error_body(err.code, body)
    except (urllib.error.URLError, OSError, ssl.SSLError, ValueError) as err:
        return False, 0, _scrub_url_credentials(f"{type(err).__name__}: {err}", url)


def sanitize_ingest_stats(raw_text: str) -> str:
    """Keep only aggregate numeric ingest counters and top parser counts (no event data)."""
    text = (raw_text or "").strip()
    if not text:
        return "(empty)"
    try:
        doc = json.loads(text)
    except ValueError:
        return scrub_payload(text[:400])
    if not isinstance(doc, dict):
        return scrub_payload(text[:400])
    out: dict = {}
    for key in NANOSTORE_STATS_SCALAR_KEYS:
        val = doc.get(key)
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            out[key] = val
    per_parser = doc.get("per_parser_counts")
    if isinstance(per_parser, dict):
        items = [
            (str(k)[:80], int(v))
            for k, v in per_parser.items()
            if isinstance(v, (int, float)) and not isinstance(v, bool)
        ]
        items.sort(key=lambda kv: (-kv[1], kv[0]))
        out["per_parser_counts_top50"] = {k: v for k, v in items[:50]}
        if len(items) > 50:
            out["per_parser_counts_omitted"] = len(items) - 50
    return json.dumps(out, indent=2, sort_keys=True)


def summarize_nanostore_manifest(raw_text: str, wal_count: int | None = None, wal_bytes: int | None = None) -> str:
    """Summarize manifest.json into aggregate counts/sizes only (no tenant IDs or raw filenames)."""
    text = (raw_text or "").strip()
    if not text:
        return "(empty)"
    if re.match(r"^\[[A-Za-z]", text) or text.startswith("manifest="):
        return text[:1000]
    try:
        doc = json.loads(text)
    except ValueError:
        return f"[unparseable manifest.json ({len(text)} bytes)]"
    if not isinstance(doc, dict):
        return "[unexpected manifest.json root type]"
    segments = doc.get("segments") if isinstance(doc.get("segments"), list) else []
    tier_counts: dict = {}
    tier_bytes: dict = {}
    total_rows = 0
    total_seg_bytes = 0
    total_raw_bytes = 0
    min_ts = None
    max_ts = None
    for seg in segments:
        if not isinstance(seg, dict):
            continue
        tier = str(seg.get("tier") or "unknown").lower()
        tier_counts[tier] = tier_counts.get(tier, 0) + 1
        sb = int(seg.get("segment_file_bytes") or seg.get("bytes") or 0)
        tier_bytes[tier] = tier_bytes.get(tier, 0) + sb
        total_seg_bytes += sb
        total_raw_bytes += int(seg.get("raw_wire_bytes") or 0)
        total_rows += int(seg.get("row_count") or 0)
        lo = seg.get("min_event_time_ms")
        hi = seg.get("max_event_time_ms")
        if isinstance(lo, int) and (min_ts is None or lo < min_ts):
            min_ts = lo
        if isinstance(hi, int) and (max_ts is None or hi > max_ts):
            max_ts = hi
    cold_segments = doc.get("cold_segments") if isinstance(doc.get("cold_segments"), list) else []
    cold_bytes = sum(int(s.get("bytes") or s.get("parquet_bytes") or 0) for s in cold_segments if isinstance(s, dict))
    cold_tier = doc.get("cold_tier") if isinstance(doc.get("cold_tier"), dict) else {}
    lines = [
        f"manifest_version={doc.get('version', '?')}",
        f"writer_version={doc.get('writer_version', '?')}",
        f"generation={doc.get('generation', '?')}",
        f"updated_at_ms={doc.get('updated_at_ms', '?')}",
        f"segments_total={len(segments)}",
        "segments_by_tier=" + (" ".join(f"{k}:{tier_counts[k]}({tier_bytes[k]}B)" for k in sorted(tier_counts)) or "none"),
        f"total_rows={total_rows}",
        f"total_segment_bytes={total_seg_bytes}",
        f"total_raw_wire_bytes={total_raw_bytes}",
        f"cold_segments_total={len(cold_segments)}",
        f"cold_segments_bytes={cold_bytes}",
    ]
    if min_ts is not None and max_ts is not None:
        lines.append(f"event_time_range_ms={min_ts}..{max_ts}")
    if cold_tier:
        provider = cold_tier.get("provider") or cold_tier.get("backend") or "none"
        lines.append(f"cold_tier_provider={provider}")
        for k in ("hot_days", "retention_days", "enabled", "last_sync_status"):
            if k in cold_tier and not isinstance(cold_tier[k], (dict, list)):
                lines.append(f"cold_tier_{k}={cold_tier[k]}")
    if wal_count is not None:
        lines.append(f"wal_files={wal_count}")
    if wal_bytes is not None:
        lines.append(f"wal_bytes={wal_bytes}")
    return "\n".join(lines)


def summarize_agentlane_env(env: dict) -> str:
    """Non-secret Agent Lane config summary (keys matching is_secret_key redacted)."""
    keys = sorted(k for k in (env or {}) if k.startswith("NANO_AGENTLANE_") or k == "NANO_SEARCH_ROLE")
    if not keys:
        return "no NANO_AGENTLANE_* overrides in .env (defaults apply)"
    lines = []
    for key in keys:
        val = env[key]
        if is_secret_key(key):
            val = "[REDACTED]" if val else "[empty]"
        lines.append(f"{key}={val}")
    return "\n".join(lines)


def summarize_disk_pressure(env: dict, health_texts: list) -> str:
    lines = []
    for key in (
        "NANO_OCSF_DISK_HIGH_WATER_PCT", "NANO_OCSF_DISK_LOW_WATER_PCT",
        "NANO_OCSF_DISK_EMERGENCY_PAUSE_PCT", "NANO_OCSF_MAX_DATA_BYTES",
        "NANO_OCSF_MAX_WAL_BYTES", "NANO_OCSF_RETENTION_DAYS", "NANO_RETENTION_DAYS",
    ):
        if key in (env or {}) and env[key]:
            lines.append(f"{key}={env[key]}")
    for label, text in health_texts:
        raw_json = re.sub(r"^HTTP \d+:\s*", "", (text or "").strip())
        try:
            doc = json.loads(raw_json)
        except (ValueError, TypeError):
            continue
        if not isinstance(doc, dict):
            continue
        parts = []
        for field in ("status", "ready", "ingestion_paused", "disk_backpressured",
                      "disk_emergency_paused", "wal_cap_exceeded", "tier0_breaker", "pause_reason"):
            if field in doc:
                parts.append(f"{field}={doc[field]}")
        ns = doc.get("nano_ocsf")
        if isinstance(ns, dict):
            for field in ("segments", "total_rows", "generation", "pressure"):
                if field in ns:
                    parts.append(f"nano_ocsf.{field}={ns[field]}")
        if parts:
            lines.append(f"{label}: " + " ".join(parts))
    return "\n".join(lines) if lines else "no disk pressure telemetry available"


# --------------------------------------------------------------------------------------------
# Compose host collection
# --------------------------------------------------------------------------------------------

GATEWAYS = ("clickhouse-proxy", "app-api-proxy", "ingest-proxy", "postgres-router", "valkey-router")
HAPROXY_STAT = 'echo "show stat" | socat stdio /tmp/haproxy.sock'
VALKEY_TLS = ["--tls", "--insecure", "--cert", "/etc/nano/tls/server.crt", "--key", "/etc/nano/tls/server.key"]
CH_CLIENT_SH = r'''
IFS= read -r password
[ -n "$password" ] || { echo "ClickHouse admin credential is empty" >&2; exit 1; }
umask 077
config=$(mktemp /tmp/nano-support-ch.XXXXXX.xml)
trap 'rm -f -- "$config"' EXIT
escaped=$(printf "%s" "$password" | sed -e "s/&/\\&amp;/g" -e "s/</\\&lt;/g" -e "s/>/\\&gt;/g")
printf "<clickhouse><password>%s</password></clickhouse>\n" "$escaped" > "$config"
clickhouse-client --config-file "$config" --host 127.0.0.1 --user nanosiem_admin \
    --format TSVWithNames --max_execution_time 60 --query "$1"
'''


def parse_inspect(stdout: str) -> dict:
    """{container name: inspect object} from `docker inspect` stdout (JSON only, no stderr)."""
    body = stdout.strip()
    try:
        items = json.loads(body) if body else []
    except ValueError:
        return {}
    return {str(i.get("Name", "")).lstrip("/"): i for i in items if isinstance(i, dict)} \
        if isinstance(items, list) else {}


def format_container_state(item: dict) -> str:
    """The containers.txt block for one container (the same lines the old Go template printed).
    Health is optional: a container without a health check prints `health=`."""
    def g(obj, *keys, default=""):
        for k in keys:
            obj = obj.get(k) if isinstance(obj, dict) else None
        return default if obj is None else obj

    def b(value) -> str:
        return str(value).lower() if isinstance(value, bool) else str(value)

    st = g(item, "State", default={})
    labels = g(item, "Config", "Labels", default={}) or {}
    lines = [f"service={labels.get('com.docker.compose.service', '')} restarts={g(item, 'RestartCount', default=0)} "
             f"oom={b(g(st, 'OOMKilled', default=False))} exit={g(st, 'ExitCode', default=0)} "
             f"started={g(st, 'StartedAt')} finished={g(st, 'FinishedAt')} error={g(st, 'Error')}"]
    health = st.get("Health") if isinstance(st, dict) else None
    if isinstance(health, dict):
        h = f"health={g(health, 'Status')} failing_streak={g(health, 'FailingStreak', default=0)}"
        for entry in health.get("Log") or []:
            if isinstance(entry, dict):
                h += f"\n  {g(entry, 'End')} exit={g(entry, 'ExitCode')} {' '.join(str(g(entry, 'Output')).split())[:200]}"
        lines.append(h)
    else:
        lines.append("health=")
    lines.append(f"mem_limit={g(item, 'HostConfig', 'Memory', default=0)} "
                 f"nano_cpus={g(item, 'HostConfig', 'NanoCpus', default=0)}")
    return "\n".join(lines)


class ComposeHost:
    def __init__(self, install_dir: str, since_s: int, max_log_bytes: int, redact: Redactor,
                 progress=None, engine: str = "auto", endpoints: dict | None = None):
        self.d = install_dir
        self.since_s = since_s
        self.max_log_bytes = max_log_bytes
        self.redact = redact
        self.env = read_env(os.path.join(install_dir, ".env"))
        self.role = read_env(os.path.join(install_dir, ".nano-role.env"))
        self.explicit_engine = engine
        self.endpoints = {k: v for k, v in (endpoints or {}).items() if v}
        self.files: dict = {}
        self.notes: list = []
        self.containers: list = []
        self.install_id = None
        self.progress = progress or (lambda msg: None)
        self.storage_engine = detect_storage_engine(
            env=self.env, role=self.role, install_dir=self.d,
            explicit=self.explicit_engine, urls_given=bool(self.endpoints),
        )
        redact.add_env(self.env)
        redact.add_env(self.role)
        redact.add_env(read_env(os.path.expanduser("~/.nano-admin-credentials")))
        for val in self.endpoints.values():
            # Never leak credentials embedded in any operator-supplied URL (including comma-separated lists).
            for m in re.finditer(r"://[^:/@\s,]*:([^@/\s,]+)@", val):
                pw = m.group(1)
                redact.add(pw, "ENDPOINT_URL_PASSWORD")
                unquoted = urllib.parse.unquote(pw)
                if unquoted != pw:
                    redact.add(unquoted, "ENDPOINT_URL_PASSWORD")
            for item in val.split(","):
                q = urllib.parse.urlsplit(item.strip()).query
                if q:
                    for qk, qv in urllib.parse.parse_qsl(q, keep_blank_values=False):
                        if is_secret_key(qk) or qk.lower() in ("sig", "code"):
                            redact.add(qv, "ENDPOINT_URL_PARAM")

    # -- compose plumbing --
    @property
    def role_split(self) -> bool:
        return bool(self.role)

    @property
    def host_name(self) -> str:
        return self.role.get("NANO_HOST_NAME") or socket.gethostname().split(".", 1)[0]

    def _nanostore_compose_file(self) -> str | None:
        d = self.d
        topo = detect_nanostore_topology(self.env, self.containers)
        candidates = (
            ("deploy/compose/docker-compose.nanostore-multivm.yml", "docker-compose.nanostore-multivm.yml",
             "deploy/compose/docker-compose.nanostore.yml", "docker-compose.nanostore.yml")
            if topo == "multi-vm"
            else ("deploy/compose/docker-compose.nanostore.yml", "docker-compose.nanostore.yml",
                  "deploy/compose/docker-compose.nanostore-multivm.yml", "docker-compose.nanostore-multivm.yml")
        )
        for rel in candidates:
            p = os.path.join(d, rel)
            if os.path.isfile(p):
                return p
        return None

    def compose(self) -> list:
        d = self.d
        envf = ["--env-file", os.path.join(d, ".env")] if os.path.isfile(os.path.join(d, ".env")) else []
        if self.role_split:
            f = os.path.join(d, "deploy/compose/docker-compose.enterprise.yml")
            return ["docker", "compose", "--project-directory", os.path.dirname(f), *envf,
                    "--env-file", os.path.join(d, ".nano-role.env"), "-f", f]
        inplace_nanostore = (
            self.env.get("NANO_STORAGE_INPLACE") == "1"
            or "docker-compose.inplace-nanostore.yml" in self.env.get("NANO_COMPOSE_OVERLAYS", "").split()
        )
        if self.storage_engine == "nanostore" and not inplace_nanostore:
            ns_file = self._nanostore_compose_file()
            if ns_file:
                cmd = ["docker", "compose", "--project-directory", os.path.dirname(ns_file), *envf, "-f", ns_file]
                for overlay in self.env.get("NANO_COMPOSE_OVERLAYS", "").split():
                    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.ya?ml", overlay) and \
                            os.path.isfile(os.path.join(d, overlay)):
                        cmd += ["-f", os.path.join(d, overlay)]
                return cmd
        if os.path.isfile(os.path.join(d, "docker-compose.opensource.yml")):
            cmd = ["docker", "compose", "--project-directory", d, *envf,
                   "-f", os.path.join(d, "docker-compose.opensource.yml")]
            for overlay in self.env.get("NANO_COMPOSE_OVERLAYS", "").split():
                if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.ya?ml", overlay) and \
                        os.path.isfile(os.path.join(d, overlay)):
                    cmd += ["-f", os.path.join(d, overlay)]
            return cmd
        cmd = ["docker", "compose", "--project-directory", d, *envf]
        for name in ("docker-compose.yml", "docker-compose.override.yml"):
            if os.path.isfile(os.path.join(d, name)):
                cmd += ["-f", os.path.join(d, name)]
        return cmd

    def discover(self) -> None:
        rc, out = run(self.compose() + ["ps", "-a", "--format", "json"], timeout=60)
        rows: list = []
        if rc == 0:
            text = out.split("[stderr]")[0].strip()
            try:
                parsed = json.loads(text) if text.startswith("[") else [json.loads(x) for x in text.splitlines() if x.strip()]
                rows = [r for r in parsed if isinstance(r, dict)]
            except ValueError:
                rows = []
        if not rows:
            self.notes.append("compose ps returned no services; fell back to docker ps for nano-* containers")
            rc, out = run(["docker", "ps", "-a", "--filter", "name=^nano", "--format",
                           "{{.Names}}\t{{.Label \"com.docker.compose.service\"}}\t{{.State}}\t{{.Status}}"])
            for line in out.splitlines() if rc == 0 else []:
                parts = line.split("\t")
                if len(parts) >= 3:
                    rows.append({"Name": parts[0], "Service": parts[1] or parts[0], "State": parts[2],
                                 "Status": parts[3] if len(parts) > 3 else ""})
        self.containers = [{"name": r.get("Name", ""), "service": r.get("Service", ""),
                            "state": str(r.get("State", "")), "health": str(r.get("Health", "")),
                            "status": str(r.get("Status", "")), "image": str(r.get("Image", ""))}
                           for r in rows if r.get("Name")]
        self.storage_engine = detect_storage_engine(
            env=self.env, role=self.role, containers=self.containers,
            install_dir=self.d, explicit=self.explicit_engine, urls_given=bool(self.endpoints),
        )

    def container(self, service: str, running: bool = True):
        for c in self.containers:
            if c["service"] == service and (not running or c["state"] == "running"):
                return c["name"]
        return None

    def containers_matching(self, predicate, running: bool = True) -> list:
        return [c for c in self.containers
                if (not running or c["state"] == "running")
                and (predicate(c["service"]) or predicate(c["name"]))]

    def put(self, name: str, text: str) -> None:
        self.files[name] = self.redact(text)

    # -- collectors --
    def host_facts(self) -> None:
        self.progress("host facts")
        default_roles = ("app,ingest,nanostore,postgres (single node)"
                         if self.storage_engine == "nanostore"
                         else "app,ingest,clickhouse,postgres (single node)")
        engine_label = "nanostore (nano/spool)" if self.storage_engine == "nanostore" else "clickhouse"
        t = section("host", f"hostname: {socket.gethostname()}\nnano host name: {self.host_name}\n"
                            f"collected_utc: {utc_now()}\nepoch: {time.time():.3f}\n"
                            f"install_dir: {self.d}\nmode: {'role-split' if self.role_split else 'single-node'}\n"
                            f"storage_engine: {engine_label}\n"
                            f"roles: {self.role.get('NANO_ROLE_PROFILES', default_roles)}")
        for title, cmd in (("uname", ["uname", "-a"]), ("os-release", ["cat", "/etc/os-release"]),
                           ("cpus", ["nproc"]), ("memory", ["free", "-m"]), ("uptime", ["uptime"]),
                           ("time sync", ["timedatectl"]), ("chrony", ["chronyc", "-n", "tracking"]),
                           ("vm.max_map_count", ["sysctl", "-n", "vm.max_map_count"]),
                           ("vm.overcommit_memory", ["sysctl", "-n", "vm.overcommit_memory"]),
                           ("transparent hugepages", ["cat", "/sys/kernel/mm/transparent_hugepage/enabled"]),
                           ("firewall", ["sh", "-c", "for s in firewalld ufw nftables; do printf '%s: ' $s; "
                                                     "systemctl is-active $s 2>/dev/null || echo n/a; done"]),
                           ("docker version", ["docker", "version"]),
                           ("compose version", ["docker", "compose", "version"]),
                           ("docker info", ["docker", "info"])):
            t += section(title, out_of(cmd, timeout=30))
        self.put("host.txt", t)

    def release(self) -> None:
        t = ""
        for key in ("NANO_VERSION", "NANO_EDITION", "NANO_SCHEMA_PROFILE", "NANO_STORAGE_ENGINE",
                    "NANO_STORAGE_INPLACE", "NANO_NANOSTORE_TOPOLOGY", "NANO_OCSF_DATA_DIR",
                    "NANO_COLD_TIER_PROVIDER", "NANO_IMAGE_PREFIX", "NANO_DEPLOYMENT_ID",
                    "NANO_LICENSE_MODE", "AIRGAP_MODE"):
            if key in self.env:
                t += f"{key}={self.env[key]}\n"
        for name in (".nano-edition", ".nano-bundle", ".nano-legacy-layout-restored"):
            p = os.path.join(self.d, name)
            if os.path.isfile(p):
                with open(p, encoding="utf-8", errors="replace") as fh:
                    t += f"{name}: {fh.read(400).strip()}\n"
        for lock in ("images.enterprise.customer.lock", "images.enterprise.lock", "images.lock"):
            p = os.path.join(self.d, lock)
            if os.path.isfile(p):
                with open(p, encoding="utf-8", errors="replace") as fh:
                    t += section(lock, fh.read(20000))
        names = [c["name"] for c in self.containers]
        if names:
            t += section("container images (name, image, image id)", out_of(
                ["docker", "inspect", "--format", "{{.Name}}\t{{.Config.Image}}\t{{.Image}}", *names]))
        self.put("release.txt", t)

    def env_keys(self) -> None:
        self.put("env.txt", describe_env(self.env))
        if self.role:
            self.put("role-env.txt", describe_env(self.role))

    def compose_state(self) -> None:
        self.progress("compose state")
        t = section("compose ps", out_of(self.compose() + ["ps", "-a"], timeout=60))
        # Only this install's containers: other workloads on the host are not ours to report.
        running = [c["name"] for c in self.containers if c["state"] == "running"]
        if running:
            t += section("docker stats", out_of(["docker", "stats", "--no-stream", "--format",
                                                 "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}\t{{.PIDs}}",
                                                 *running], timeout=60))
        self.put("compose.txt", t)
        # Inspect JSON, formatted here. A Go template that touches .State.Health fails
        # on Docker 29 for a container with no health check ("map has no entry for key Health").
        names = [c["name"] for c in self.containers]
        # The raw JSON carries each container's Env (secrets): stdout is only ever parsed, and
        # only stderr (docker's own error text) is written for a container it did not return.
        rc, stdout, stderr = run_split(["docker", "inspect", *names], timeout=60) if names else (0, "[]", "")
        inspected = parse_inspect(stdout)
        state = ""
        for c in self.containers:
            item = inspected.get(c["name"])
            state += section(c["name"], format_container_state(item) if item is not None
                             else (f"[stderr] {stderr.strip()}" if stderr.strip()
                                   else f"[not in docker inspect output, rc={rc}]"))
        self.put("containers.txt", state)

    def disk(self) -> None:
        self.progress("disk and mounts")
        t = ""
        for title, cmd in (("df -hT", ["df", "-hT"]), ("df -i", ["df", "-i"]),
                           ("lsblk", ["lsblk", "-o", "NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,ROTA"]),
                           ("findmnt", ["findmnt", "-rno", "TARGET,SOURCE,FSTYPE,OPTIONS", "-t",
                                        "ext4,xfs,btrfs,zfs,nfs,nfs4,overlay,tmpfs"])):
            t += section(title, out_of(cmd, timeout=30))
        paths: dict = {"install dir": self.d}
        root = out_of(["docker", "info", "--format", "{{.DockerRootDir}}"]).strip().splitlines()
        if root and root[0].startswith("/"):
            paths["docker root"] = root[0]
        project = ""
        if self.containers:
            project = out_of(["docker", "inspect", "--format",
                              "{{index .Config.Labels \"com.docker.compose.project\"}}",
                              self.containers[0]["name"]]).strip().splitlines()[:1]
            project = project[0] if project and re.fullmatch(r"[a-z0-9][a-z0-9_-]*", project[0]) else ""
        rc, vols = run(["docker", "volume", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}"]) \
            if project else (1, "")
        for v in vols.split() if rc == 0 else []:
            mp = out_of(["docker", "volume", "inspect", "--format", "{{.Mountpoint}}", v]).strip()
            if mp.startswith("/"):
                paths[f"volume {v}"] = mp
        for key, value in sorted({**self.env, **self.role}.items()):
            if re.search(r"(_DIR|_PATH|_DATA|_ROOT)$", key) and value.startswith("/") and os.path.isdir(value):
                paths[key] = value
        rows = ["what\tpath\tis_mountpoint\tmount_target\tsource\tfstype\tused\tfree"]
        for label, path in paths.items():
            try:
                is_mp = "yes" if os.path.ismount(path) else "no"
            except OSError:
                is_mp = "unknown"
            mnt = out_of(["findmnt", "-n", "-o", "TARGET,SOURCE,FSTYPE", "-T", path], timeout=10).split()
            mnt = (mnt + ["?", "?", "?"])[:3] if mnt and not mnt[0].startswith("[") else ["?", "?", "?"]
            try:
                u = shutil.disk_usage(path)
                used, free = f"{u.used / 2**30:.1f}G", f"{u.free / 2**30:.1f}G"
            except OSError:
                used = free = "?"
            rows.append("\t".join([label, path, is_mp, *mnt, used, free]))
        t += section("data directories (is each its own mount?)", "\n".join(rows))
        self.put("disk.txt", t)

    def logs(self) -> None:
        self.progress("service logs")
        targets = [c for c in self.containers if not is_excluded(c["service"] or c["name"])]
        if not targets:
            return
        per = max(256 * 1024, self.max_log_bytes // max(1, len(targets)))
        summary = ["container\tservice\tbytes_seen\tbytes_kept\ttruncated\tfilter"]
        for c in targets:
            text, total, truncated = tail_bytes(
                ["docker", "logs", "--timestamps", "--since", f"{self.since_s}s", c["name"]], per)
            data_plane = is_data_plane(c["service"] or c["name"])
            text = filter_data_plane(text) if data_plane else filter_app_log(text)
            text = self.redact(text)
            self.files[f"logs/{c['name']}.log"] = text
            summary.append(f"{c['name']}\t{c['service']}\t{total}\t{len(text.encode())}\t"
                           f"{'yes' if truncated else 'no'}\t{'warn/error only, payload removed' if data_plane else 'full, SQL literals and search text removed'}")
        excluded = [c["name"] for c in self.containers if is_excluded(c["service"] or c["name"])]
        if excluded:
            summary.append(f"\nnot collected (prints customer events): {', '.join(excluded)}")
        self.put("logs/_summary.tsv", "\n".join(summary) + "\n")

    def ch_sql(self, sql: str) -> tuple:
        name = self.container("clickhouse")
        if not name:
            return False, "clickhouse is not running on this host"
        password = self.env.get("CLICKHOUSE_ADMIN_PASSWORD", "")
        if not password:
            return False, "CLICKHOUSE_ADMIN_PASSWORD is not in .env"
        if self.role_split:
            return self._ch_http(sql, password)
        rc, out = run(["docker", "exec", "-i", name, "sh", "-c", CH_CLIENT_SH, "sh", sql],
                      timeout=90, input_text=password + "\n")
        return rc == 0, out

    def _ch_http(self, sql: str, password: str) -> tuple:
        role = self.role
        tls = role.get("NANO_PRIVATE_TLS") == "true"
        address = role.get("NANO_HOST_ADDRESS", "127.0.0.1")
        port = role.get("NANO_CLICKHOUSE_PUBLISH_HTTP_PORT") or role.get("NANO_CLICKHOUSE_HTTP_PORT") or "8123"
        url = f"{'https' if tls else 'http'}://{address}:{port}/?" + urllib.parse.urlencode(
            {"default_format": "TSVWithNames", "max_execution_time": "60"})
        import base64
        auth = base64.b64encode(f"nanosiem_admin:{password}".encode()).decode()
        try:
            ctx = ssl.create_default_context(cafile=role.get("NANO_TLS_CA")) if tls else None
            req = urllib.request.Request(url, data=sql.encode(), method="POST",
                                         headers={"Authorization": "Basic " + auth})
            with urllib.request.urlopen(req, timeout=90, context=ctx) as resp:
                return True, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as err:
            return False, f"HTTP {err.code}: {err.read().decode('utf-8', 'replace')[:300]}"
        except (urllib.error.URLError, OSError, ssl.SSLError, ValueError) as err:
            return False, f"{type(err).__name__}: {err}"

    def clickhouse(self) -> None:
        if self.storage_engine == "nanostore" and not self.container("clickhouse"):
            self.notes.append("clickhouse: skipped (nano/spool engine)")
            self.put("clickhouse.txt", section("clickhouse", "skipped (nano/spool engine)"))
            return
        if not self.container("clickhouse"):
            return
        self.progress("clickhouse diagnostics")
        self.put("clickhouse.txt", collect_clickhouse(self.ch_sql, self.since_s))

    def pg_sql(self, sql: str) -> tuple:
        name = self.container("postgres-ha") or self.container("postgres")
        if not name:
            return False, "postgres is not running on this host"
        user = self.env.get("POSTGRES_USER") or "nanosiem"
        db = self.env.get("POSTGRES_DB") or "nanosiem"
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,62}", user) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,62}", db):
            return False, "unsafe POSTGRES_USER / POSTGRES_DB"
        rc, out = run(["docker", "exec", "-i", name, "psql", "-X", "-q", "-P", "pager=off", "-F", "\t", "-A",
                       f"--username={user}", f"--dbname={db}", "-v", "ON_ERROR_STOP=1",
                       "-c", "SET statement_timeout = '30s'", "-c", sql], timeout=60)
        return rc == 0, out

    def postgres(self) -> None:
        if not (self.container("postgres-ha") or self.container("postgres")):
            return
        self.progress("postgres diagnostics")
        text, self.install_id = collect_postgres(self.pg_sql, self.since_s, storage_engine=self.storage_engine)
        self.put("postgres.txt", text)

    def vector(self) -> None:
        if self.storage_engine == "nanostore" and not self.container("vector"):
            self.notes.append("vector: skipped (nano/spool engine)")
            self.put("vector.txt", section("vector", "skipped (nano/spool engine)"))
            return
        name = self.container("vector")
        if not name:
            return
        self.progress("vector metrics")
        t = section("vector version", out_of(["docker", "exec", name, "vector", "--version"]))
        via = self.container("vector-netns") or name
        rc, out = run(["docker", "exec", via, "sh", "-c", VECTOR_METRICS_SH], timeout=30)
        t += section("internal metrics (errors, discards, buffers, throughput)",
                     filter_vector_metrics(out) if rc == 0 else out)
        self.put("vector.txt", t)

    def _docker_http_status(self, cname: str, port: int, path: str, auth: bool = False) -> tuple:
        rc, out = run(["docker", "exec", cname, "sh", "-c", NANOSTORE_HTTP_SH, "sh",
                       str(port), path, "1" if auth else "0"], timeout=20)
        return _parse_container_http(rc, out)

    def _docker_http(self, cname: str, port: int, path: str, auth: bool = False) -> tuple:
        ok, _status, body = self._docker_http_status(cname, port, path, auth=auth)
        return ok, body

    def _read_host_manifest(self, data_dir: str) -> str | None:
        if not data_dir or not os.path.isdir(data_dir):
            return None
        wal_count = 0
        wal_bytes = 0
        with contextlib.suppress(OSError):
            for entry in os.scandir(data_dir):
                if entry.is_file() and ".wal" in entry.name:
                    wal_count += 1
                    wal_bytes += entry.stat().st_size
        manifest_path = os.path.join(data_dir, "manifest.json")
        if not os.path.isfile(manifest_path):
            seg_count = 0
            with contextlib.suppress(OSError):
                seg_count = sum(1 for e in os.scandir(data_dir) if e.is_file() and e.name.endswith(".seg"))
            return f"manifest=absent\nseg_files={seg_count}\nwal_files={wal_count}\nwal_bytes={wal_bytes}"
        try:
            with open(manifest_path, encoding="utf-8", errors="replace") as fh:
                return summarize_nanostore_manifest(fh.read(32 * 1024 * 1024), wal_count=wal_count, wal_bytes=wal_bytes)
        except OSError as err:
            return f"[unreadable manifest: {err}]"

    def nanostore(self) -> None:
        ns_containers = self.containers_matching(is_nanostore_name, running=False)
        if self.storage_engine != "nanostore" and not ns_containers:
            return
        self.progress("nano/spool (nanostore) diagnostics")
        topo = detect_nanostore_topology(self.env, self.containers)
        data_dir = self.env.get("NANO_OCSF_DATA_DIR") or os.environ.get("NANO_OCSF_DATA_DIR") or ""
        cold_provider = self.env.get("NANO_COLD_TIER_PROVIDER") or ("rustfs" if topo == "multi-vm" else "none")
        engine_info = [
            "storage_engine=nanostore (nano/spool)",
            f"topology={topo}",
            f"inplace_cutover={'true' if self.env.get('NANO_STORAGE_INPLACE') == '1' else 'false'}",
            f"data_dir={data_dir or '/var/lib/nanostore (container default)'}",
            f"cold_tier_provider={cold_provider}",
            f"internal_scheme={self.env.get('NANO_INTERNAL_SCHEME') or 'http'}",
            f"internal_tls_required={self.env.get('NANO_INTERNAL_TLS_REQUIRED') or 'false'}",
        ]
        for k in ("NANO_COLD_TIER_REGION", "NANO_COLD_TIER_HOT_DAYS", "NANO_COLD_TIER_RETENTION_DAYS"):
            if self.env.get(k):
                engine_info.append(f"{k}={self.env[k]}")
        t = section("engine", "\n".join(engine_info))

        health_samples: list = []
        control_token = self.env.get("NANO_INTERNAL_CONTROL_TOKEN") or os.environ.get("NANO_INTERNAL_CONTROL_TOKEN") or ""
        if control_token:
            self.redact.add(control_token, "NANO_INTERNAL_CONTROL_TOKEN")

        # 1. Ingest health, readyz, stats (sanitized)
        ingest_containers = self.containers_matching(is_nanostore_ingest_name, running=True)
        ingest_urls = [u.strip().rstrip("/") for u in (self.endpoints.get("ingest_url") or "").split(",") if u.strip()]
        if ingest_urls:
            for url in ingest_urls:
                disp = sanitize_url_display(url)
                ok_h, _, body_h = http_get_text(f"{url}/health")
                t += section(f"ingest-health ({disp}){'' if ok_h else ' (FAILED)'}", body_h or "(empty)")
                if body_h:
                    health_samples.append((f"ingest {disp}", body_h))
                ok_r, _, body_r = http_get_text(f"{url}/readyz")
                t += section(f"ingest-readyz ({disp}){'' if ok_r else ' (FAILED)'}", body_r or "(empty)")
                if body_r:
                    health_samples.append((f"ingest-readyz {disp}", body_r))
                if control_token:
                    ok_s, _, body_s = http_get_text(f"{url}/stats", bearer_token=control_token)
                    t += section(f"ingest-stats ({disp}){'' if ok_s else ' (FAILED)'}",
                                 sanitize_ingest_stats(body_s) if ok_s else body_s)
                else:
                    t += section(f"ingest-stats ({disp})", "skipped (NANO_INTERNAL_CONTROL_TOKEN not available)")
        elif ingest_containers:
            for c in ingest_containers[:6]:
                cname = c["name"]
                ok_h, body_h = self._docker_http(cname, 18080, "/health")
                t += section(f"ingest-health ({cname}){'' if ok_h else ' (FAILED)'}", body_h or "(empty)")
                if body_h:
                    health_samples.append((f"ingest {cname}", body_h))
                ok_r, body_r = self._docker_http(cname, 18080, "/readyz")
                t += section(f"ingest-readyz ({cname}){'' if ok_r else ' (FAILED)'}", body_r or "(empty)")
                if body_r:
                    health_samples.append((f"ingest-readyz {cname}", body_r))
                ok_s, body_s = self._docker_http(cname, 18080, "/stats", auth=True)
                t += section(f"ingest-stats ({cname}){'' if ok_s else ' (unavailable)'}",
                             sanitize_ingest_stats(body_s) if ok_s else body_s)
        else:
            # Local native fallback (e.g. dev stack on loopback without Docker containers)
            url = f"http://127.0.0.1:{self.env.get('NANO_OCSF_INGEST_PORT') or '18080'}"
            ok_h, _, body_h = http_get_text(f"{url}/health", timeout=5)
            t += section(f"ingest-health ({url}){'' if ok_h else ' (not reachable)'}", body_h or "(empty)")
            if body_h:
                health_samples.append((f"ingest {url}", body_h))
            ok_r, _, body_r = http_get_text(f"{url}/readyz", timeout=5)
            t += section(f"ingest-readyz ({url}){'' if ok_r else ' (not reachable)'}", body_r or "(empty)")
            if body_r:
                health_samples.append((f"ingest-readyz {url}", body_r))
            if control_token:
                ok_s, _, body_s = http_get_text(f"{url}/stats", bearer_token=control_token, timeout=5)
                t += section(f"ingest-stats ({url}){'' if ok_s else ' (unavailable)'}",
                             sanitize_ingest_stats(body_s) if ok_s else body_s)
            else:
                t += section("ingest-stats", "skipped (no ingest container and NANO_INTERNAL_CONTROL_TOKEN not set)")

        # 2. Search health & ready
        search_url = (self.endpoints.get("search_url") or "").strip().rstrip("/")
        search_c = self.container("nanosiem-search") or self.container("nano-search")
        if search_url:
            disp_s = sanitize_url_display(search_url)
            ok_h, _, body_h = http_get_text(f"{search_url}/health")
            t += section(f"search-health ({disp_s}){'' if ok_h else ' (FAILED)'}", body_h or "(empty)")
            if body_h:
                health_samples.append((f"search {disp_s}", body_h))
            ok_r, _, body_r = http_get_text(f"{search_url}/ready")
            t += section(f"search-ready ({disp_s}){'' if ok_r else ' (FAILED)'}", body_r or "(empty)")
            if body_r:
                health_samples.append((f"search-ready {disp_s}", body_r))
        elif search_c:
            ok_h, body_h = self._docker_http(search_c, 3002, "/health")
            t += section(f"search-health ({search_c}){'' if ok_h else ' (FAILED)'}", body_h or "(empty)")
            if body_h:
                health_samples.append((f"search {search_c}", body_h))
            ok_r, body_r = self._docker_http(search_c, 3002, "/ready")
            t += section(f"search-ready ({search_c}){'' if ok_r else ' (FAILED)'}", body_r or "(empty)")
            if body_r:
                health_samples.append((f"search-ready {search_c}", body_r))
        else:
            url = f"http://127.0.0.1:{self.env.get('SEARCH_PORT') or self.env.get('NANO_SEARCH_PORT') or '3002'}"
            ok_h, _, body_h = http_get_text(f"{url}/health", timeout=5)
            t += section(f"search-health ({url}){'' if ok_h else ' (not reachable)'}", body_h or "(empty)")
            if body_h:
                health_samples.append((f"search {url}", body_h))
            ok_r, _, body_r = http_get_text(f"{url}/ready", timeout=5)
            t += section(f"search-ready ({url}){'' if ok_r else ' (not reachable)'}", body_r or "(empty)")
            if body_r:
                health_samples.append((f"search-ready {url}", body_r))

        # 3. API & Jobs health
        for svc_label, ep_key, cnames, port_env, default_port in (
            ("api", "api_url", ("nanosiem-api", "nano-api"), "API_PORT", 3000),
            ("jobs", "jobs_url", ("nanosiem-jobs", "nano-jobs"), "JOBS_PORT", 3001),
        ):
            ep_url = (self.endpoints.get(ep_key) or "").strip().rstrip("/")
            cname = next((self.container(s) for s in cnames if self.container(s)), None)
            if ep_url:
                disp_ep = sanitize_url_display(ep_url)
                ok_h, _, body_h = http_get_text(f"{ep_url}/health")
                t += section(f"{svc_label}-health ({disp_ep}){'' if ok_h else ' (FAILED)'}", body_h or "(empty)")
            elif cname:
                ok_h, body_h = self._docker_http(cname, default_port, "/health")
                t += section(f"{svc_label}-health ({cname}){'' if ok_h else ' (FAILED)'}", body_h or "(empty)")
            elif not self.containers:
                url = f"http://127.0.0.1:{self.env.get(port_env) or default_port}"
                ok_h, _, body_h = http_get_text(f"{url}/health", timeout=5)
                t += section(f"{svc_label}-health ({url}){'' if ok_h else ' (not reachable)'}", body_h or "(empty)")

        # 4. Compactor status (/health only; port 8080 in Compose, fallback 8081/18081/18080)
        compactors = self.containers_matching(is_nanostore_compactor_name, running=False)
        comp_url = (self.endpoints.get("compactor_url") or "").strip().rstrip("/")
        if comp_url:
            disp_comp = sanitize_url_display(comp_url)
            ok_c, _, body_c = http_get_text(f"{comp_url}/health")
            t += section("compactor", f"endpoint={disp_comp} state={'ok' if ok_c else 'failed'}")
            t += section(f"compactor-health ({disp_comp}){'' if ok_c else ' (FAILED)'}", body_c or "(empty)")
        elif compactors:
            lines = []
            comp_health_sections = ""
            for c in compactors:
                lines.append(f"container={c['name']} state={c['state']} status={c['status']}")
                if c["state"] == "running":
                    ok_c, st_c, body_c = False, None, ""
                    for comp_port in (8080, 8081, 18081, 18080):
                        ok_c, st_c, body_c = self._docker_http_status(c["name"], comp_port, "/health")
                        if ok_c or st_c is not None:
                            break
                    comp_health_sections += section(
                        f"compactor-health ({c['name']}){'' if ok_c else ' (FAILED)'}",
                        body_c or "(empty)",
                    )
            t += section("compactor", "\n".join(lines))
            t += comp_health_sections
        else:
            t += section("compactor", "mode=embedded (single-vm --role all)" if topo == "single-vm"
                         else "no compactor container running on this host")

        # 5. Manifest summary & catalog segment counts
        manifest_text = None
        if data_dir and os.path.isdir(data_dir):
            manifest_text = self._read_host_manifest(data_dir)
        elif ingest_containers and topo == "single-vm":
            rc, out = run(["docker", "exec", ingest_containers[0]["name"], "sh", "-c",
                           NANOSTORE_MANIFEST_SH, "sh", data_dir or "/var/lib/nanostore"], timeout=30)
            manifest_text = summarize_nanostore_manifest(out) if rc == 0 else out.strip()
        if manifest_text:
            t += section("manifest-summary", manifest_text)
        else:
            t += section("manifest-summary", "not present locally (multi-vm uses PostgreSQL catalog)"
                         if topo == "multi-vm" else "manifest not readable")
        if self.container("postgres-ha") or self.container("postgres"):
            if _pg_table_exists(self.pg_sql, "public.nanostore_segments"):
                ok_cat, cat_out = self.pg_sql(NANOSTORE_CATALOG_SQL)
                t += section(f"catalog-segments{'' if ok_cat else ' (FAILED)'}", cat_out or "(no rows)")

        # 6. Disk pressure summary
        t += section("disk-pressure", summarize_disk_pressure(self.env, health_samples))

        # 7. Agent Lane status & non-secret config summary
        al_lines = []
        al_json_sections = ""
        al_url = (self.endpoints.get("agentlane_url") or "").strip().rstrip("/")
        al_containers = self.containers_matching(is_agentlane_name, running=False)
        if al_url:
            disp_al = sanitize_url_display(al_url)
            ok_ah, _, body_ah = http_get_text(f"{al_url}/health")
            ok_ar, _, body_ar = http_get_text(f"{al_url}/ready")
            al_lines.append(f"endpoint={disp_al} health={'ok' if ok_ah else 'failed'} ready={'ok' if ok_ar else 'failed'}")
            al_json_sections += section(f"agentlane-health ({disp_al}){'' if ok_ah else ' (FAILED)'}", body_ah or "(empty)")
            al_json_sections += section(f"agentlane-ready ({disp_al}){'' if ok_ar else ' (FAILED)'}", body_ar or "(empty)")
        elif al_containers:
            for c in al_containers:
                al_lines.append(f"container={c['name']} state={c['state']} status={c['status']}")
                if c["state"] == "running":
                    ok_ah, body_ah = self._docker_http(c["name"], 3003, "/health")
                    ok_ar, body_ar = self._docker_http(c["name"], 3003, "/ready")
                    al_json_sections += section(f"agentlane-health ({c['name']}){'' if ok_ah else ' (FAILED)'}", body_ah or "(empty)")
                    al_json_sections += section(f"agentlane-ready ({c['name']}){'' if ok_ar else ' (FAILED)'}", body_ar or "(empty)")
        else:
            al_lines.append("mode=embedded (nanosiem-search --role all)" if topo == "single-vm"
                            else "no dedicated agentlane container on this host")
        al_lines.append(summarize_agentlane_env(self.env))
        t += section("agent-lane", "\n".join(al_lines))
        t += al_json_sections

        self.put("nanostore.txt", t)

    def ha(self) -> None:
        t = ""
        for service in GATEWAYS:
            name = self.container(service)
            if not name:
                continue
            rc, out = run(["docker", "exec", name, "sh", "-c", HAPROXY_STAT], timeout=20)
            t += section(f"haproxy {service} backends", haproxy_summary(out) if rc == 0 else out)
        pg = self.container("postgres-ha")
        if pg:
            t += section("patroni", out_of(["docker", "exec", pg, "patronictl", "-c", "/run/patroni/patroni.yml",
                                            "list"], timeout=30))
            t += section("patroni history", out_of(["docker", "exec", pg, "patronictl", "-c",
                                                    "/run/patroni/patroni.yml", "history"], timeout=30)[-4000:])
        etcd = self.container("etcd")
        if etcd:
            base = ["docker", "exec", etcd, "/usr/local/bin/etcdctl", "--endpoints=https://127.0.0.1:2379",
                    "--cacert=/etc/nano/tls/ca.crt", "--cert=/etc/nano/tls/server.crt",
                    "--key=/etc/nano/tls/server.key", "--insecure-skip-tls-verify", "--command-timeout=5s"]
            t += section("etcd endpoint status", out_of(base + ["endpoint", "status", "--cluster", "-w", "table"]))
            t += section("etcd endpoint health", out_of(base + ["endpoint", "health", "--cluster", "-w", "table"]))
        sentinel = self.container("valkey-sentinel")
        if sentinel:
            base = ["docker", "exec", sentinel, "valkey-cli", *VALKEY_TLS, "-p", "26379"]
            t += section("sentinel master", out_of(base + ["sentinel", "get-master-addr-by-name", "nano"]))
            t += section("sentinel ckquorum", out_of(base + ["sentinel", "ckquorum", "nano"]))
            t += section("sentinel replicas", sentinel_summary(out_of(base + ["sentinel", "replicas", "nano"])))
        valkey = self.container("valkey-ha")
        if valkey:
            t += section("valkey-ha role", out_of(["docker", "exec", valkey, "valkey-cli", *VALKEY_TLS,
                                                   "-p", "6379", "role"]))
        for service in ("dragonfly", "valkey", "redis"):
            name = self.container(service)
            if name:
                t += section(f"{service} replication", out_of(
                    ["docker", "exec", name, "sh", "-c",
                     "(valkey-cli -p 6379 info replication || redis-cli -p 6379 info replication) 2>&1 | head -20"]))
        keeper = self.container("keeper")
        if keeper:
            t += section("keeper mntr", out_of(["docker", "exec", keeper, "sh", "-c",
                                                "echo mntr | (nc -w 3 127.0.0.1 9181 || true) 2>&1 | head -40"]))
        elif self.storage_engine == "nanostore":
            self.notes.append("keeper: skipped (nano/spool engine)")
        if t:
            self.put("ha.txt", t)

    def cluster_health(self) -> bool:
        """Run this install's cluster-health check. False when no copy is on this host."""
        if not self.role_split and self.storage_engine != "nanostore":
            return True
        for path in cluster_health_candidates(self.d):
            self.progress("cluster health")
            cmd = [sys.executable or "python3", "-I", path, "--install-dir", self.d]
            if self.storage_engine == "nanostore":
                cmd += ["--engine", "nanostore"]
                if not self.containers:
                    cmd.append("--no-docker")
                for flag, key in (("--ingest-url", "ingest_url"), ("--search-url", "search_url"),
                                  ("--api-url", "api_url"), ("--jobs-url", "jobs_url"),
                                  ("--compactor-url", "compactor_url"), ("--agentlane-url", "agentlane_url")):
                    if self.endpoints.get(key):
                        raw_val = self.endpoints[key]
                        if key == "ingest_url":
                            sanitized = ",".join(
                                sanitize_url_display(u) for u in raw_val.split(",") if u.strip()
                            )
                        else:
                            sanitized = sanitize_url_display(raw_val)
                        if sanitized:
                            cmd += [flag, sanitized]
            self.put("cluster-health.txt", out_of(cmd, timeout=300))
            return True
        return False

    def collect(self) -> dict:
        self.discover()
        for step in (self.host_facts, self.release, self.env_keys, self.compose_state, self.disk,
                     self.postgres, self.clickhouse, self.vector, self.nanostore, self.ha):
            try:
                step()
            except Exception as err:  # one failed collector never loses the rest
                self.notes.append(f"{step.__name__}: {type(err).__name__}: {err}")
        if not self.cluster_health():
            self.notes.append("cluster-health: no copy on this host")
        try:
            self.logs()
        except Exception as err:
            self.notes.append(f"logs: {type(err).__name__}: {err}")
        meta = {"host": self.host_name, "hostname": socket.gethostname(), "epoch": time.time(),
                "mode": "role-split" if self.role_split else "single-node",
                "storage_engine": self.storage_engine,
                "roles": self.role.get("NANO_ROLE_PROFILES", ""), "install_id": self.install_id,
                "version": self.env.get("NANO_VERSION", ""), "edition": self.env.get("NANO_EDITION", ""),
                "notes": self.notes}
        self.files["host.json"] = self.redact(json.dumps(meta, indent=2)) + "\n"
        return self.files


def script_dir() -> str:
    path = str(globals().get("__file__", ""))
    return os.path.dirname(os.path.abspath(path)) if path and not path.startswith("<") else ""


def cluster_health_candidates(install_dir: str) -> list:
    """The install's shipped copy first, then a copy beside this script (the nano-deploy skill)."""
    here = script_dir()
    paths = [os.path.join(install_dir, "scripts", "nano-cluster-health")]
    if here:
        paths += [os.path.join(here, "nano-cluster-health"), os.path.join(here, "cluster-health.py")]
    return [p for p in paths if os.path.isfile(p)]


def haproxy_summary(text: str) -> str:
    lines = text.splitlines()
    if not lines or not lines[0].startswith("# "):
        return text[:4000]
    import csv
    reader = csv.DictReader(io.StringIO("\n".join([lines[0][2:]] + lines[1:])))
    out = ["backend\tserver\tstatus\tcheck\tlast_change_s\tdowntime_s\tsessions\tactive\tbackup"]
    for rec in reader:
        if rec.get("type") in ("1", "2"):
            out.append("\t".join(rec.get(k, "") or "" for k in
                                 ("pxname", "svname", "status", "check_status", "lastchg", "downtime", "scur",
                                  "act", "bck")))
    return "\n".join(out)


def sentinel_summary(text: str) -> str:
    keep = {"name", "ip", "port", "flags", "master-link-status", "slave-repl-offset", "role-reported"}
    lines = [x.strip() for x in text.splitlines()]
    out, i = [], 0
    while i + 1 < len(lines):
        if lines[i] in keep:
            out.append(f"{lines[i]}={lines[i + 1]}")
            i += 2
        else:
            i += 1
    return "\n".join(out) or text[:2000]


# --------------------------------------------------------------------------------------------
# Inventory (role-split) and remote hosts
# --------------------------------------------------------------------------------------------

SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
SAFE_ADDR = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}$")


def load_inventory(path: str, install_dir: str) -> list:
    """[{name, address, ssh_user, ssh_port, ssh_identity, roles}] from a v1 host inventory."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    raw = None
    if text.lstrip().startswith("{"):
        raw = json.loads(text)
    else:
        renderer = os.path.join(install_dir, "deploy", "compose", "render-inventory.py")
        if not os.path.isfile(renderer):
            raise ValueError("YAML inventory needs deploy/compose/render-inventory.py (enterprise bundle)")
        import importlib.util
        spec = importlib.util.spec_from_file_location("nano_inventory_support", renderer)
        if spec is None or spec.loader is None:
            raise ValueError("cannot load the inventory parser")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        raw = module._parse_yaml_subset(text)
    if not isinstance(raw, dict) or not isinstance(raw.get("hosts"), list):
        raise ValueError("inventory has no hosts list")
    cluster = raw.get("cluster") if isinstance(raw.get("cluster"), dict) else {}
    hosts = []
    for h in raw["hosts"]:
        if not isinstance(h, dict):
            continue
        name, address = str(h.get("name", "")), str(h.get("address", ""))
        user = h.get("ssh_user", cluster.get("ssh_user"))
        port = h.get("ssh_port", cluster.get("ssh_port", 22))
        identity = h.get("ssh_identity", cluster.get("ssh_identity"))
        if not SAFE_NAME.match(name) or not SAFE_ADDR.match(address):
            raise ValueError(f"inventory host {name!r} has an invalid name or address")
        if user is not None and not SAFE_NAME.match(str(user)):
            raise ValueError(f"inventory host {name} has an invalid ssh_user")
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError(f"inventory host {name} has an invalid ssh_port")
        if identity is not None and not (isinstance(identity, str) and identity.startswith("/")):
            raise ValueError(f"inventory host {name} ssh_identity must be an absolute path")
        hosts.append({"name": name, "address": address, "ssh_user": user, "ssh_port": port,
                      "ssh_identity": identity, "roles": [str(r) for r in h.get("roles") or []]})
    return hosts


def ssh_command(host: dict) -> list:
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-p", str(host["ssh_port"])]
    if host.get("ssh_identity"):
        cmd += ["-i", host["ssh_identity"]]
    target = f"{host['ssh_user']}@{host['address']}" if host.get("ssh_user") else host["address"]
    return cmd + [target]


def probe_clock(host: dict) -> dict:
    t0 = time.time()
    rc, out = run(ssh_command(host) + ["python3 -c 'import time; print(repr(time.time()))'"], timeout=30)
    t1 = time.time()
    try:
        remote = float(out.split("[stderr]")[0].strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"ok": False, "detail": out.strip()[:200]}
    return {"ok": True, "skew_s": round(remote - (t0 + t1) / 2, 3), "rtt_s": round(t1 - t0, 3)}


def safe_member(name: str) -> bool:
    return bool(name) and not name.startswith("/") and ".." not in name.split("/") and "\\" not in name


def collect_remote(host: dict, script: bytes, args, remote_install_dir: str, redact: Redactor) -> tuple:
    """Stream this script to the host; returns ({path: text}, error or None)."""
    remote = ["python3", "-I", "-", "--host-archive", "--install-dir", remote_install_dir,
              "--since", f"{args.since}s", "--max-log-mb", str(args.max_log_mb)]
    if getattr(args, "engine", "auto") != "auto":
        remote += ["--engine", args.engine]
    try:
        proc = subprocess.run(ssh_command(host) + [shlex.join(remote)], input=script, capture_output=True,
                              timeout=SSH_HOST_TIMEOUT)
    except subprocess.TimeoutExpired:
        return {}, f"timed out after {SSH_HOST_TIMEOUT}s"
    except OSError as err:
        return {}, f"ssh failed: {err}"
    if proc.returncode != 0:
        tail = proc.stderr.decode("utf-8", "replace").strip().splitlines()[-3:]
        return {}, f"exit {proc.returncode}: {' | '.join(tail)[:400]}"
    files: dict = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r:gz") as tar:
            for m in tar.getmembers():
                if not m.isfile() or not safe_member(m.name) or m.size > 64 * 2**20:
                    continue
                fh = tar.extractfile(m)
                if fh is not None:
                    # Re-redacted with THIS host's secrets too (the .env is shared cluster-wide).
                    files[m.name] = redact(fh.read().decode("utf-8", "replace"))
    except (tarfile.TarError, OSError) as err:
        return {}, f"unreadable host archive: {err}"
    return files, None


def remote_cluster_health(host: dict, script_path: str, remote_install_dir: str) -> str:
    with open(script_path, "rb") as fh:
        source = fh.read()
    try:
        proc = subprocess.run(ssh_command(host) + [shlex.join(["python3", "-I", "-", "--install-dir",
                                                               remote_install_dir])],
                              input=source, capture_output=True, timeout=300)
        return proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
    except (subprocess.TimeoutExpired, OSError) as err:
        return f"[failed: {err}]\n"


# --------------------------------------------------------------------------------------------
# Kubernetes (Helm) collection
# --------------------------------------------------------------------------------------------

# Helm values are camelCase: `azureKey` ends in the word "Key", `monkey` does not.
_VALUES_SECRET_KEY = re.compile(r"(?i:password|secret|token|apikey|api_key|privatekey|licen[cs]e|connectionstring"
                                r"|accesskeyid|(^|[._-])key$)|[a-z0-9]Keys?$")
# Names of things, not secrets: a Secret's name or data key, a Kubernetes topology key.
_VALUES_EXEMPT_KEY = re.compile(r"(?i)(secretname|existingsecret|secretref|name|enabled|create"
                                r"|dsnkey|topologykey|secretkeyref)$")
_B64_RE = re.compile(r"^[A-Za-z0-9+/_-]{40,}={0,2}$")


def looks_like_pem(value) -> bool:
    """PEM text, or base64 that decodes to a PEM block (`LS0tLS1CRUdJTi...` = '-----BEGIN')."""
    if not isinstance(value, str):
        return False
    v = value.strip()
    if "-----BEGIN" in v or v.startswith("LS0tLS1CRUdJTi"):
        return True
    compact = re.sub(r"\s+", "", v)
    if _B64_RE.match(compact):
        import base64
        import binascii
        try:
            padded = compact + "=" * (-len(compact) % 4)
            decoded = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=False)
        except (binascii.Error, ValueError):
            return False
        return b"-----BEGIN" in decoded[:64]
    return False


def _secret_values_key(k: str) -> bool:
    return (is_secret_key(k) or bool(_VALUES_SECRET_KEY.search(k))) and not _VALUES_EXEMPT_KEY.search(k)


def redact_values(obj, path: str = ""):
    """Helm values with every secret-looking value removed: secret-named keys, Kubernetes
    `{name, value}` env items whose NAME is secret (extraEnv), and anything PEM-shaped."""
    if isinstance(obj, dict):
        name = obj.get("name")
        env_item = isinstance(name, str) and "value" in obj and (
            is_secret_key(name) or bool(_VALUES_SECRET_KEY.search(name)))
        out = {}
        for key, value in obj.items():
            k = str(key)
            scalar = not isinstance(value, (dict, list))
            if scalar and value not in (None, "", False) and (
                    (env_item and k == "value") or _secret_values_key(k) or looks_like_pem(value)):
                out[k] = "[REDACTED]"
            else:
                out[k] = redact_values(value, f"{path}.{k}")
        return out
    if isinstance(obj, list):
        return [redact_values(v, path) for v in obj]
    return obj


class Kubernetes:
    def __init__(self, args, redact: Redactor, progress):
        self.args = args
        self.redact = redact
        self.progress = progress
        self.files: dict = {}
        self.notes: list = []
        self.install_id = None
        base = ["kubectl"]
        if args.context:
            base += ["--context", args.context]
        self.kube = base
        self.ns = base + ["-n", args.namespace]
        self.helm = ["helm"] + (["--kube-context", args.context] if args.context else []) + ["-n", args.namespace]
        self.pods: list = []
        self.helm_values: dict = {}
        self.storage_engine = detect_storage_engine(explicit=getattr(args, "engine", "auto"))
        self._proxy_unavailable = False

    def put(self, name: str, text: str) -> None:
        self.files[name] = self.redact(text)

    def cluster(self) -> None:
        self.progress("cluster state")
        engine_label = "nanostore (nano/spool)" if self.storage_engine == "nanostore" else "clickhouse"
        t = section("collected", f"collected_utc: {utc_now()}\nnamespace: {self.args.namespace}\n"
                                 f"release: {self.args.release}\nstorage_engine: {engine_label}")
        checks = [
            ("kubectl version", self.kube + ["version"]),
            ("helm version", ["helm", "version"]),
            ("nodes", self.kube + ["get", "nodes", "-o", "wide"]),
            ("node usage", self.kube + ["top", "nodes"]),
            ("pod usage", self.ns + ["top", "pods", "--containers"]),
            ("workloads", self.ns + ["get", "deploy,sts,ds,job,cronjob,hpa,pdb", "-o", "wide"]),
            ("pods", self.ns + ["get", "pods", "-o", "wide"]),
            ("services and routes", self.ns + ["get", "svc,endpoints,ingress", "-o", "wide"]),
            ("storage", self.ns + ["get", "pvc", "-o", "wide"]),
            ("storage classes", self.kube + ["get", "storageclass"]),
            ("configmaps", self.ns + ["get", "configmap"]),
            ("secrets (names and types only)", self.ns + ["get", "secret", "-o",
                                                          "custom-columns=NAME:.metadata.name,TYPE:.type"]),
        ]
        for title, cmd in checks:
            t += section(title, out_of(cmd, timeout=60))
        if self.storage_engine == "nanostore":
            t += section("clickhouse resources", "skipped (nano/spool engine)")
        else:
            t += section("clickhouse resources", out_of(
                self.ns + ["get", "clickhouseinstallations,clickhousekeeperinstallations,"
                           "clickhouseclusters,keeperclusters", "-o", "wide"], timeout=60))
        self.put("cluster.txt", t)
        self.put("events.txt", out_of(self.ns + ["get", "events", "--sort-by=.lastTimestamp"], timeout=60))
        self.put("describe-pods.txt", out_of(self.ns + ["describe", "pods"], timeout=120))
        self.put("describe-workloads.txt", out_of(self.ns + ["describe", "deploy,sts"], timeout=120))
        self.put("describe-nodes.txt", out_of(self.kube + ["describe", "nodes"], timeout=120))

    def helm_release(self) -> None:
        self.progress("helm release")
        t = section("releases", out_of(self.helm + ["list", "-a"]))
        t += section("history", out_of(self.helm + ["history", self.args.release, "--max", "20"]))
        t += section("status", out_of(self.helm + ["status", self.args.release]))
        rc, out = run(self.helm + ["get", "values", self.args.release, "-a", "-o", "json"], timeout=60)
        if rc == 0:
            try:
                values = redact_values(json.loads(out.split("[stderr]")[0]))
                if isinstance(values, dict):
                    self.helm_values = values
                t += section("values (secrets removed)", json.dumps(values, indent=2, sort_keys=True))
            except ValueError:
                t += section("values", "[unparseable; omitted]")
        else:
            t += section("values", out[:400])
        self.put("helm.txt", t)

    def discover(self) -> None:
        rc, out = run(self.ns + ["get", "pods", "-o", "json"], timeout=60)
        if rc != 0:
            self.notes.append(f"cannot list pods: {out.strip()[:200]}")
            return
        try:
            items = json.loads(out.split("[stderr]")[0]).get("items", [])
        except ValueError:
            items = []
        for item in items:
            name = item.get("metadata", {}).get("name", "")
            spec = item.get("spec", {})
            statuses = {s.get("name"): s for s in item.get("status", {}).get("containerStatuses", []) or []}
            containers = [(c.get("name"), c.get("image", "")) for c in spec.get("containers", [])]
            inits = [(c.get("name"), c.get("image", "")) for c in spec.get("initContainers", []) or []]
            self.pods.append({"name": name, "phase": item.get("status", {}).get("phase", ""),
                              "containers": containers, "inits": inits,
                              "restarts": {k: int(v.get("restartCount", 0)) for k, v in statuses.items()}})
        self.storage_engine = detect_storage_engine(
            containers=self.pods, explicit=getattr(self.args, "engine", "auto"),
            helm_values=self.helm_values,
        )

    def logs(self) -> None:
        self.progress("pod logs")
        pairs = [(p, c, img, init) for p in self.pods for (c, img), init in
                 [((c, img), False) for c, img in p["containers"]] + [((c, img), True) for c, img in p["inits"]]]
        pairs = [x for x in pairs if not is_excluded(x[0]["name"]) and not is_excluded(x[1])]
        if not pairs:
            return
        per = max(256 * 1024, self.args.max_log_mb * 2**20 // max(1, len(pairs)))
        summary = ["pod\tcontainer\tbytes_kept\tfilter"]
        for pod, cname, image, init in pairs:
            # In a single-VM nanostore pod, api/search/jobs share the pod with nano-spool:
            # classify by container name when the pod holds multiple containers.
            if len(pod["containers"]) > 1 and "nanostore-single" in pod["name"].lower():
                data_plane = is_data_plane(cname) or "clickhouse-server" in image
            else:
                data_plane = is_data_plane(pod["name"]) or is_data_plane(cname) or "clickhouse-server" in image
            for previous in ([False, True] if pod["restarts"].get(cname, 0) > 0 else [False]):
                cmd = self.ns + ["logs", pod["name"], "-c", cname, "--timestamps", f"--since={self.args.since}s",
                                 f"--limit-bytes={per * 2}"] + (["--previous"] if previous else [])
                text, _total, _trunc = tail_bytes(cmd, per, timeout=120)
                text = filter_data_plane(text) if data_plane else filter_app_log(text)
                text = self.redact(text)
                suffix = ".previous" if previous else ""
                self.files[f"logs/{pod['name']}/{cname}{suffix}.log"] = text
                summary.append(f"{pod['name']}\t{cname}{suffix}\t{len(text.encode())}\t"
                               f"{'warn/error only, payload removed' if data_plane else 'full, SQL literals removed'}")
        self.put("logs/_summary.tsv", "\n".join(summary) + "\n")

    def _pods_like(self, predicate) -> list:
        return [p for p in self.pods if p["phase"] == "Running" and predicate(p)]

    def _pod_http(self, pod_name: str, cname: str, port: int, path: str, auth: bool = False) -> tuple:
        proxy_tried = False
        proxy_rc = 0
        proxy_err = ""
        if not auth and not self._proxy_unavailable:
            proxy_tried = True
            proxy_rc, out = run(self.kube + ["get", "--raw", f"/api/v1/namespaces/{self.args.namespace}/pods/"
                                             f"{pod_name}:{port}/proxy{path}"], timeout=5)
            if proxy_rc == 0 and out.strip():
                return True, out.strip()
            proxy_err = out
        rc, out = run(self.ns + ["exec", pod_name, "-c", cname, "--", "sh", "-c",
                                 NANOSTORE_HTTP_SH, "sh", str(port), path, "1" if auth else "0"], timeout=20)
        ok, _status, body = _parse_container_http(rc, out)
        # If the apiserver pod-proxy failed (non-zero rc, e.g. Dataplane V2 / NetworkPolicy
        # drops konnectivity-agent traffic or pods/proxy RBAC is absent) while direct exec
        # succeeded, latch fast-fallback so remaining probes skip the proxy timeout.
        if proxy_tried and proxy_rc != 0 and ok:
            self._proxy_unavailable = True
        elif proxy_tried and not ok and proxy_err.strip():
            body = f"pod proxy: {proxy_err.strip()}\nexec: {body}"
        return ok, body

    def _nanostore_k8s(self, pg_sql) -> None:
        ns_pods = self._pods_like(lambda p: is_nanostore_name(p["name"])
                                  or any(is_nanostore_name(c) for c, _img in p["containers"]))
        if self.storage_engine != "nanostore" and not ns_pods:
            return
        self.progress("nano/spool (nanostore) diagnostics")
        topo = detect_nanostore_topology(containers=self.pods, helm_values=self.helm_values)
        ns_val = self.helm_values.get("nanostore") if isinstance(self.helm_values.get("nanostore"), dict) else {}
        obj_store = ns_val.get("objectStore") if isinstance(ns_val.get("objectStore"), dict) else {}
        t = section("engine", "\n".join([
            "storage_engine=nanostore (nano/spool)",
            f"topology={topo}",
            f"helm_nanostore_mode={ns_val.get('mode') or ('pure' if ns_val.get('enabled') else 'auto')}",
            f"cold_tier_provider={obj_store.get('provider') or ('rustfs' if topo == 'multi-vm' else 'none')}",
        ]))
        health_samples: list = []

        # Ingest pods
        ingest_pods = self._pods_like(lambda p: any(is_nanostore_ingest_name(c) for c, _img in p["containers"])
                                      or is_nanostore_ingest_name(p["name"]))
        for pod in ingest_pods[:6]:
            cname = next((c for c, _img in pod["containers"] if is_nanostore_ingest_name(c)), pod["containers"][0][0])
            ok_h, body_h = self._pod_http(pod["name"], cname, 18080, "/health")
            t += section(f"ingest-health ({pod['name']}){'' if ok_h else ' (FAILED)'}", body_h or "(empty)")
            if body_h:
                health_samples.append((f"ingest {pod['name']}", body_h))
            ok_r, body_r = self._pod_http(pod["name"], cname, 18080, "/readyz")
            t += section(f"ingest-readyz ({pod['name']}){'' if ok_r else ' (FAILED)'}", body_r or "(empty)")
            if body_r:
                health_samples.append((f"ingest-readyz {pod['name']}", body_r))
            ok_s, body_s = self._pod_http(pod["name"], cname, 18080, "/stats", auth=True)
            t += section(f"ingest-stats ({pod['name']}){'' if ok_s else ' (unavailable)'}",
                         sanitize_ingest_stats(body_s) if ok_s else body_s)

        # Search pods
        search_pods = self._pods_like(lambda p: any(c in ("search", "nanosiem-search", "nano-search") for c, _img in p["containers"]))
        for pod in search_pods[:4]:
            cname = next((c for c, _img in pod["containers"] if c in ("search", "nanosiem-search", "nano-search")),
                         pod["containers"][0][0])
            ok_h, body_h = self._pod_http(pod["name"], cname, 3002, "/health")
            t += section(f"search-health ({pod['name']}){'' if ok_h else ' (FAILED)'}", body_h or "(empty)")
            if body_h:
                health_samples.append((f"search {pod['name']}", body_h))
            ok_r, body_r = self._pod_http(pod["name"], cname, 3002, "/ready")
            t += section(f"search-ready ({pod['name']}){'' if ok_r else ' (FAILED)'}", body_r or "(empty)")
            if body_r:
                health_samples.append((f"search-ready {pod['name']}", body_r))

        # Compactor pods (/health only; port from values.nanostore.compactor.port, default 18081)
        comp_cfg = ns_val.get("compactor") if isinstance(ns_val.get("compactor"), dict) else {}
        try:
            comp_port = int(comp_cfg.get("port") or 18081)
        except (TypeError, ValueError):
            comp_port = 18081
        comp_pods = [p for p in self.pods if is_nanostore_compactor_name(p["name"])
                     or any(is_nanostore_compactor_name(c) for c, _img in p["containers"])]
        if comp_pods:
            lines = []
            comp_health_sections = ""
            for pod in comp_pods[:4]:
                lines.append(f"pod={pod['name']} phase={pod['phase']} restarts={pod['restarts']}")
                if pod["phase"] == "Running":
                    cname = next((c for c, _img in pod["containers"] if is_nanostore_compactor_name(c)),
                                 pod["containers"][0][0])
                    ok_c, body_c = self._pod_http(pod["name"], cname, comp_port, "/health")
                    comp_health_sections += section(
                        f"compactor-health ({pod['name']}){'' if ok_c else ' (FAILED)'}",
                        body_c or "(empty)",
                    )
            t += section("compactor", "\n".join(lines))
            t += comp_health_sections
        else:
            t += section("compactor", "mode=embedded (single-vm --role all)" if topo == "single-vm"
                         else "no compactor pod present")

        # Manifest / catalog summary
        if topo == "single-vm" and ingest_pods:
            pod = ingest_pods[0]
            cname = next((c for c, _img in pod["containers"] if is_nanostore_ingest_name(c)), pod["containers"][0][0])
            rc, out = run(self.ns + ["exec", pod["name"], "-c", cname, "--", "sh", "-c",
                                     NANOSTORE_MANIFEST_SH, "sh", "/var/lib/nanostore"], timeout=30)
            t += section("manifest-summary", summarize_nanostore_manifest(out) if rc == 0 else out.strip())
        elif pg_sql is not None and _pg_table_exists(pg_sql, "public.nanostore_segments"):
            ok_cat, cat_out = pg_sql(NANOSTORE_CATALOG_SQL)
            t += section(f"catalog-segments{'' if ok_cat else ' (FAILED)'}", cat_out or "(no rows)")
        else:
            t += section("manifest-summary", "not collected (no single-vm ingest pod or nanostore_segments table)")

        t += section("disk-pressure", summarize_disk_pressure({}, health_samples))

        # Agent Lane pods & config
        al_pods = [p for p in self.pods if is_agentlane_name(p["name"])
                   or any(is_agentlane_name(c) for c, _img in p["containers"])]
        al_lines = []
        al_json_sections = ""
        if al_pods:
            for pod in al_pods[:4]:
                al_lines.append(f"pod={pod['name']} phase={pod['phase']} restarts={pod['restarts']}")
                if pod["phase"] == "Running":
                    cname = next((c for c, _img in pod["containers"] if is_agentlane_name(c)),
                                 pod["containers"][0][0])
                    ok_ah, body_ah = self._pod_http(pod["name"], cname, 3003, "/health")
                    ok_ar, body_ar = self._pod_http(pod["name"], cname, 3003, "/ready")
                    al_json_sections += section(f"agentlane-health ({pod['name']}){'' if ok_ah else ' (FAILED)'}", body_ah or "(empty)")
                    al_json_sections += section(f"agentlane-ready ({pod['name']}){'' if ok_ar else ' (FAILED)'}", body_ar or "(empty)")
        else:
            al_lines.append("mode=embedded (single-vm search --role all)" if topo == "single-vm"
                            else "no dedicated agentlane pod present")
        for key in ("agentLane", "agentlane"):
            if key in self.helm_values:
                al_lines.append(f"helm.{key}={json.dumps(self.helm_values[key], sort_keys=True)}")
        t += section("agent-lane", "\n".join(al_lines))
        t += al_json_sections

        self.put("nanostore.txt", t)

    def databases(self) -> None:
        ch = self._pods_like(lambda p: any("clickhouse-server" in img or c == "clickhouse"
                                           for c, img in p["containers"]) and "keeper" not in p["name"])
        if self.storage_engine == "nanostore" and not ch:
            self.notes.append("clickhouse: skipped (nano/spool engine)")
            self.put("clickhouse.txt", section("clickhouse", "skipped (nano/spool engine)"))
        else:
            for pod in ch[:6]:
                self.progress(f"clickhouse {pod['name']}")
                cname = next((c for c, img in pod["containers"] if "clickhouse-server" in img or c == "clickhouse"),
                             pod["containers"][0][0])

                def ch_sql(sql: str, pod=pod, cname=cname) -> tuple:
                    script = 'printf "%s\\n" "$CLICKHOUSE_ADMIN_PASSWORD" | sh -c "$0" sh "$1"'
                    rc, out = run(self.ns + ["exec", pod["name"], "-c", cname, "--", "sh", "-c", script,
                                             CH_CLIENT_SH, sql], timeout=90)
                    return rc == 0, out
                self.put(f"clickhouse/{pod['name']}.txt", collect_clickhouse(ch_sql, self.args.since))
        pg = self._pods_like(lambda p: "postgres" in p["name"] and any("postgres" in img for _c, img in p["containers"]))
        pg_sql_fn = None
        if pg:
            pod = pg[0]
            cname = next((c for c, img in pod["containers"] if "postgres" in img), pod["containers"][0][0])

            def pg_sql(sql: str) -> tuple:
                script = ('psql -X -q -P pager=off -F "$(printf "\\t")" -A -U "${POSTGRES_USER:-nanosiem}" '
                          '-d "${POSTGRES_DB:-nanosiem}" -v ON_ERROR_STOP=1 -c "SET statement_timeout = \'30s\'" -c "$1"')
                rc, out = run(self.ns + ["exec", pod["name"], "-c", cname, "--", "sh", "-c", script, "sh", sql],
                              timeout=60)
                return rc == 0, out
            pg_sql_fn = pg_sql
            self.progress("postgres")
            text, self.install_id = collect_postgres(pg_sql, self.args.since, storage_engine=self.storage_engine)
            self.put("postgres.txt", text)
        else:
            self.notes.append("no in-cluster PostgreSQL pod (external database): PostgreSQL diagnostics skipped")
        vec = self._pods_like(lambda p: any(c == "vector" for c, _img in p["containers"]))
        if self.storage_engine == "nanostore" and not vec:
            self.notes.append("vector: skipped (nano/spool engine)")
            self.put("vector.txt", section("vector", "skipped (nano/spool engine)"))
        else:
            for pod in vec[:4]:
                # The API server's pod proxy needs no client in the image; exec is the fallback
                # where pods/proxy is blocked by NetworkPolicy or RBAC.
                proxy_tried = False
                proxy_rc = 0
                rc, out = 1, ""
                if not self._proxy_unavailable:
                    proxy_tried = True
                    # Vector /metrics is ~2 MB; allow 15s over remote kubeconfigs before falling back.
                    proxy_rc, out = run(self.kube + ["get", "--raw", f"/api/v1/namespaces/{self.args.namespace}/pods/"
                                                     f"{pod['name']}:9598/proxy/metrics"], timeout=15)
                    rc = proxy_rc
                if rc != 0 or not out.strip():
                    proxy_err = out
                    rc, out = run(self.ns + ["exec", pod["name"], "-c", "vector", "--", "sh", "-c",
                                             VECTOR_METRICS_SH], timeout=30)
                    if proxy_tried and proxy_rc != 0 and rc == 0 and out.strip():
                        self._proxy_unavailable = True
                    elif rc != 0 and proxy_err.strip():
                        out = f"pod proxy: {proxy_err.strip()}\nexec: {out}"
                self.put(f"vector/{pod['name']}.txt", filter_vector_metrics(out) if rc == 0 else out)
        self._nanostore_k8s(pg_sql_fn)

    def collect(self) -> dict:
        for step in (self.helm_release, self.discover, self.cluster, self.databases, self.logs):
            try:
                step()
            except Exception as err:
                self.notes.append(f"{step.__name__}: {type(err).__name__}: {err}")
        return self.files


# --------------------------------------------------------------------------------------------
# Bundle packaging
# --------------------------------------------------------------------------------------------

README = """# nano support bundle

Created by `nano support-bundle` (tool version {tool_version}) at {created} for {mode}.

## What is in it

- `MANIFEST.json`: every file with its size and SHA-256, the hosts, any
  collection errors, and the collection window (`since_seconds`).
- `hosts/<host>/`: per host: `host.txt` (OS, CPU, memory, time sync, Docker),
  `release.txt` (version, edition, image locks), `env.txt` (configuration KEY
  names; secret values removed), `compose.txt` / `containers.txt` (service
  state, health, restarts, OOM kills), `disk.txt` (filesystems, and whether
  each data directory is its own mount), `postgres.txt`, `nanostore.txt`
  (on nano/spool installs: ingest/search/compactor/agent-lane health and
  aggregate manifest/catalog summary), `clickhouse.txt`, `vector.txt`,
  `ha.txt` (Patroni, etcd, Sentinel, Valkey, HAProxy backends),
  `cluster-health.txt`, and `logs/` (the nano services' own logs).
- `cluster/clock-skew.txt`: each host's clock against the collecting host.
- Kubernetes: `cluster.txt`, `events.txt`, `describe-*.txt`, `helm.txt`
  (release values with secrets removed), `nanostore.txt` (on nano/spool
  installs), `logs/<pod>/<container>.log`.

## What is NOT in it

- No event data: nothing from the `logs`, OCSF tables, or nanostore segments,
  no raw logs your sources sent to nano, no search or query results, no lookup
  or IOC contents.
- No secrets: secret `.env` values, tokens, JWTs, PEM blocks (keys and
  certificates), passwords in URLs, the license token, Authorization and
  Cookie headers and key=value secrets are replaced by `[REDACTED...]`
  ({redactions} replacements in this bundle).
- `vector-tap` is not collected (it prints sampled events). Logs of the
  ingest data plane (Vector, ClickHouse, nano-ocsf/ingest/compactor, Tenzir,
  connector-runner) keep warning and error lines only, with payload fragments
  removed.
- nano's own service logs (api, search, jobs, web) are kept, but quoted SQL
  literals in database errors (`'[REDACTED:literal]'`) and search text in
  request URIs (`q=[REDACTED:search]`) are removed: they can hold hunt terms.
- Audit entries are configuration changes only: time, action, object type and
  ID, success. No details, user agents or source addresses.

## Before you send it

Redaction is pattern-based. Review the files before sending the bundle:

    tar -tzf {archive}
    tar -xzf {archive} -O | less

See `GETTING-HELP.md` for what to send with it.
"""

GETTING_HELP = """# Getting help with nano

1. Collect a bundle on any one host of the install (it reaches the others over
   SSH on a role-split cluster):

       cd ~/nano && scripts/nano support-bundle            # last 24 hours
       scripts/nano support-bundle --since 3d              # a longer window

   Kubernetes (Helm), from a machine with kubectl access:

       python3 nano/scripts/nano-support-bundle --kubernetes --namespace nano --release nano

2. Review it (`tar -xzf FILE -O | less`): it is redacted, but you know your
   environment best.

3. Send it with a short report. In nano, use Help > Report a bug (or Get
   support): it records the page, the request IDs and status codes of recent
   failed API calls, and your browser, and formats the report for you; nothing
   is sent automatically. Include:
   - what happened and what you expected;
   - when, with timezone (for example `2026-11-10 14:05 EST`), and whether it
     is still happening;
   - the exact names of the affected objects (rule, log source, parser,
     dashboard, host);
   - the request ID from the error message, when there is one.

Email support@nano.rs, or attach it to your ticket on app.nano.rs. Air-gapped
installs: move the bundle and report out through your normal transfer process.

Never send `.env`, `.nano-admin-credentials`, backup keys, license files or
event data.
"""


def build_archive(out_path: str, prefix: str, files: dict, manifest: dict) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(out_path, flags, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "wb") as raw, tarfile.open(fileobj=raw, mode="w:gz") as tar:
        now = int(time.time())
        for name in sorted(files):
            data = files[name].encode("utf-8")
            info = tarfile.TarInfo(f"{prefix}/{name}")
            info.size, info.mtime, info.mode = len(data), now, 0o600
            tar.addfile(info, io.BytesIO(data))


def finish(args, prefix_label: str, mode: str, files: dict, redact: Redactor, extra: dict) -> str:
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    label = re.sub(r"[^A-Za-z0-9._-]", "-", prefix_label)[:40] or "nano"
    prefix = f"nano-support-{label}-{stamp}"
    out_dir = os.path.abspath(os.path.expanduser(args.out_dir))
    os.makedirs(out_dir, mode=0o700, exist_ok=True)
    out_path = os.path.join(out_dir, prefix + ".tar.gz")
    files = {k: v for k, v in files.items()}
    files["GETTING-HELP.md"] = GETTING_HELP
    entries = [{"path": k, "bytes": len(v.encode()), "sha256": hashlib.sha256(v.encode()).hexdigest()}
               for k, v in sorted(files.items())]
    manifest = {"tool": "nano support-bundle", "tool_version": TOOL_VERSION, "created_utc": utc_now(),
                "mode": mode, "since_seconds": args.since, "max_log_mb": args.max_log_mb,
                "redactions": redact.count, "contains_event_data": False, **extra, "files": entries}
    files["MANIFEST.json"] = redact(json.dumps(manifest, indent=2)) + "\n"
    files["README.md"] = README.format(tool_version=TOOL_VERSION, created=manifest["created_utc"], mode=mode,
                                       redactions=redact.count, archive=os.path.basename(out_path))
    build_archive(out_path, prefix, files, manifest)
    return out_path


def human(n: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def default_install_dir() -> str:
    here = script_dir()
    if here and os.path.basename(here) == "scripts":
        parent = os.path.dirname(here)
        if os.path.isfile(os.path.join(parent, ".env")) or os.path.isfile(os.path.join(parent, "install.sh")):
            return parent
    return os.path.expanduser("~/nano")


def own_source() -> bytes | None:
    path = globals().get("__file__", "")
    if path and not str(path).startswith("<") and os.path.isfile(path):
        with open(path, "rb") as fh:
            return fh.read()
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="nano support-bundle", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--install-dir", default=None, help="Compose install directory (default: this install)")
    ap.add_argument("--since", type=parse_since, default=parse_since(DEFAULT_SINCE),
                    help="log and error window, e.g. 90m, 24h (default), 3d")
    ap.add_argument("--max-log-mb", type=int, default=DEFAULT_MAX_LOG_MB,
                    help="cap on service logs per host, in MiB (default 20)")
    ap.add_argument("--out-dir", default=None, help="where to write the archive (default: <install>/support)")
    ap.add_argument("--inventory", default=None,
                    help=f"role-split host inventory (default {DEFAULT_INVENTORY} when present)")
    ap.add_argument("--remote-install-dir", default=None, help="install directory on the other hosts")
    ap.add_argument("--local-only", action="store_true", help="collect this host only")
    ap.add_argument("--kubernetes", action="store_true", help="collect a Helm install with kubectl")
    ap.add_argument("--namespace", default="nano")
    ap.add_argument("--release", default="nano")
    ap.add_argument("--context", default=None, help="kubectl context")
    ap.add_argument("--engine", choices=("auto", "clickhouse", "nanostore", "spool"), default="auto",
                    help="storage engine override (default: auto-detect)")
    ap.add_argument("--ingest-url", default=None, help="nano/spool ingest URL(s), comma-separated (e.g. http://127.0.0.1:18080)")
    ap.add_argument("--search-url", default=None, help="nano/spool search URL (e.g. http://127.0.0.1:3002)")
    ap.add_argument("--api-url", default=None, help="nano API URL (e.g. http://127.0.0.1:3000)")
    ap.add_argument("--jobs-url", default=None, help="nano jobs URL (e.g. http://127.0.0.1:3001)")
    ap.add_argument("--compactor-url", default=None, help="nano/spool compactor URL (optional)")
    ap.add_argument("--agentlane-url", default=None, help="nano/spool Agent Lane URL (optional)")
    ap.add_argument("--host-archive", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--quiet", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    if not 1 <= args.max_log_mb <= 500:
        ap.error("--max-log-mb must be between 1 and 500")
    if not SAFE_NAME.match(args.namespace) or not SAFE_NAME.match(args.release):
        ap.error("invalid --namespace or --release")

    def progress(msg: str) -> None:
        if not args.quiet:
            print(f"  .. {msg}", file=sys.stderr, flush=True)

    redact = Redactor()
    if args.kubernetes:
        args.out_dir = args.out_dir or os.getcwd()
        print(f"nano support-bundle: Kubernetes namespace {args.namespace}, release {args.release}", file=sys.stderr)
        k = Kubernetes(args, redact, progress)
        files = k.collect()
        out = finish(args, args.namespace, "kubernetes (Helm)", files, redact,
                     {"install_id": k.install_id, "storage_engine": k.storage_engine,
                      "namespace": args.namespace, "release": args.release, "notes": k.notes})
        return report(out, k.notes)

    install_dir = os.path.abspath(os.path.expanduser(args.install_dir or default_install_dir()))
    endpoints = {
        "ingest_url": args.ingest_url,
        "search_url": args.search_url,
        "api_url": args.api_url,
        "jobs_url": args.jobs_url,
        "compactor_url": args.compactor_url,
        "agentlane_url": args.agentlane_url,
    }
    host = ComposeHost(install_dir, args.since, args.max_log_mb * 2**20, redact, progress,
                       engine=args.engine, endpoints=endpoints)

    if args.host_archive:  # internal: one host's files as tar.gz on stdout
        files = host.collect()
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for name, text in files.items():
                data = text.encode("utf-8")
                info = tarfile.TarInfo(name)
                info.size, info.mode = len(data), 0o600
                tar.addfile(info, io.BytesIO(data))
        sys.stdout.buffer.write(buf.getvalue())
        sys.stdout.buffer.flush()
        return 0

    if not os.path.isdir(install_dir):
        print(f"nano support-bundle: {install_dir} is not a directory (use --install-dir)", file=sys.stderr)
        return 2
    args.out_dir = args.out_dir or os.path.join(install_dir, "support")
    mode = "Compose role split" if host.role_split else "Compose single node"
    print(f"nano support-bundle: {mode}, install {install_dir}, last {args.since // 3600}h"
          f"{'' if args.since % 3600 == 0 else f' {args.since % 3600 // 60}m'}", file=sys.stderr)
    print(f"collecting on {host.host_name} (this host)", file=sys.stderr)
    local_files = host.collect()
    files = {f"hosts/{host.host_name}/{k}": v for k, v in local_files.items()}
    hosts_meta = [{"name": host.host_name, "local": True, "ok": True, "notes": host.notes}]
    install_id = host.install_id
    notes: list = []

    inventory = args.inventory or (DEFAULT_INVENTORY if host.role_split and os.path.isfile(DEFAULT_INVENTORY) else None)
    skew = [f"collector\t{host.host_name}\t{utc_now()}", "host\tskew_s\trtt_s\tdetail"]
    if host.role_split and not inventory and not args.local_only:
        notes.append(f"role split without an inventory ({DEFAULT_INVENTORY} absent): other hosts NOT collected; "
                     "pass --inventory FILE, or run on each host with --local-only and send every archive")
    if inventory and not args.local_only:
        try:
            nodes = load_inventory(inventory, install_dir)
        except (OSError, ValueError) as err:
            nodes = []
            notes.append(f"inventory {inventory}: {err}; other hosts NOT collected")
        source = own_source()
        ch_script = next(iter(cluster_health_candidates(install_dir)), None)
        remote_dir = args.remote_install_dir or install_dir
        for node in nodes:
            if node["name"] == host.host_name:
                continue
            print(f"collecting on {node['name']} ({node['address']}) over SSH", file=sys.stderr, flush=True)
            clock = probe_clock(node)
            skew.append(f"{node['name']}\t{clock.get('skew_s', '?')}\t{clock.get('rtt_s', '?')}\t"
                        f"{'' if clock['ok'] else clock.get('detail', '')}")
            if source is None:
                hosts_meta.append({"name": node["name"], "ok": False,
                                   "error": "run from an install (scripts/nano support-bundle) to reach other hosts"})
                continue
            remote_files, err = collect_remote(node, source, args, remote_dir, redact)
            if err:
                print(f"  !! {node['name']}: {err}", file=sys.stderr)
            for k, v in remote_files.items():
                files[f"hosts/{node['name']}/{k}"] = v
            meta = {"name": node["name"], "address": node["address"], "ok": err is None, "error": err,
                    "clock": clock}
            if remote_files and "cluster-health.txt" not in remote_files and ch_script:
                files[f"hosts/{node['name']}/cluster-health.txt"] = redact(
                    remote_cluster_health(node, ch_script, remote_dir))
            if remote_files.get("host.json"):
                with contextlib.suppress(ValueError):
                    remote_meta = json.loads(remote_files["host.json"])
                    install_id = install_id or remote_meta.get("install_id")
            hosts_meta.append(meta)
    else:
        skew.append("(single host: see host.txt 'time sync' for NTP state)")
    files["cluster/clock-skew.txt"] = "\n".join(skew) + "\n"
    out = finish(args, host.env.get("NANO_DEPLOYMENT_ID") or host.host_name, mode, files, redact,
                 {"install_id": install_id, "storage_engine": host.storage_engine,
                  "version": host.env.get("NANO_VERSION", ""), "edition": host.env.get("NANO_EDITION", ""),
                  "inventory": inventory, "hosts": hosts_meta, "notes": notes})
    return report(out, notes + [f"{h['name']}: {h.get('error')}" for h in hosts_meta if not h.get("ok")])


def report(path: str, problems: list) -> int:
    size = os.path.getsize(path)
    for p in problems:
        print(f"  note: {p}", file=sys.stderr)
    print(f"\nWrote {path} ({human(size)}, mode 0600).")
    print("It is redacted and holds no event data, but REVIEW IT before sending:")
    print(f"  tar -xzf {shlex.quote(path)} -O | less")
    print("Then send it to nano support with what happened, when (with timezone) and the affected object names.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
