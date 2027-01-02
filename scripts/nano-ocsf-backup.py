#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Atomic Backup, Offline Verification, and Validated Restore for NanoSIEM `nanostore`.

Python 3 standard library only (zero third-party dependencies).

Subcommands:
  backup   Atomically snapshot `manifest.json`, `manifest.deltas.jsonl` (tolerating and
           sanitizing torn trailing lines), all referenced `*.seg` files, `cold/*.parquet`,
           `wal/*` (consistent snapshot), `.license_witness` (in-dir or `--license-witness-dir`),
           `prevalence.snap`/`prevalence.bin`, `otel/`, and `auto_parsers/` with a SHA-256
           checksum manifest (`backup_manifest.json`), optional `pg_dump` PostgreSQL dump,
           optional Multi-VM `--catalog-url` (`nanostore_segments` + synced ObjectStore keys),
           and optional S3/RustFS upload target. All sensitive staging dirs/files use strict
           `0o700` / `0o600` permissions; secrets are read strictly from environment variables
           or `--*-file` paths (plaintext CLI secret flags on `argv` are rejected).
  verify   Offline integrity check of a backup directory (or S3/RustFS snapshot): verifies
           `backup_manifest.json` structure, canonical digest, every file's size and
           SHA-256 checksum, path safety, active segment completeness, and Multi-VM catalog
           object completeness.
  restore  Validates SHA-256 of EVERY file before staging on the target filesystem and
           performing an atomic swap into `--target-dir` (plus optional `.license_witness`,
           Multi-VM object store, and `pg_restore`).
"""
from __future__ import annotations

import argparse
import datetime as dt
import errno
import hashlib
import hmac
import http.client
import json
import os
import pathlib
import re
import secrets
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

BACKUP_FORMAT_VERSION = 1
BACKUP_MANIFEST_NAME = "backup_manifest.json"
MANIFEST_NAME = "manifest.json"
MANIFEST_DELTAS_NAME = "manifest.deltas.jsonl"
PREVALENCE_CANDIDATES = ("prevalence.snap", "prevalence.bin")
LICENSE_WITNESS_FILENAME = ".license_witness"
LICENSE_WITNESS_BACKUP_RELPATH = "license_witness/.license_witness"
PG_DUMP_RELPATH = "postgres/nanosiem.pgdump"
MULTIVM_CATALOG_RELPATH = "catalog/nanostore_segments.jsonl"
MULTIVM_OBJECTS_PREFIX = "objects"
IMMUTABLE_SEGMENT_CATEGORIES = frozenset({"segment", "segment_tombstone"})
SHA256_CHUNK_BYTES = 1024 * 1024
CONSISTENCY_MAX_PASSES = 3

DIR_MODE_PRIVATE = 0o700
FILE_MODE_PRIVATE = 0o600

BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
OCI_NAMESPACE_RE = re.compile(r"^[a-z0-9_-]{1,63}$")
REGION_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
TRANSIENT_S3_STATUSES = frozenset({429, 500, 502, 503, 504})

MULTIVM_CATALOG_SQL = (
    "SELECT row_to_json(s) FROM nanostore_segments s "
    "WHERE s.tombstoned_at_ms IS NULL "
    "ORDER BY s.updated_seq ASC, s.segment_id ASC"
)


class BackupError(RuntimeError):
    """Raised when backup, verification, or restore fails."""


# --------------------------------------------------------------------------- Helpers

def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _restrict_umask() -> None:
    os.umask(0o077)


def ensure_private_dir(path: pathlib.Path, *, stop_at: pathlib.Path | None = None) -> None:
    """Create `path` (and missing parents) and enforce `0o700` on `path` (and created parents up to `stop_at`)."""
    to_chmod: list[pathlib.Path] = []
    cur = path
    boundary = stop_at.resolve() if stop_at is not None else None
    while True:
        if not cur.exists():
            to_chmod.append(cur)
        elif cur == path:
            to_chmod.append(cur)
        if boundary is not None and cur.resolve(strict=False) == boundary:
            break
        if cur.parent == cur:
            break
        if boundary is None and cur != path and cur.exists():
            break
        cur = cur.parent
    path.mkdir(mode=DIR_MODE_PRIVATE, parents=True, exist_ok=True)
    for d in reversed(to_chmod):
        if d.is_dir() and not d.is_symlink():
            os.chmod(d, DIR_MODE_PRIVATE)


def read_secret_file(path_str: str, label: str) -> str:
    """Read a secret from a file (stripping trailing newlines only)."""
    p = pathlib.Path(path_str)
    try:
        raw = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise BackupError(f"failed to read {label} file {p}: {exc}") from exc
    secret = raw.rstrip("\r\n")
    if not secret:
        raise BackupError(f"{label} file {p} is empty")
    return secret


def reject_cli_secret_flag(value: str | None, flag: str, env_hint: str, file_flag: str) -> None:
    """Fail closed when a caller passes a plaintext secret flag on CLI argv."""
    if value is not None:
        raise BackupError(
            f"plaintext CLI secret flag {flag} is forbidden (CLI argv leaks in process listings); "
            f"set {env_hint} in the environment or pass {file_flag}"
        )


def reject_url_embedded_password(url: str, flag_name: str) -> None:
    """Fail closed when a CLI URL argument embeds a plaintext password."""
    if not url:
        return
    parsed = urllib.parse.urlsplit(url)
    if parsed.password is not None:
        raise BackupError(
            f"embedded password in {flag_name} CLI argument is forbidden (leaks in process argv); "
            f"omit the password from the URL and supply it via PGPASSWORD env var or --pg-password-file "
            f"(or pass the full URL via {flag_name}-file)"
        )


def validate_safe_filename(name: str) -> str:
    """Validate a single filename with no directory separators or traversal."""
    if not isinstance(name, str) or not name or "/" in name or "\\" in name or "\x00" in name:
        raise BackupError(f"unsafe filename {name!r}")
    if name in (".", ".."):
        raise BackupError(f"unsafe filename {name!r}")
    p = pathlib.PurePosixPath(name)
    if len(p.parts) != 1 or p.parts[0] != name:
        raise BackupError(f"unsafe filename {name!r}")
    return name


def validate_safe_relpath(rel_path: str) -> pathlib.PurePosixPath:
    """Validate a relative POSIX path with no traversal, absolute prefix, or NUL."""
    if not isinstance(rel_path, str) or not rel_path or "\\" in rel_path or "\x00" in rel_path:
        raise BackupError(f"unsafe relative path {rel_path!r}")
    if rel_path.startswith("/"):
        raise BackupError(f"absolute path forbidden: {rel_path!r}")
    parts = rel_path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise BackupError(f"path traversal or empty component forbidden: {rel_path!r}")
    return pathlib.PurePosixPath(*parts)


def resolve_within(root: pathlib.Path, rel: pathlib.PurePosixPath) -> pathlib.Path:
    """Resolve `root / rel` and verify it stays strictly within `root` (no symlink escape)."""
    root_real = root.resolve()
    candidate = root.joinpath(*rel.parts)
    cur = root
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise BackupError(f"symlink forbidden in snapshot tree: {cur}")
    resolved = candidate.resolve(strict=False)
    try:
        resolved.relative_to(root_real)
    except ValueError as exc:
        raise BackupError(f"path escapes root directory: {rel}") from exc
    return candidate


def sha256_file(path: pathlib.Path) -> tuple[str, int]:
    """Compute streaming SHA-256 hex digest and byte length of `path`."""
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(SHA256_CHUNK_BYTES)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), total


def fsync_file(path: pathlib.Path) -> None:
    with path.open("rb") as fh:
        os.fsync(fh.fileno())


def fsync_dir(path: pathlib.Path) -> None:
    try:
        fd = os.open(str(path), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def copy_file_durable(
    src: pathlib.Path,
    dst: pathlib.Path,
    *,
    mode: int = FILE_MODE_PRIVATE,
    root_boundary: pathlib.Path | None = None,
) -> tuple[str, int]:
    """Copy `src` to `dst` with strict private permissions, fsync `dst`, and return (sha256, size_bytes)."""
    ensure_private_dir(dst.parent, stop_at=root_boundary)
    h = hashlib.sha256()
    total = 0
    fd = os.open(str(dst), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.fchmod(fd, mode)
    except (AttributeError, OSError):
        pass
    with src.open("rb") as rfh, os.fdopen(fd, "wb") as wfh:
        while True:
            chunk = rfh.read(SHA256_CHUNK_BYTES)
            if not chunk:
                break
            wfh.write(chunk)
            h.update(chunk)
            total += len(chunk)
        wfh.flush()
        os.fsync(wfh.fileno())
    os.chmod(dst, mode)
    try:
        st = src.stat()
        os.utime(dst, (st.st_atime, st.st_mtime))
    except OSError:
        pass
    return h.hexdigest(), total


def atomic_write_bytes(
    path: pathlib.Path,
    raw: bytes,
    *,
    mode: int = FILE_MODE_PRIVATE,
    root_boundary: pathlib.Path | None = None,
) -> tuple[str, int]:
    """Atomically write `raw` bytes to `path` with strict `mode` permissions and fsync."""
    ensure_private_dir(path.parent, stop_at=root_boundary)
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    try:
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        try:
            os.fchmod(fd, mode)
        except (AttributeError, OSError):
            pass
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        os.chmod(path, mode)
        fsync_dir(path.parent)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    return hashlib.sha256(raw).hexdigest(), len(raw)


def atomic_write_json(
    path: pathlib.Path,
    payload: dict[str, Any],
    *,
    mode: int = FILE_MODE_PRIVATE,
    root_boundary: pathlib.Path | None = None,
) -> None:
    raw = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    atomic_write_bytes(path, raw, mode=mode, root_boundary=root_boundary)


def canonical_files_digest(files: list[dict[str, Any]]) -> str:
    canonical = json.dumps(files, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def build_license_witness_note(includes_license_witness: bool, license_mode: str | None = None) -> str:
    """Return a clear operator-facing explanation of `includes_license_witness`."""
    if includes_license_witness:
        return "Captured offline/sovereign C05 .license_witness anchor."
    mode = (license_mode if license_mode is not None else os.environ.get("NANO_LICENSE_MODE", "")).strip().lower()
    if mode == "offline":
        return (
            "No .license_witness file was present while NANO_LICENSE_MODE=offline; "
            "pass --license-witness-dir (or set NANO_LICENSE_WITNESS_DIR) if a sovereign C05 license is installed."
        )
    return (
        "Expected for online token licenses and open-source installs "
        "(.license_witness is only created by offline/sovereign C05 licenses)."
    )


def _load_prior_segment_index(
    prior_dir: pathlib.Path,
) -> tuple[dict[str, tuple[pathlib.Path, str, int]], str] | None:
    """Load verified immutable `.seg` entries from a completed prior `--include-events` snapshot.

    Returns `(segment_index, created_at_utc)` or `None` if `prior_dir` does not hold a valid
    event-bearing `backup_manifest.json`.
    """
    if prior_dir.is_symlink() or not prior_dir.is_dir():
        return None
    bm_path = prior_dir / BACKUP_MANIFEST_NAME
    if bm_path.is_symlink() or not bm_path.is_file():
        return None
    try:
        bm = json.loads(bm_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(bm, dict) or bm.get("format_version") != BACKUP_FORMAT_VERSION:
        return None
    if not bm.get("includes_events", False):
        return None
    files = bm.get("files")
    if not isinstance(files, list):
        return None
    expected_digest = bm.get("files_sha256")
    if expected_digest is not None and canonical_files_digest(files) != expected_digest:
        return None

    index: dict[str, tuple[pathlib.Path, str, int]] = {}
    for entry in files:
        if not isinstance(entry, dict):
            continue
        if entry.get("category") not in IMMUTABLE_SEGMENT_CATEGORIES:
            continue
        raw_path = entry.get("path")
        expected_sha = entry.get("sha256")
        expected_size = entry.get("size_bytes")
        if (
            not isinstance(raw_path, str)
            or not raw_path.endswith(".seg")
            or not isinstance(expected_sha, str)
            or not SHA256_HEX_RE.fullmatch(expected_sha)
            or not isinstance(expected_size, int)
            or isinstance(expected_size, bool)
            or expected_size < 0
        ):
            continue
        try:
            rel = validate_safe_relpath(raw_path)
            full_path = resolve_within(prior_dir, rel)
        except BackupError:
            continue
        if full_path.is_symlink() or not full_path.is_file():
            continue
        index[rel.as_posix()] = (full_path, expected_sha.lower(), expected_size)

    created_at = str(bm.get("created_at_utc") or "")
    return index, created_at


def find_latest_prior_snapshot(
    parent_dir: pathlib.Path,
    *,
    exclude_dir: pathlib.Path | None = None,
) -> tuple[pathlib.Path, dict[str, tuple[pathlib.Path, str, int]]] | None:
    """Auto-detect the newest valid `--include-events` snapshot under `parent_dir` for hardlink dedup."""
    if parent_dir.is_symlink() or not parent_dir.is_dir():
        return None
    exclude_resolved = exclude_dir.resolve(strict=False) if exclude_dir is not None else None
    best_key: tuple[str, str, int] | None = None
    best_result: tuple[pathlib.Path, dict[str, tuple[pathlib.Path, str, int]]] | None = None

    try:
        entries = list(parent_dir.iterdir())
    except OSError:
        return None

    for child in entries:
        if child.name.startswith(".") or child.is_symlink() or not child.is_dir():
            continue
        if exclude_resolved is not None and child.resolve(strict=False) == exclude_resolved:
            continue
        loaded = _load_prior_segment_index(child)
        if loaded is None:
            continue
        seg_index, created_at = loaded
        if not seg_index:
            continue
        try:
            mtime_ns = child.stat().st_mtime_ns
        except OSError:
            mtime_ns = 0
        sort_key = (created_at, child.name, mtime_ns)
        if best_key is None or sort_key > best_key:
            best_key = sort_key
            best_result = (child, seg_index)

    return best_result


def _try_hardlink_immutable_segment(
    src: pathlib.Path,
    dst: pathlib.Path,
    prior_entry: tuple[pathlib.Path, str, int],
    *,
    root_boundary: pathlib.Path | None = None,
) -> tuple[str | None, int, bool, bool, str | None]:
    """Attempt to hardlink an unchanged immutable `.seg` file from a prior snapshot.

    Uses a link-then-verify sequence to eliminate TOCTOU races on `prior_path`: verifies
    regular-file status, strict private permissions, byte size, and `src` SHA-256, creates
    the hardlink into the private `0o700` staging dir, and then verifies the pinned `dst`
    inode's metadata and SHA-256 before accepting it. Never hardlinks into `src` itself.

    Returns `(sha256, size_bytes, hardlinked, disable_hardlinks, fallback_reason)`.
    """
    prior_path, expected_sha, expected_size = prior_entry
    try:
        src_st = src.lstat()
        prior_st = prior_path.lstat()
    except OSError:
        return None, 0, False, False, None

    if not stat.S_ISREG(src_st.st_mode) or not stat.S_ISREG(prior_st.st_mode):
        return None, 0, False, False, None
    # Never create a hardlink directly to the live data_dir inode.
    if (src_st.st_dev, src_st.st_ino) == (prior_st.st_dev, prior_st.st_ino):
        return None, 0, False, False, None
    if src_st.st_size != expected_size or prior_st.st_size != expected_size:
        return None, 0, False, False, None
    # Enforce private mode and safe ownership before reusing the prior inode.
    if (prior_st.st_mode & 0o077) != 0:
        return None, 0, False, False, None
    euid = os.geteuid()
    if prior_st.st_uid != euid and euid != 0:
        return None, 0, False, False, None

    src_sha, src_size = sha256_file(src)
    if src_size != expected_size or src_sha.lower() != expected_sha:
        return None, 0, False, False, None

    ensure_private_dir(dst.parent, stop_at=root_boundary)
    if dst.exists() or dst.is_symlink():
        dst.unlink()
    try:
        os.link(prior_path, dst)
    except OSError as exc:
        try:
            if dst.exists():
                dst.unlink()
        except OSError:
            pass
        fs_unsupported = exc.errno in (
            errno.EXDEV,
            errno.EPERM,
            errno.ENOTSUP,
            errno.EOPNOTSUPP,
            errno.ENOSYS,
        )
        reason = f"hardlink fallback to copy ({exc.strerror or exc.__class__.__name__})"
        return None, 0, False, fs_unsupported, reason

    # Verify the pinned destination inode inside private staging (TOCTOU-safe).
    try:
        dst_st = dst.lstat()
        if (
            not stat.S_ISREG(dst_st.st_mode)
            or (dst_st.st_mode & 0o077) != 0
            or (dst_st.st_uid != euid and euid != 0)
            or (dst_st.st_dev, dst_st.st_ino) == (src_st.st_dev, src_st.st_ino)
            or dst_st.st_size != expected_size
        ):
            dst.unlink()
            return None, 0, False, False, None
        dst_sha, dst_size = sha256_file(dst)
        if dst_size != expected_size or dst_sha.lower() != expected_sha:
            dst.unlink()
            return None, 0, False, False, None
    except OSError:
        try:
            if dst.exists():
                dst.unlink()
        except OSError:
            pass
        return None, 0, False, False, None

    fsync_dir(dst.parent)
    return src_sha, src_size, True, False, None


# --------------------------------------------------------------------------- Manifest & Delta Parsing

def _maybe_extract_local_cold_relpath(item: Any) -> str | None:
    """Extract a local relative `cold/...` path from a cold segment reference when present."""
    if not isinstance(item, dict):
        return None
    for key in ("local_path", "file_name", "object_key"):
        val = item.get(key)
        if not isinstance(val, str) or not val.strip():
            continue
        cleaned = val.strip()
        if cleaned.startswith("/") or "://" in cleaned:
            continue
        if cleaned.endswith(".parquet"):
            if cleaned.startswith("cold/"):
                return validate_safe_relpath(cleaned).as_posix()
            if "/" not in cleaned:
                return validate_safe_relpath(f"cold/{cleaned}").as_posix()
    return None


def _extract_segment_names_from_obj(
    obj: Any,
    active: set[str],
    optional: set[str],
    prevalence: set[str],
    cold_files: set[str],
) -> None:
    """Recursively extract segment, cold parquet, and prevalence filenames from a manifest delta JSON entry."""
    if not isinstance(obj, dict):
        return

    removed_keys = (
        "removed_segments",
        "remove_segments",
        "removed",
        "deleted_segments",
        "dropped_segments",
        "removed_segment_ids",
    )
    for rk in removed_keys:
        val = obj.get(rk)
        if isinstance(val, list):
            for item in val:
                if isinstance(item, str) and item.endswith(".seg"):
                    fname = validate_safe_filename(item)
                    active.discard(fname)
                    optional.add(fname)
                elif isinstance(item, dict) and isinstance(item.get("file_name"), str):
                    fname = validate_safe_filename(item["file_name"])
                    active.discard(fname)
                    optional.add(fname)

    added_keys = ("segments", "add_segments", "added_segments", "added", "new_segments")
    for ak in added_keys:
        val = obj.get(ak)
        if isinstance(val, list):
            for item in val:
                if isinstance(item, str) and item.endswith(".seg"):
                    active.add(validate_safe_filename(item))
                elif isinstance(item, dict) and isinstance(item.get("file_name"), str):
                    active.add(validate_safe_filename(item["file_name"]))

    for sk in ("segment", "entry"):
        item = obj.get(sk)
        if isinstance(item, dict) and isinstance(item.get("file_name"), str):
            active.add(validate_safe_filename(item["file_name"]))

    if isinstance(obj.get("file_name"), str) and obj["file_name"].endswith(".seg"):
        op = str(obj.get("op") or obj.get("kind") or obj.get("type") or "").lower()
        fname = validate_safe_filename(obj["file_name"])
        if any(tok in op for tok in ("remove", "delete", "evict", "tombstone")):
            active.discard(fname)
            optional.add(fname)
        else:
            active.add(fname)

    pending = obj.get("pending_delete") or obj.get("added_pending_delete")
    if isinstance(pending, list):
        for item in pending:
            if isinstance(item, dict) and isinstance(item.get("file_name"), str):
                optional.add(validate_safe_filename(item["file_name"]))
            elif isinstance(item, str) and item.endswith(".seg"):
                optional.add(validate_safe_filename(item))
    elif isinstance(pending, dict) and isinstance(pending.get("file_name"), str):
        optional.add(validate_safe_filename(pending["file_name"]))

    cold_ref = obj.get("cold_ref")
    cold_rel = _maybe_extract_local_cold_relpath(cold_ref)
    if cold_rel:
        cold_files.add(cold_rel)
    cold_list = obj.get("cold_segments")
    if isinstance(cold_list, list):
        for item in cold_list:
            rel = _maybe_extract_local_cold_relpath(item)
            if rel:
                cold_files.add(rel)

    for prev_key in ("prevalence_snapshot_file", "prevalence_file"):
        prev = obj.get(prev_key)
        if isinstance(prev, str) and prev:
            prevalence.add(validate_safe_filename(prev))

    for key, val in obj.items():
        if key not in removed_keys and key not in added_keys and key not in (
            "pending_delete",
            "added_pending_delete",
            "segment",
            "entry",
            "cold_ref",
            "cold_segments",
        ):
            if isinstance(val, dict):
                _extract_segment_names_from_obj(val, active, optional, prevalence, cold_files)


def _apply_known_manifest_delta(
    entry: dict[str, Any],
    segments: dict[str, str],
    optional: set[str],
    prevalence: set[str],
    cold_files: set[str],
) -> bool:
    """Replay one `manifest.deltas.jsonl` record the way `SegmentManifest::apply_delta` does.

    Records are `{"generation": N, "op": {"<kind>": {...}}}`. `segments` maps segment_id to
    file_name for the active set. Segments a record removes (by segment_id) become optional,
    so a file the node already unlinked (a GDPR rewrite unlinks at once) is not required.
    Returns False for a shape it does not know, so the caller can fall back.
    """
    op = entry.get("op")
    if not isinstance(op, dict) or len(op) != 1:
        return False
    kind, body = next(iter(op.items()))
    if not isinstance(body, dict):
        return False

    def add(seg: Any) -> None:
        if isinstance(seg, dict) and isinstance(seg.get("segment_id"), str) and isinstance(seg.get("file_name"), str):
            segments[seg["segment_id"]] = validate_safe_filename(seg["file_name"])

    def remove(seg_id: Any) -> None:
        if isinstance(seg_id, str):
            fname = segments.pop(seg_id, None)
            if fname:
                optional.add(fname)

    def pending(item: Any) -> None:
        if isinstance(item, dict) and isinstance(item.get("file_name"), str):
            optional.add(validate_safe_filename(item["file_name"]))

    if kind == "add_segment":
        add(body.get("entry"))
        if isinstance(body.get("prevalence_file"), str) and body["prevalence_file"]:
            prevalence.add(validate_safe_filename(body["prevalence_file"]))
    elif kind == "set_prevalence":
        if isinstance(body.get("prevalence_file"), str) and body["prevalence_file"]:
            prevalence.add(validate_safe_filename(body["prevalence_file"]))
    elif kind == "replace_segments":
        for seg_id in body.get("removed_segment_ids") or []:
            remove(seg_id)
        for seg in body.get("added_segments") or []:
            add(seg)
        for item in body.get("added_pending_delete") or []:
            pending(item)
    elif kind == "cold_offload":
        remove(body.get("removed_hot_segment_id"))
        rel = _maybe_extract_local_cold_relpath(body.get("cold_ref"))
        if rel:
            cold_files.add(rel)
        pending(body.get("added_pending_delete"))
    elif kind in ("remove_pending_deletes", "update_cold_tier", "remove_cold_segments"):
        pass
    else:
        return False
    return True


@dataclass
class ManifestDiscovery:
    generation: int
    active_segments: set[str]
    optional_segments: set[str]
    prevalence_files: set[str]
    cold_files: set[str] = field(default_factory=set)
    torn_tail_detected: bool = False
    valid_delta_lines: list[str] = field(default_factory=list)


def discover_manifest_references(
    data_dir: pathlib.Path,
    *,
    tolerate_torn_tail: bool = True,
) -> ManifestDiscovery:
    """Parse `manifest.json` and `manifest.deltas.jsonl` to identify referenced segments and cold files.

    Matches `SegmentManifest::load` in Rust: tolerates an incomplete/torn trailing JSONL line
    from a concurrent append or sudden power loss while still failing loudly on mid-file corruption.
    """
    active: set[str] = set()
    optional: set[str] = set()
    prevalence: set[str] = set()
    cold_files: set[str] = set()
    valid_delta_lines: list[str] = []
    torn_tail_detected = False
    generation = 0
    # segment_id -> file_name of the active set, for a faithful delta replay.
    segments_by_id: dict[str, str] = {}

    manifest_path = data_dir / MANIFEST_NAME
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise BackupError(f"failed to parse {manifest_path}: {exc}") from exc
        if not isinstance(manifest, dict):
            raise BackupError(f"{manifest_path} must contain a JSON object")
        generation = int(manifest.get("generation", 0) or 0)
        for seg in manifest.get("segments") or []:
            if isinstance(seg, dict) and isinstance(seg.get("file_name"), str):
                fname = validate_safe_filename(seg["file_name"])
                if isinstance(seg.get("segment_id"), str):
                    segments_by_id[seg["segment_id"]] = fname
                else:
                    active.add(fname)
        for tomb in manifest.get("pending_delete") or []:
            if isinstance(tomb, dict) and isinstance(tomb.get("file_name"), str):
                optional.add(validate_safe_filename(tomb["file_name"]))
        for cold_ref in manifest.get("cold_segments") or []:
            rel = _maybe_extract_local_cold_relpath(cold_ref)
            if rel:
                cold_files.add(rel)
        prev = manifest.get("prevalence_snapshot_file")
        if isinstance(prev, str) and prev:
            prevalence.add(validate_safe_filename(prev))

    deltas_path = data_dir / MANIFEST_DELTAS_NAME
    if deltas_path.is_file():
        try:
            raw_bytes = deltas_path.read_bytes()
        except OSError as exc:
            raise BackupError(f"failed to read {deltas_path}: {exc}") from exc
        raw_lines = raw_bytes.splitlines()
        non_empty_indices = [idx for idx, raw in enumerate(raw_lines) if raw.strip()]
        last_non_empty = non_empty_indices[-1] if non_empty_indices else -1

        for idx, raw_line in enumerate(raw_lines):
            lineno = idx + 1
            if not raw_line.strip():
                continue
            try:
                text = raw_line.decode("utf-8").strip()
                entry = json.loads(text)
            except (UnicodeDecodeError, ValueError) as exc:
                if tolerate_torn_tail and idx == last_non_empty:
                    torn_tail_detected = True
                    break
                raise BackupError(f"malformed JSONL in {deltas_path}:{lineno}: {exc}") from exc
            if not isinstance(entry, dict):
                if tolerate_torn_tail and idx == last_non_empty:
                    torn_tail_detected = True
                    break
                raise BackupError(f"malformed JSONL in {deltas_path}:{lineno}: expected JSON object")
            valid_delta_lines.append(text)
            delta_gen = entry.get("generation")
            if isinstance(delta_gen, int) and isinstance(entry.get("op"), dict):
                # Like `SegmentManifest::apply_delta`: a record at or below the generation
                # already folded into manifest.json is stale and skipped.
                if delta_gen <= generation:
                    continue
                if _apply_known_manifest_delta(entry, segments_by_id, optional, prevalence, cold_files):
                    generation = delta_gen
                    continue
            if isinstance(delta_gen, int):
                generation = max(generation, delta_gen)
            _extract_segment_names_from_obj(entry, active, optional, prevalence, cold_files)

    for candidate in PREVALENCE_CANDIDATES:
        if (data_dir / candidate).is_file():
            prevalence.add(candidate)

    active.update(segments_by_id.values())
    optional.difference_update(active)
    return ManifestDiscovery(
        generation=generation,
        active_segments=active,
        optional_segments=optional,
        prevalence_files=prevalence,
        cold_files=cold_files,
        torn_tail_detected=torn_tail_detected,
        valid_delta_lines=valid_delta_lines,
    )


def _should_skip_transient(name: str) -> bool:
    return (
        name.endswith(".tmp")
        or ".tmp." in name
        or name.endswith(".lock")
        or name.startswith(".manifest.lock")
    )


def walk_subtree_files(root: pathlib.Path, subdir: str) -> list[pathlib.PurePosixPath]:
    """Return sorted relative POSIX paths under `root / subdir`, skipping transient temp/lock files."""
    base = root / subdir
    if not base.exists():
        return []
    if base.is_symlink() or not base.is_dir():
        raise BackupError(f"expected directory at {base}")
    found: list[pathlib.PurePosixPath] = []
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames.sort()
        filenames.sort()
        cur = pathlib.Path(dirpath)
        for d in list(dirnames):
            if (cur / d).is_symlink():
                raise BackupError(f"symlink directory forbidden in snapshot tree: {cur / d}")
        for fname in filenames:
            if _should_skip_transient(fname):
                continue
            full = cur / fname
            if full.is_symlink():
                raise BackupError(f"symlink file forbidden in snapshot tree: {full}")
            rel = full.relative_to(root)
            rel_posix = validate_safe_relpath(rel.as_posix())
            found.append(rel_posix)
    return sorted(found)


# --------------------------------------------------------------------------- PostgreSQL Helpers

def pg_env_from_url(pg_url: str, *, pg_password: str | None = None) -> tuple[dict[str, str], str]:
    """Parse PostgreSQL URL into libpq environment variables (never passing secrets in argv)."""
    parsed = urllib.parse.urlsplit(pg_url)
    if parsed.scheme not in ("postgres", "postgresql"):
        raise BackupError(f"unsupported PostgreSQL URL scheme: {parsed.scheme!r}")
    env = dict(os.environ)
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
    if "sslmode" in qs and qs["sslmode"]:
        env["PGSSLMODE"] = qs["sslmode"][0]
    return env, dbname


def run_pg_dump(
    pg_url: str,
    output_file: pathlib.Path,
    *,
    pg_dump_bin: str = "pg_dump",
    pg_password: str | None = None,
    root_boundary: pathlib.Path | None = None,
) -> None:
    """Run `pg_dump` in custom format with credentials strictly in env vars and `0o600` file perms."""
    ensure_private_dir(output_file.parent, stop_at=root_boundary)
    env, _dbname = pg_env_from_url(pg_url, pg_password=pg_password)
    cmd = [
        pg_dump_bin,
        "--format=custom",
        "--no-owner",
        "--no-privileges",
        "--file",
        str(output_file),
    ]
    preexec = _restrict_umask if os.name == "posix" else None
    try:
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False, preexec_fn=preexec)
    except FileNotFoundError as exc:
        raise BackupError(f"pg_dump binary not found ({pg_dump_bin!r}): {exc}") from exc
    if proc.returncode != 0:
        stderr = proc.stderr.strip() or proc.stdout.strip()
        raise BackupError(f"pg_dump exited with code {proc.returncode}: {stderr}")
    if not output_file.is_file():
        raise BackupError(f"pg_dump did not produce expected dump file {output_file}")
    os.chmod(output_file, FILE_MODE_PRIVATE)
    fsync_file(output_file)


def run_pg_restore(
    pg_url: str,
    dump_file: pathlib.Path,
    *,
    pg_restore_bin: str = "pg_restore",
    pg_password: str | None = None,
) -> None:
    """Run `pg_restore` with credentials strictly in env vars."""
    if not dump_file.is_file():
        raise BackupError(f"PostgreSQL dump file missing: {dump_file}")
    env, dbname = pg_env_from_url(pg_url, pg_password=pg_password)
    cmd = [
        pg_restore_bin,
        "--clean",
        "--if-exists",
        "--single-transaction",
        "--exit-on-error",
        "--no-owner",
        "--no-privileges",
        "--dbname",
        dbname,
        str(dump_file),
    ]
    try:
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    except FileNotFoundError as exc:
        raise BackupError(f"pg_restore binary not found ({pg_restore_bin!r}): {exc}") from exc
    if proc.returncode != 0:
        stderr = proc.stderr.strip() or proc.stdout.strip()
        raise BackupError(f"pg_restore exited with code {proc.returncode}: {stderr}")


def dump_multivm_catalog(
    catalog_url: str,
    output_file: pathlib.Path,
    *,
    psql_bin: str = "psql",
    pg_password: str | None = None,
    root_boundary: pathlib.Path | None = None,
) -> list[dict[str, Any]]:
    """Dump active rows from `nanostore_segments` via `psql` into `output_file` (`0o600`)."""
    env, _dbname = pg_env_from_url(catalog_url, pg_password=pg_password)
    cmd = [
        psql_bin,
        "--no-psqlrc",
        "--tuples-only",
        "--no-align",
        "-v",
        "ON_ERROR_STOP=1",
        "-c",
        MULTIVM_CATALOG_SQL,
    ]
    try:
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    except FileNotFoundError as exc:
        raise BackupError(f"psql binary not found ({psql_bin!r}): {exc}") from exc
    if proc.returncode != 0:
        stderr = proc.stderr.strip() or proc.stdout.strip()
        raise BackupError(f"psql catalog dump exited with code {proc.returncode}: {stderr}")

    rows: list[dict[str, Any]] = []
    canonical_lines: list[str] = []
    for lineno, line in enumerate(proc.stdout.splitlines(), start=1):
        text = line.strip()
        if not text:
            continue
        try:
            obj = json.loads(text)
        except ValueError as exc:
            raise BackupError(f"invalid JSON row from nanostore_segments line {lineno}: {exc}") from exc
        if not isinstance(obj, dict) or not isinstance(obj.get("object_key"), str):
            raise BackupError(f"catalog row {lineno} missing string 'object_key'")
        validate_safe_relpath(obj["object_key"])
        rows.append(obj)
        canonical_lines.append(json.dumps(obj, separators=(",", ":"), sort_keys=True))

    payload = ("\n".join(canonical_lines) + ("\n" if canonical_lines else "")).encode("utf-8")
    atomic_write_bytes(output_file, payload, mode=FILE_MODE_PRIVATE, root_boundary=root_boundary)
    return rows


# Catalog schema, identical to `PG_SCHEMA_STATEMENTS` in nano-spool/src/storage/catalog.rs
# (a Rust unit test fails if the two drift). Restore creates it so an empty database works
# (R2 E2-1).
PG_CATALOG_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """CREATE TABLE IF NOT EXISTS nanostore_segments (
        segment_id        TEXT PRIMARY KEY,
        node_id           TEXT NOT NULL,
        object_key        TEXT NOT NULL,
        object_uri        TEXT NOT NULL UNIQUE,
        format            TEXT NOT NULL CHECK (format IN ('seg', 'parquet')),
        sha256            TEXT NOT NULL,
        class_uid         INTEGER NOT NULL,
        ocsf_version      TEXT NOT NULL,
        min_event_time_ms BIGINT NOT NULL,
        max_event_time_ms BIGINT NOT NULL,
        row_count         BIGINT NOT NULL,
        bytes             BIGINT NOT NULL,
        raw_wire_bytes    BIGINT NOT NULL DEFAULT 0,
        source_type_ids   INTEGER[] NOT NULL DEFAULT '{}',
        source_type_names JSONB NOT NULL DEFAULT '{}'::jsonb,
        source_type_counts JSONB NOT NULL DEFAULT '{}'::jsonb,
        tenant_ids        TEXT[] NOT NULL DEFAULT '{}',
        tier              TEXT NOT NULL CHECK (tier IN ('hot', 'cold')),
        compaction_level  SMALLINT NOT NULL DEFAULT 1,
        created_at_ms     BIGINT NOT NULL,
        tombstoned_at_ms  BIGINT,
        updated_seq       BIGSERIAL NOT NULL
    )""",
    """ALTER TABLE nanostore_segments
        ADD COLUMN IF NOT EXISTS updated_seq BIGSERIAL NOT NULL""",
    """ALTER TABLE nanostore_segments
        ADD COLUMN IF NOT EXISTS raw_wire_bytes BIGINT NOT NULL DEFAULT 0""",
    """ALTER TABLE nanostore_segments
        ADD COLUMN IF NOT EXISTS source_type_counts JSONB NOT NULL DEFAULT '{}'::jsonb""",
    """CREATE INDEX IF NOT EXISTS idx_nanostore_segments_active_class_time
        ON nanostore_segments (class_uid, max_event_time_ms DESC, min_event_time_ms ASC)
        WHERE tombstoned_at_ms IS NULL""",
    """CREATE INDEX IF NOT EXISTS idx_nanostore_segments_active_time
        ON nanostore_segments (max_event_time_ms DESC, min_event_time_ms ASC)
        WHERE tombstoned_at_ms IS NULL""",
    """CREATE INDEX IF NOT EXISTS idx_nanostore_segments_l1
        ON nanostore_segments (compaction_level, class_uid, max_event_time_ms DESC)
        WHERE tombstoned_at_ms IS NULL AND compaction_level = 1""",
    """CREATE INDEX IF NOT EXISTS idx_nanostore_segments_hot_l2_time
        ON nanostore_segments (max_event_time_ms ASC)
        WHERE tombstoned_at_ms IS NULL AND tier = 'hot' AND compaction_level = 2""",
    """CREATE INDEX IF NOT EXISTS idx_nanostore_segments_updated_seq
        ON nanostore_segments (updated_seq ASC)""",
    """CREATE INDEX IF NOT EXISTS idx_nanostore_segments_tombstones
        ON nanostore_segments (tombstoned_at_ms)
        WHERE tombstoned_at_ms IS NOT NULL""",
    """CREATE INDEX IF NOT EXISTS idx_nanostore_segments_active_tenants
        ON nanostore_segments USING GIN (tenant_ids)
        WHERE tombstoned_at_ms IS NULL""",
    """DROP INDEX IF EXISTS idx_nanostore_segments_tenants""",
    """CREATE INDEX IF NOT EXISTS idx_nanostore_segments_object_key
        ON nanostore_segments (object_key)""",
    """CREATE TABLE IF NOT EXISTS nanostore_compactor_leases (
        lock_key       BIGINT PRIMARY KEY,
        holder_id      TEXT NOT NULL,
        fencing_epoch  BIGINT NOT NULL DEFAULT 1,
        acquired_at_ms BIGINT NOT NULL
    )""",
)


def _normalize_source_type_counts(raw_counts: Any) -> dict[str, int]:
    """Sanitize `source_type_counts` into canonical `{str(u16): u64}` for PostgreSQL JSONB restore."""
    if isinstance(raw_counts, str):
        try:
            raw_counts = json.loads(raw_counts)
        except ValueError:
            return {}
    if not isinstance(raw_counts, dict):
        return {}

    st_counts: dict[str, int] = {}
    max_u64 = (1 << 64) - 1
    for k, v in raw_counts.items():
        if not isinstance(k, str) or not k or not k.isascii() or not k.isdigit():
            continue
        k_norm = k.lstrip("0") or "0"
        if len(k_norm) > 5:
            continue
        kid = int(k_norm)
        if kid > 0xFFFF:
            continue
        k_canon = str(kid)

        if isinstance(v, bool):
            continue
        if isinstance(v, int):
            cnt = v
        elif isinstance(v, str):
            v_stripped = v.strip()
            if not v_stripped or not v_stripped.isascii() or not v_stripped.isdigit():
                continue
            v_norm = v_stripped.lstrip("0") or "0"
            if len(v_norm) > 20:
                continue
            cnt = int(v_norm)
        else:
            continue

        if not (0 <= cnt <= max_u64):
            continue

        if k == k_canon or k_canon not in st_counts:
            st_counts[k_canon] = cnt
    return st_counts


def build_multivm_catalog_restore_sql(rows: list[dict[str, Any]], *, commit: bool = True) -> str:
    """Build a single-transaction idempotent PostgreSQL import script for `nanostore_segments`.

    Uses a random-nonce dollar-quoted JSONB array (`jsonb_array_elements`) with
    `INSERT INTO nanostore_segments (...) ... ON CONFLICT DO NOTHING` and omits
    `updated_seq` so PostgreSQL's `BIGSERIAL` assigns fresh monotonic sequence
    numbers for Multi-VM reader discovery.
    """
    normalized: list[dict[str, Any]] = []
    for idx, raw in enumerate(rows, start=1):
        if not isinstance(raw, dict):
            raise BackupError(f"catalog restore row {idx} is not a JSON object")
        seg_id = str(raw.get("segment_id") or "").strip()
        if not seg_id:
            raise BackupError(f"catalog restore row {idx} missing non-empty 'segment_id'")
        obj_key_raw = raw.get("object_key")
        if not isinstance(obj_key_raw, str) or not obj_key_raw.strip():
            raise BackupError(f"catalog restore row {idx} missing string 'object_key'")
        obj_key = validate_safe_relpath(obj_key_raw).as_posix()

        fmt = str(raw.get("format") or "").strip().lower()
        if fmt not in ("seg", "parquet"):
            fmt = "parquet" if obj_key.endswith(".parquet") else "seg"
        tier = str(raw.get("tier") or "").strip().lower()
        if tier not in ("hot", "cold"):
            tier = "cold" if fmt == "parquet" else "hot"

        st_ids = raw.get("source_type_ids")
        if not isinstance(st_ids, list):
            st_ids = []
        st_ids_clean = [int(x) for x in st_ids]

        st_names = raw.get("source_type_names")
        if isinstance(st_names, str):
            try:
                st_names = json.loads(st_names)
            except ValueError:
                st_names = {}
        if not isinstance(st_names, dict):
            st_names = {}

        st_counts = _normalize_source_type_counts(raw.get("source_type_counts"))

        tenant_ids = raw.get("tenant_ids")
        if not isinstance(tenant_ids, list):
            tenant_ids = []
        tenant_ids_clean = [str(x) for x in tenant_ids]

        tombstoned = raw.get("tombstoned_at_ms")
        tombstoned_clean = int(tombstoned) if tombstoned is not None and tombstoned != "" else None

        normalized.append(
            {
                "segment_id": seg_id,
                "node_id": str(raw.get("node_id") or "restored"),
                "object_key": obj_key,
                "object_uri": str(raw.get("object_uri") or obj_key),
                "format": fmt,
                "sha256": str(raw.get("sha256") or ""),
                "class_uid": int(raw.get("class_uid") or 0),
                "ocsf_version": str(raw.get("ocsf_version") or "1.10.0"),
                "min_event_time_ms": int(raw.get("min_event_time_ms") or 0),
                "max_event_time_ms": int(raw.get("max_event_time_ms") or 0),
                "row_count": int(raw.get("row_count") or 0),
                "bytes": int(raw.get("bytes") or 0),
                "raw_wire_bytes": int(raw.get("raw_wire_bytes") or 0),
                "source_type_ids": st_ids_clean,
                "source_type_names": st_names,
                "source_type_counts": st_counts,
                "tenant_ids": tenant_ids_clean,
                "tier": tier,
                "compaction_level": int(raw.get("compaction_level") or 0),
                "created_at_ms": int(raw["created_at_ms"]) if raw.get("created_at_ms") is not None else None,
                "tombstoned_at_ms": tombstoned_clean,
            }
        )

    payload_json = json.dumps(normalized, separators=(",", ":"), ensure_ascii=False)
    tag = f"$nano_cat_{secrets.token_hex(12)}$"
    while tag in payload_json:
        tag = f"$nano_cat_{secrets.token_hex(12)}$"

    schema_sql = "".join(f"{stmt};\n" for stmt in PG_CATALOG_SCHEMA_STATEMENTS)
    return (
        "BEGIN;\n"
        + schema_sql
        + "WITH rows AS (\n"
        # `t(r)` names the jsonb_array_elements output column `r` (R2 E2-1: `AS r` only named
        # the table, so `r->>'segment_id'` failed on every real PostgreSQL).
        f"  SELECT r FROM jsonb_array_elements({tag}{payload_json}{tag}::jsonb) AS t(r)\n"
        "),\n"
        "inserted AS (\n"
        "  INSERT INTO nanostore_segments (\n"
        "    segment_id, node_id, object_key, object_uri, format, sha256,\n"
        "    class_uid, ocsf_version, min_event_time_ms, max_event_time_ms,\n"
        "    row_count, bytes, raw_wire_bytes, source_type_ids, source_type_names, source_type_counts, tenant_ids,\n"
        "    tier, compaction_level, created_at_ms, tombstoned_at_ms\n"
        "  )\n"
        "  SELECT\n"
        "    r->>'segment_id',\n"
        "    COALESCE(NULLIF(r->>'node_id', ''), 'restored'),\n"
        "    r->>'object_key',\n"
        "    COALESCE(NULLIF(r->>'object_uri', ''), r->>'object_key'),\n"
        "    COALESCE(NULLIF(r->>'format', ''), 'seg'),\n"
        "    COALESCE(r->>'sha256', ''),\n"
        "    COALESCE((r->>'class_uid')::integer, 0),\n"
        "    COALESCE(NULLIF(r->>'ocsf_version', ''), '1.10.0'),\n"
        "    COALESCE((r->>'min_event_time_ms')::bigint, 0),\n"
        "    COALESCE((r->>'max_event_time_ms')::bigint, 0),\n"
        "    COALESCE((r->>'row_count')::bigint, 0),\n"
        "    COALESCE((r->>'bytes')::bigint, 0),\n"
        "    COALESCE((r->>'raw_wire_bytes')::bigint, 0),\n"
        "    COALESCE(ARRAY(SELECT (x)::integer FROM jsonb_array_elements_text(COALESCE(r->'source_type_ids', '[]'::jsonb)) AS x), ARRAY[]::integer[]),\n"
        "    COALESCE(r->'source_type_names', '{}'::jsonb),\n"
        "    COALESCE(r->'source_type_counts', '{}'::jsonb),\n"
        "    COALESCE(ARRAY(SELECT x FROM jsonb_array_elements_text(COALESCE(r->'tenant_ids', '[]'::jsonb)) AS x), ARRAY[]::text[]),\n"
        "    COALESCE(NULLIF(r->>'tier', ''), 'hot'),\n"
        "    COALESCE((r->>'compaction_level')::smallint, 0),\n"
        "    COALESCE((r->>'created_at_ms')::bigint, (EXTRACT(EPOCH FROM now()) * 1000)::bigint),\n"
        "    CASE WHEN r ? 'tombstoned_at_ms' AND r->>'tombstoned_at_ms' IS NOT NULL AND r->>'tombstoned_at_ms' <> ''\n"
        "      THEN (r->>'tombstoned_at_ms')::bigint ELSE NULL END\n"
        "  FROM rows\n"
        "  ON CONFLICT DO NOTHING\n"
        "  RETURNING 1\n"
        ")\n"
        "SELECT count(*) FROM inserted;\n"
        + ("COMMIT;\n" if commit else "ROLLBACK;\n")
    )


def restore_multivm_catalog(
    catalog_url: str,
    catalog_jsonl_file: pathlib.Path,
    *,
    psql_bin: str = "psql",
    pg_password: str | None = None,
    preflight: bool = False,
) -> tuple[int, int]:
    """Import `catalog/nanostore_segments.jsonl` rows into PostgreSQL `nanostore_segments`.

    With `preflight=True` the whole import runs and is rolled back, so a broken target is found
    before any file or object is restored.

    Returns `(rows_in_file, rows_inserted)` with credentials passed strictly via libpq env vars
    and SQL piped over `stdin` (never exposing catalog payloads or passwords on CLI `argv`).
    """
    if not catalog_jsonl_file.is_file():
        raise BackupError(f"Multi-VM catalog JSONL file missing: {catalog_jsonl_file}")

    rows: list[dict[str, Any]] = []
    for lineno, line in enumerate(catalog_jsonl_file.read_text(encoding="utf-8").splitlines(), start=1):
        text = line.strip()
        if not text:
            continue
        try:
            obj = json.loads(text)
        except ValueError as exc:
            raise BackupError(f"malformed JSON in {catalog_jsonl_file} line {lineno}: {exc}") from exc
        if not isinstance(obj, dict):
            raise BackupError(f"expected JSON object in {catalog_jsonl_file} line {lineno}")
        rows.append(obj)

    if not rows:
        return 0, 0

    sql = build_multivm_catalog_restore_sql(rows, commit=not preflight)
    env, _dbname = pg_env_from_url(catalog_url, pg_password=pg_password)
    cmd = [
        psql_bin,
        "--no-psqlrc",
        "--tuples-only",
        "--no-align",
        "-v",
        "ON_ERROR_STOP=1",
        "-f",
        "-",
    ]
    try:
        proc = subprocess.run(cmd, input=sql, env=env, capture_output=True, text=True, check=False)
    except FileNotFoundError as exc:
        raise BackupError(f"psql binary not found ({psql_bin!r}): {exc}") from exc
    if proc.returncode != 0:
        stderr = proc.stderr.strip() or proc.stdout.strip()
        raise BackupError(f"psql catalog restore exited with code {proc.returncode}: {stderr}")

    inserted = len(rows)
    for out_line in reversed(proc.stdout.splitlines()):
        stripped = out_line.strip()
        if stripped.isdigit():
            inserted = int(stripped)
            break
    return len(rows), inserted


# --------------------------------------------------------------------------- Minimal Stdlib S3/RustFS SigV4 Client

@dataclass
class S3Config:
    endpoint: str
    bucket: str
    prefix: str
    region: str
    access_key: str
    secret_key: str
    session_token: str = ""
    path_style: bool = True


class S3Client:
    """Minimal stdlib AWS SigV4 client for RustFS / S3 / R2 backup upload and download."""

    def __init__(self, cfg: S3Config, timeout: int = 120) -> None:
        parsed = urllib.parse.urlsplit(cfg.endpoint)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise BackupError(f"invalid S3 endpoint URL: {cfg.endpoint!r}")
        if not BUCKET_RE.fullmatch(cfg.bucket):
            raise BackupError(f"invalid S3 bucket name: {cfg.bucket!r}")
        if not REGION_RE.fullmatch(cfg.region):
            raise BackupError(f"invalid S3 region: {cfg.region!r}")
        if not cfg.access_key or not cfg.secret_key:
            raise BackupError("S3 access key and secret key are required for S3 operations")
        self.scheme = parsed.scheme
        self.host = parsed.hostname
        self.port = parsed.port
        self.bucket = cfg.bucket
        self.prefix = cfg.prefix.strip("/")
        self.region = cfg.region
        self.access_key = cfg.access_key
        self.secret_key = cfg.secret_key
        self.session_token = cfg.session_token
        self.path_style = cfg.path_style
        self.timeout = timeout

    def object_key(self, rel_path: str) -> str:
        rel_clean = rel_path.lstrip("/")
        return f"{self.prefix}/{rel_clean}" if self.prefix else rel_clean

    def _host_header(self) -> str:
        host = self.host if self.path_style else f"{self.bucket}.{self.host}"
        default_port = 443 if self.scheme == "https" else 80
        return host if self.port in (None, default_port) else f"{host}:{self.port}"

    def _request_path(self, key: str) -> str:
        encoded = urllib.parse.quote(key, safe="/-_.~")
        if self.path_style:
            return f"/{self.bucket}/{encoded}" if encoded else f"/{self.bucket}"
        return f"/{encoded}"

    def _connect(self) -> http.client.HTTPConnection:
        host = self.host if self.path_style else f"{self.bucket}.{self.host}"
        if self.scheme == "https":
            return http.client.HTTPSConnection(
                host, self.port, timeout=self.timeout, context=ssl.create_default_context()
            )
        return http.client.HTTPConnection(host, self.port, timeout=self.timeout)

    def _sign_and_send(
        self,
        method: str,
        key: str,
        body: bytes | pathlib.Path | None = None,
        payload_hash: str | None = None,
        content_length: int = 0,
        stream_to: pathlib.Path | None = None,
        root_boundary: pathlib.Path | None = None,
    ) -> tuple[int, bytes]:
        if payload_hash is None:
            if isinstance(body, bytes):
                payload_hash = hashlib.sha256(body).hexdigest()
                content_length = len(body)
            elif isinstance(body, pathlib.Path):
                payload_hash, content_length = sha256_file(body)
            else:
                payload_hash = hashlib.sha256(b"").hexdigest()
                content_length = 0

        now = dt.datetime.now(dt.timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        datestamp = now.strftime("%Y%m%d")
        req_path = self._request_path(key)
        headers: dict[str, str] = {
            "host": self._host_header(),
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
        }
        if self.session_token:
            headers["x-amz-security-token"] = self.session_token

        signed_headers = ";".join(sorted(headers))
        canonical_headers = "".join(f"{k}:{headers[k].strip()}\n" for k in sorted(headers))
        canonical_request = "\n".join(
            [method, req_path, "", canonical_headers, signed_headers, payload_hash]
        )
        scope = f"{datestamp}/{self.region}/s3/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                scope,
                hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
            ]
        )
        signing_key = ("AWS4" + self.secret_key).encode("utf-8")
        for part in (datestamp, self.region, "s3", "aws4_request"):
            signing_key = hmac.new(signing_key, part.encode("utf-8"), hashlib.sha256).digest()
        signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

        headers["authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={self.access_key}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )
        if method == "PUT":
            headers["content-length"] = str(content_length)

        last_err: Exception | None = None
        for attempt in range(4):
            conn = self._connect()
            try:
                conn.putrequest(method, req_path, skip_host=True, skip_accept_encoding=True)
                for k, v in headers.items():
                    conn.putheader(k, v)
                conn.endheaders()
                if isinstance(body, bytes):
                    if body:
                        conn.send(body)
                elif isinstance(body, pathlib.Path):
                    with body.open("rb") as fh:
                        while True:
                            chunk = fh.read(SHA256_CHUNK_BYTES)
                            if not chunk:
                                break
                            conn.send(chunk)
                resp = conn.getresponse()
                if resp.status in TRANSIENT_S3_STATUSES and attempt < 3:
                    resp.read()
                    time.sleep(0.25 * (2 ** attempt))
                    continue
                if stream_to is not None and resp.status == 200:
                    ensure_private_dir(stream_to.parent, stop_at=root_boundary)
                    fd = os.open(str(stream_to), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, FILE_MODE_PRIVATE)
                    try:
                        os.fchmod(fd, FILE_MODE_PRIVATE)
                    except (AttributeError, OSError):
                        pass
                    with os.fdopen(fd, "wb") as wfh:
                        shutil.copyfileobj(resp, wfh, SHA256_CHUNK_BYTES)
                        wfh.flush()
                        os.fsync(wfh.fileno())
                    os.chmod(stream_to, FILE_MODE_PRIVATE)
                    return resp.status, b""
                return resp.status, resp.read()
            except (OSError, http.client.HTTPException) as exc:
                last_err = exc
                if attempt < 3:
                    time.sleep(0.25 * (2 ** attempt))
                    continue
                raise BackupError(f"S3 {method} {req_path} failed: {exc}") from exc
            finally:
                conn.close()
        raise BackupError(f"S3 {method} {req_path} failed after retries: {last_err}")

    def put_file(self, rel_path: str, local_path: pathlib.Path, sha256_hex: str, size_bytes: int) -> None:
        status, resp_body = self._sign_and_send(
            "PUT",
            self.object_key(rel_path),
            body=local_path,
            payload_hash=sha256_hex,
            content_length=size_bytes,
        )
        if status not in (200, 201, 204):
            snippet = resp_body.decode("utf-8", errors="replace")[:240]
            raise BackupError(f"S3 PUT {rel_path} failed: HTTP {status}: {snippet}")

    def get_file(
        self,
        rel_path: str,
        dst_path: pathlib.Path,
        *,
        root_boundary: pathlib.Path | None = None,
    ) -> None:
        status, resp_body = self._sign_and_send(
            "GET",
            self.object_key(rel_path),
            stream_to=dst_path,
            root_boundary=root_boundary,
        )
        if status != 200:
            snippet = resp_body.decode("utf-8", errors="replace")[:240]
            raise BackupError(f"S3 GET {rel_path} failed: HTTP {status}: {snippet}")


def _s3_config_from_namespace(
    args: argparse.Namespace,
    *,
    attr_prefix: str,
    flag_prefix: str,
    secret_env_vars: tuple[str, ...],
    token_env_vars: tuple[str, ...],
    access_env_vars: tuple[str, ...],
) -> S3Config | None:
    reject_cli_secret_flag(
        getattr(args, f"{attr_prefix}secret_key", None),
        f"--{flag_prefix}secret-key",
        " / ".join(secret_env_vars),
        f"--{flag_prefix}secret-key-file",
    )
    reject_cli_secret_flag(
        getattr(args, f"{attr_prefix}session_token", None),
        f"--{flag_prefix}session-token",
        " / ".join(token_env_vars),
        f"--{flag_prefix}session-token-file",
    )

    bucket = getattr(args, f"{attr_prefix}bucket", None) or ""
    if not bucket:
        return None
    endpoint = getattr(args, f"{attr_prefix}endpoint", None) or os.environ.get("NANO_COLD_TIER_ENDPOINT", "")
    region = getattr(args, f"{attr_prefix}region", None) or os.environ.get("NANO_COLD_TIER_REGION", "us-east-1")
    if not endpoint:
        provider = os.environ.get("NANO_COLD_TIER_PROVIDER", "").strip().lower()
        if provider in ("oci", "oracle", "oracle_cloud", "oracle-cloud"):
            namespace = os.environ.get("NANO_COLD_TIER_OCI_NAMESPACE", "").strip().lower()
            if not OCI_NAMESPACE_RE.fullmatch(namespace) or not REGION_RE.fullmatch(region):
                raise BackupError(
                    f"--{flag_prefix}bucket on an Oracle Cloud install needs --{flag_prefix}endpoint, or "
                    "NANO_COLD_TIER_OCI_NAMESPACE (from `oci os ns get`) and NANO_COLD_TIER_REGION"
                )
            endpoint = f"https://{namespace}.compat.objectstorage.{region}.oraclecloud.com"
        else:
            endpoint = f"https://s3.{region}.amazonaws.com"
    prefix = getattr(args, f"{attr_prefix}prefix", None) or ""

    access_key = getattr(args, f"{attr_prefix}access_key", None) or ""
    if not access_key:
        for var in access_env_vars:
            val = os.environ.get(var)
            if val:
                access_key = val
                break

    secret_file = getattr(args, f"{attr_prefix}secret_key_file", None) or ""
    if secret_file:
        secret_key = read_secret_file(secret_file, f"--{flag_prefix}secret-key-file")
    else:
        secret_key = ""
        for var in secret_env_vars:
            val = os.environ.get(var)
            if val:
                secret_key = val
                break

    token_file = getattr(args, f"{attr_prefix}session_token_file", None) or ""
    if token_file:
        session_token = read_secret_file(token_file, f"--{flag_prefix}session-token-file")
    else:
        session_token = ""
        for var in token_env_vars:
            val = os.environ.get(var)
            if val:
                session_token = val
                break

    path_style_opt = getattr(args, f"{attr_prefix}path_style", None)
    if path_style_opt is None:
        host = urllib.parse.urlsplit(endpoint).hostname or ""
        path_style = not host.endswith(".amazonaws.com")
    else:
        path_style = bool(path_style_opt)
    return S3Config(
        endpoint=endpoint,
        bucket=bucket,
        prefix=prefix,
        region=region,
        access_key=access_key,
        secret_key=secret_key,
        session_token=session_token,
        path_style=path_style,
    )


def s3_config_from_args(args: argparse.Namespace) -> S3Config | None:
    return _s3_config_from_namespace(
        args,
        attr_prefix="s3_",
        flag_prefix="s3-",
        secret_env_vars=("NANO_BACKUP_S3_SECRET_KEY", "NANO_COLD_TIER_SECRET_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY"),
        token_env_vars=("NANO_BACKUP_S3_SESSION_TOKEN", "NANO_COLD_TIER_SESSION_TOKEN", "AWS_SESSION_TOKEN"),
        access_env_vars=("NANO_BACKUP_S3_ACCESS_KEY", "NANO_COLD_TIER_ACCESS_KEY_ID", "AWS_ACCESS_KEY_ID"),
    )


def source_s3_config_from_args(args: argparse.Namespace) -> S3Config | None:
    return _s3_config_from_namespace(
        args,
        attr_prefix="source_s3_",
        flag_prefix="source-s3-",
        secret_env_vars=(
            "NANO_SOURCE_S3_SECRET_KEY",
            "NANO_COLD_TIER_SECRET_ACCESS_KEY",
            "NANO_BACKUP_S3_SECRET_KEY",
            "AWS_SECRET_ACCESS_KEY",
        ),
        token_env_vars=(
            "NANO_SOURCE_S3_SESSION_TOKEN",
            "NANO_COLD_TIER_SESSION_TOKEN",
            "NANO_BACKUP_S3_SESSION_TOKEN",
            "AWS_SESSION_TOKEN",
        ),
        access_env_vars=(
            "NANO_SOURCE_S3_ACCESS_KEY",
            "NANO_COLD_TIER_ACCESS_KEY_ID",
            "NANO_BACKUP_S3_ACCESS_KEY",
            "AWS_ACCESS_KEY_ID",
        ),
    )


def target_s3_config_from_args(args: argparse.Namespace) -> S3Config | None:
    return _s3_config_from_namespace(
        args,
        attr_prefix="target_s3_",
        flag_prefix="target-s3-",
        secret_env_vars=(
            "NANO_TARGET_S3_SECRET_KEY",
            "NANO_COLD_TIER_SECRET_ACCESS_KEY",
            "NANO_BACKUP_S3_SECRET_KEY",
            "AWS_SECRET_ACCESS_KEY",
        ),
        token_env_vars=(
            "NANO_TARGET_S3_SESSION_TOKEN",
            "NANO_COLD_TIER_SESSION_TOKEN",
            "NANO_BACKUP_S3_SESSION_TOKEN",
            "AWS_SESSION_TOKEN",
        ),
        access_env_vars=(
            "NANO_TARGET_S3_ACCESS_KEY",
            "NANO_COLD_TIER_ACCESS_KEY_ID",
            "NANO_BACKUP_S3_ACCESS_KEY",
            "AWS_ACCESS_KEY_ID",
        ),
    )

def _manifest_fingerprints(data_dir: pathlib.Path) -> tuple[str | None, str | None]:
    m_path = data_dir / MANIFEST_NAME
    d_path = data_dir / MANIFEST_DELTAS_NAME
    m_sig = sha256_file(m_path)[0] if m_path.is_file() else None
    d_sig = sha256_file(d_path)[0] if d_path.is_file() else None
    return m_sig, d_sig


def create_backup(
    data_dir: pathlib.Path | None,
    dest_dir: pathlib.Path,
    *,
    force: bool = False,
    pg_url: str | None = None,
    pg_password: str | None = None,
    pg_dump_bin: str = "pg_dump",
    pg_dump_file: pathlib.Path | None = None,
    s3_cfg: S3Config | None = None,
    license_witness_dir: pathlib.Path | None = None,
    catalog_url: str | None = None,
    psql_bin: str = "psql",
    source_s3_cfg: S3Config | None = None,
    object_store_dir: pathlib.Path | None = None,
    include_events: bool = False,
    incremental: bool = False,
    link_dest: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Atomically snapshot `data_dir` and/or Multi-VM catalog+ObjectStore into `dest_dir`.

    R2 E2-3: by default the backup is METADATA-ONLY: the PostgreSQL dump, the license witness,
    auto-generated parsers and prevalence tables. Event data (manifest, segments, WAL, cold
    parquet, OTel spans/metrics, the Multi-VM segment catalog and its ObjectStore objects) is
    copied only with `include_events=True` (`--include-events`).

    With `incremental=True` or `link_dest=<prior_snapshot_dir>` alongside `include_events=True`,
    unchanged immutable `.seg` files are hardlinked from the prior verified snapshot (saving disk
    space and write I/O) while all mutable files (manifest, WAL, Postgres dump, metadata) are
    always written fresh. Cross-device (`EXDEV`) or unsupported filesystems transparently fall
    back to normal durable copy.
    """
    if pg_url and pg_dump_file is not None:
        raise BackupError("--pg-url and --pg-dump-file cannot be used together")
    if data_dir is None and not catalog_url and not pg_url and pg_dump_file is None:
        raise BackupError("backup requires --data-dir, --catalog-url and/or --pg-url")
    if data_dir is not None and not data_dir.is_dir():
        raise BackupError(f"data directory does not exist: {data_dir}")
    if pg_dump_file is not None:
        if pg_dump_file.is_symlink() or not pg_dump_file.is_file():
            raise BackupError(f"PostgreSQL dump file does not exist or is not a regular file: {pg_dump_file}")
        st = pg_dump_file.stat()
        if st.st_size <= 0:
            raise BackupError(f"PostgreSQL dump file is empty (0 bytes): {pg_dump_file}")
    if license_witness_dir is not None and not license_witness_dir.is_dir():
        raise BackupError(f"license witness directory does not exist: {license_witness_dir}")
    if object_store_dir is not None and not object_store_dir.is_dir():
        raise BackupError(f"object store directory does not exist: {object_store_dir}")
    if link_dest is not None and (link_dest.is_symlink() or not link_dest.is_dir()):
        raise BackupError(f"--link-dest directory does not exist or is not a directory: {link_dest}")
    if dest_dir.exists() and not force:
        raise BackupError(f"backup destination already exists (use --force to replace): {dest_dir}")

    dest_dir.parent.mkdir(parents=True, exist_ok=True)
    staging = dest_dir.parent / f".{dest_dir.name}.backup-staging.{os.getpid()}.{secrets.token_hex(6)}"
    staging.mkdir(mode=DIR_MODE_PRIVATE, parents=False, exist_ok=False)
    os.chmod(staging, DIR_MODE_PRIVATE)

    try:
        copied_records: dict[str, dict[str, Any]] = {}
        samples_stripped = 0
        discovery: ManifestDiscovery | None = None
        torn_delta_tail_repaired = False
        consistency_converged = True
        backup_warnings: list[str] = []

        incremental_enabled = bool(incremental or link_dest is not None)
        resolved_link_dest: pathlib.Path | None = None
        prior_segment_index: dict[str, tuple[pathlib.Path, str, int]] = {}
        hardlinks_disabled = False
        hardlink_fallback_warned = False
        hardlinked_segments: dict[str, int] = {}
        copied_segments: set[str] = set()

        if include_events and incremental_enabled:
            if link_dest is not None:
                loaded = _load_prior_segment_index(link_dest)
                if loaded is not None:
                    prior_segment_index = loaded[0]
                    resolved_link_dest = link_dest.resolve()
                else:
                    msg = (
                        f"--link-dest {link_dest} does not contain a valid --include-events "
                        f"{BACKUP_MANIFEST_NAME}; copying all segments fresh"
                    )
                    backup_warnings.append(msg)
                    print(f"WARNING: {msg}", file=sys.stderr)
            else:
                found_prior = find_latest_prior_snapshot(dest_dir.parent, exclude_dir=dest_dir)
                if found_prior is not None:
                    resolved_link_dest = found_prior[0].resolve()
                    prior_segment_index = found_prior[1]

        def record_staged(rel: pathlib.PurePosixPath, digest: str, size: int, category: str) -> None:
            copied_records[rel.as_posix()] = {
                "path": rel.as_posix(),
                "size_bytes": size,
                "sha256": digest,
                "category": category,
            }

        def stage_rel(src_root: pathlib.Path, rel_str: str, category: str, required: bool = True) -> bool:
            nonlocal hardlinks_disabled, hardlink_fallback_warned
            rel = validate_safe_relpath(rel_str)
            rel_key = rel.as_posix()
            src = resolve_within(src_root, rel)
            if not src.exists():
                if required:
                    raise BackupError(f"referenced file missing from {src_root}: {rel_str}")
                return False
            if not src.is_file():
                raise BackupError(f"expected regular file at {src}")
            dst = resolve_within(staging, rel)
            is_immutable_seg = category in IMMUTABLE_SEGMENT_CATEGORIES and rel_key.endswith(".seg")
            if is_immutable_seg and not hardlinks_disabled and rel_key in prior_segment_index:
                digest, size, linked, disable_hl, fb_reason = _try_hardlink_immutable_segment(
                    src,
                    dst,
                    prior_segment_index[rel_key],
                    root_boundary=staging,
                )
                if linked and digest is not None:
                    record_staged(rel, digest, size, category)
                    hardlinked_segments[rel_key] = size
                    copied_segments.discard(rel_key)
                    return True
                if disable_hl:
                    hardlinks_disabled = True
                if fb_reason and not hardlink_fallback_warned:
                    hardlink_fallback_warned = True
                    backup_warnings.append(fb_reason)
                    print(f"WARNING: {fb_reason}", file=sys.stderr)
            digest, size = copy_file_durable(src, dst, mode=FILE_MODE_PRIVATE, root_boundary=staging)
            record_staged(rel, digest, size, category)
            if is_immutable_seg:
                copied_segments.add(rel_key)
                hardlinked_segments.pop(rel_key, None)
            return True

        # Single-VM / local NVMe data_dir snapshot
        if data_dir is not None:
            consistency_converged = False
            for pass_idx in range(CONSISTENCY_MAX_PASSES):
                before_sig = _manifest_fingerprints(data_dir)
                discovery = discover_manifest_references(data_dir, tolerate_torn_tail=True)

                if discovery.torn_tail_detected and pass_idx < CONSISTENCY_MAX_PASSES - 1:
                    # Brief pause so a concurrent in-flight append can complete before sanitizing.
                    time.sleep(0.02)
                    continue

                if not include_events:
                    # Metadata-only: prevalence tables are the only data_dir files to copy here.
                    for prev in sorted(discovery.prevalence_files):
                        stage_rel(data_dir, prev, "prevalence", required=False)
                    if _manifest_fingerprints(data_dir) == before_sig:
                        consistency_converged = True
                        break
                    continue

                if (data_dir / MANIFEST_NAME).is_file():
                    stage_rel(data_dir, MANIFEST_NAME, "manifest", required=True)

                if (data_dir / MANIFEST_DELTAS_NAME).is_file():
                    if discovery.torn_tail_detected:
                        # Sanitize only the incomplete trailing line in the snapshot copy so the
                        # backup contains 100% valid JSONL while preserving all complete deltas.
                        clean_bytes = (
                            "\n".join(discovery.valid_delta_lines)
                            + ("\n" if discovery.valid_delta_lines else "")
                        ).encode("utf-8")
                        rel = validate_safe_relpath(MANIFEST_DELTAS_NAME)
                        dst = resolve_within(staging, rel)
                        digest, size = atomic_write_bytes(
                            dst, clean_bytes, mode=FILE_MODE_PRIVATE, root_boundary=staging
                        )
                        record_staged(rel, digest, size, "manifest_delta")
                        torn_delta_tail_repaired = True
                    else:
                        stage_rel(data_dir, MANIFEST_DELTAS_NAME, "manifest_delta", required=True)
                        torn_delta_tail_repaired = False

                for prev in sorted(discovery.prevalence_files):
                    stage_rel(data_dir, prev, "prevalence", required=False)

                for seg_name in sorted(discovery.active_segments):
                    if seg_name not in copied_records:
                        stage_rel(data_dir, seg_name, "segment", required=True)

                for tomb_name in sorted(discovery.optional_segments):
                    if tomb_name not in copied_records:
                        stage_rel(data_dir, tomb_name, "segment_tombstone", required=False)

                # Snapshot WAL consistently alongside manifest/segments; tolerate WAL files pruned
                # mid-flush while re-verifying manifest fingerprints below.
                wal_rel_paths = walk_subtree_files(data_dir, "wal")
                current_wal_set = {p.as_posix() for p in wal_rel_paths}
                for existing_key in list(copied_records):
                    if copied_records[existing_key]["category"] == "wal" and existing_key not in current_wal_set:
                        stale_file = resolve_within(staging, validate_safe_relpath(existing_key))
                        if stale_file.exists():
                            stale_file.unlink()
                        copied_records.pop(existing_key, None)
                wal_changed = False
                for rel_posix in wal_rel_paths:
                    try:
                        if not stage_rel(data_dir, rel_posix.as_posix(), "wal", required=False):
                            wal_changed = True
                    except FileNotFoundError:
                        wal_changed = True

                after_sig = _manifest_fingerprints(data_dir)
                if after_sig == before_sig and not wal_changed:
                    consistency_converged = True
                    break

            assert discovery is not None
            if not consistency_converged:
                msg = (
                    f"manifest/WAL continued mutating across all {CONSISTENCY_MAX_PASSES} consistency passes; "
                    "pause writers or re-run during lower ingest load for a quiescent point-in-time snapshot"
                )
                backup_warnings.append(msg)
                print(f"WARNING: {msg}", file=sys.stderr)

            if include_events:
                # Snapshot cold/*.parquet (plus any nested cold/ artifacts)
                for rel_posix in walk_subtree_files(data_dir, "cold"):
                    cat = "cold_parquet" if rel_posix.name.endswith(".parquet") else "cold"
                    stage_rel(data_dir, rel_posix.as_posix(), cat, required=True)
                for cold_rel in sorted(discovery.cold_files):
                    if cold_rel not in copied_records and (data_dir / cold_rel).is_file():
                        cat = "cold_parquet" if cold_rel.endswith(".parquet") else "cold"
                        stage_rel(data_dir, cold_rel, cat, required=False)
                # OTel spans/metrics are telemetry events.
                for rel_posix in walk_subtree_files(data_dir, "otel"):
                    stage_rel(data_dir, rel_posix.as_posix(), "otel", required=True)

            # Snapshot auto_parsers/ subtree. Metadata-only: parser YAML without its raw samples
            # (R3-a6-15); with --include-events (raw events are in the backup anyway) as is.
            for rel_posix in walk_subtree_files(data_dir, "auto_parsers"):
                name = rel_posix.name
                if not include_events and name.endswith((".yaml", ".yml")):
                    rel = validate_safe_relpath(rel_posix.as_posix())
                    src = resolve_within(data_dir, rel)
                    text = src.read_text(encoding="utf-8")
                    new_text, n = strip_parser_yaml_samples(text)
                    dst = resolve_within(staging, rel)
                    digest, size = atomic_write_bytes(
                        dst, new_text.encode("utf-8"), mode=FILE_MODE_PRIVATE, root_boundary=staging
                    )
                    record_staged(rel, digest, size, "auto_parsers")
                    samples_stripped += n
                    continue
                stage_rel(data_dir, rel_posix.as_posix(), "auto_parsers", required=True)

            # Snapshot in-data-dir .license_witness when present
            if (data_dir / LICENSE_WITNESS_FILENAME).is_file():
                stage_rel(data_dir, LICENSE_WITNESS_FILENAME, "license_witness", required=True)

        # Snapshot dedicated writable --license-witness-dir/.license_witness when present
        if license_witness_dir is not None:
            witness_src = resolve_within(license_witness_dir, validate_safe_relpath(LICENSE_WITNESS_FILENAME))
            if witness_src.is_file():
                witness_rel = validate_safe_relpath(LICENSE_WITNESS_BACKUP_RELPATH)
                witness_dst = resolve_within(staging, witness_rel)
                digest, size = copy_file_durable(
                    witness_src, witness_dst, mode=FILE_MODE_PRIVATE, root_boundary=staging
                )
                record_staged(witness_rel, digest, size, "license_witness")

        # Multi-VM backup mode: dump `nanostore_segments` catalog and sync referenced ObjectStore keys
        includes_multivm_catalog = False
        multivm_object_count = 0
        if catalog_url and include_events:
            cat_rel = validate_safe_relpath(MULTIVM_CATALOG_RELPATH)
            cat_dst = resolve_within(staging, cat_rel)
            catalog_rows = dump_multivm_catalog(
                catalog_url,
                cat_dst,
                psql_bin=psql_bin,
                pg_password=pg_password,
                root_boundary=staging,
            )
            cat_sha, cat_size = sha256_file(cat_dst)
            record_staged(cat_rel, cat_sha, cat_size, "multivm_catalog")
            includes_multivm_catalog = True

            if catalog_rows and source_s3_cfg is None and object_store_dir is None:
                raise BackupError(
                    "multi-VM catalog contains active segments; specify --source-s3-bucket or "
                    "--object-store-dir to sync referenced ObjectStore keys"
                )

            src_s3_client = S3Client(source_s3_cfg) if source_s3_cfg is not None else None
            seen_keys: set[str] = set()
            for row in catalog_rows:
                obj_key_rel = validate_safe_relpath(row["object_key"])
                obj_key_str = obj_key_rel.as_posix()
                if obj_key_str in seen_keys:
                    continue
                seen_keys.add(obj_key_str)
                staged_rel = validate_safe_relpath(f"{MULTIVM_OBJECTS_PREFIX}/{obj_key_str}")
                staged_dst = resolve_within(staging, staged_rel)
                if object_store_dir is not None:
                    src_obj = resolve_within(object_store_dir, obj_key_rel)
                    if not src_obj.is_file():
                        raise BackupError(f"referenced ObjectStore key missing locally: {obj_key_str}")
                    actual_sha, actual_size = copy_file_durable(
                        src_obj, staged_dst, mode=FILE_MODE_PRIVATE, root_boundary=staging
                    )
                else:
                    assert src_s3_client is not None
                    src_s3_client.get_file(obj_key_str, staged_dst, root_boundary=staging)
                    actual_sha, actual_size = sha256_file(staged_dst)

                expected_cat_sha = str(row.get("sha256") or "").strip()
                if expected_cat_sha and SHA256_HEX_RE.fullmatch(expected_cat_sha):
                    if actual_sha.lower() != expected_cat_sha.lower():
                        raise BackupError(
                            f"ObjectStore SHA-256 mismatch for {obj_key_str}: "
                            f"catalog={expected_cat_sha}, actual={actual_sha}"
                        )
                record_staged(staged_rel, actual_sha, actual_size, "multivm_object")
                multivm_object_count += 1

        # Optional full PostgreSQL dump
        includes_postgres = False
        if pg_url:
            dump_rel = validate_safe_relpath(PG_DUMP_RELPATH)
            dump_dst = resolve_within(staging, dump_rel)
            run_pg_dump(
                pg_url,
                dump_dst,
                pg_dump_bin=pg_dump_bin,
                pg_password=pg_password,
                root_boundary=staging,
            )
            digest, size = sha256_file(dump_dst)
            record_staged(dump_rel, digest, size, "postgres")
            includes_postgres = True
        elif pg_dump_file is not None:
            dump_rel = validate_safe_relpath(PG_DUMP_RELPATH)
            dump_dst = resolve_within(staging, dump_rel)
            digest, size = copy_file_durable(
                pg_dump_file,
                dump_dst,
                mode=FILE_MODE_PRIVATE,
                root_boundary=staging,
            )
            if size <= 0:
                raise BackupError(f"PostgreSQL dump file is empty (0 bytes): {pg_dump_file}")
            record_staged(dump_rel, digest, size, "postgres")
            includes_postgres = True

        file_list = [copied_records[k] for k in sorted(copied_records)]
        total_bytes = sum(int(entry["size_bytes"]) for entry in file_list)
        segment_count = sum(1 for entry in file_list if entry["category"] == "segment")
        cold_parquet_count = sum(1 for entry in file_list if entry["category"] == "cold_parquet")
        wal_file_count = sum(1 for entry in file_list if entry["category"] == "wal")
        includes_license_witness = any(entry["category"] == "license_witness" for entry in file_list)
        license_witness_note = build_license_witness_note(includes_license_witness)
        incremental_hardlinked_segments = len(hardlinked_segments)
        incremental_copied_segments = len(copied_segments)
        bytes_saved_by_hardlinks = sum(hardlinked_segments.values())
        manifest_gen = discovery.generation if discovery is not None else 0

        backup_manifest: dict[str, Any] = {
            "format_version": BACKUP_FORMAT_VERSION,
            "tool": "nano-ocsf-backup",
            "includes_events": include_events,
            # Wave 6B: raw sample blocks removed from parser YAML (metadata-only backups).
            "parser_samples_stripped": samples_stripped,
            "mode": "multivm" if includes_multivm_catalog else "single",
            "created_at_utc": utc_now_iso(),
            "source_data_dir": str(data_dir.resolve()) if data_dir is not None else None,
            "manifest_generation": manifest_gen,
            "segment_count": segment_count,
            "cold_parquet_count": cold_parquet_count,
            "wal_file_count": wal_file_count,
            "multivm_object_count": multivm_object_count,
            "file_count": len(file_list),
            "total_bytes": total_bytes,
            "includes_postgres": includes_postgres,
            "includes_multivm_catalog": includes_multivm_catalog,
            "includes_license_witness": includes_license_witness,
            "license_witness_note": license_witness_note,
            "incremental_enabled": incremental_enabled and include_events,
            "incremental_link_dest": str(resolved_link_dest) if resolved_link_dest is not None else None,
            "incremental_hardlinked_segments": incremental_hardlinked_segments,
            "incremental_copied_segments": incremental_copied_segments,
            "bytes_saved_by_hardlinks": bytes_saved_by_hardlinks,
            "torn_delta_tail_repaired": torn_delta_tail_repaired,
            "files": file_list,
            "files_sha256": canonical_files_digest(file_list),
        }
        atomic_write_json(
            staging / BACKUP_MANIFEST_NAME,
            backup_manifest,
            mode=FILE_MODE_PRIVATE,
            root_boundary=staging,
        )

        # Publish staging directory atomically into dest_dir
        _atomic_swap_directory(staging, dest_dir, force=force, keep_previous=False)
        staging = None  # type: ignore[assignment]

        # Optional S3/RustFS upload: upload all data files first, then backup_manifest.json LAST
        s3_uploaded = 0
        if s3_cfg is not None:
            client = S3Client(s3_cfg)
            for entry in file_list:
                rel = validate_safe_relpath(entry["path"])
                local_path = resolve_within(dest_dir, rel)
                client.put_file(rel.as_posix(), local_path, entry["sha256"], int(entry["size_bytes"]))
                s3_uploaded += 1
            manifest_local = dest_dir / BACKUP_MANIFEST_NAME
            m_sha, m_size = sha256_file(manifest_local)
            client.put_file(BACKUP_MANIFEST_NAME, manifest_local, m_sha, m_size)
            s3_uploaded += 1

        return {
            "status": "ok",
            "mode": backup_manifest["mode"],
            "includes_events": include_events,
            "parser_samples_stripped": samples_stripped,
            "dest_dir": str(dest_dir),
            "manifest_generation": manifest_gen,
            "segment_count": segment_count,
            "cold_parquet_count": cold_parquet_count,
            "wal_file_count": wal_file_count,
            "multivm_object_count": multivm_object_count,
            "file_count": len(file_list),
            "total_bytes": total_bytes,
            "includes_postgres": includes_postgres,
            "includes_multivm_catalog": includes_multivm_catalog,
            "includes_license_witness": includes_license_witness,
            "license_witness_note": license_witness_note,
            "incremental_enabled": incremental_enabled and include_events,
            "incremental_link_dest": str(resolved_link_dest) if resolved_link_dest is not None else None,
            "incremental_hardlinked_segments": incremental_hardlinked_segments,
            "incremental_copied_segments": incremental_copied_segments,
            "bytes_saved_by_hardlinks": bytes_saved_by_hardlinks,
            "torn_delta_tail_repaired": torn_delta_tail_repaired,
            "consistency_converged": consistency_converged,
            "warnings": backup_warnings,
            "s3_uploaded_objects": s3_uploaded,
        }
    finally:
        if staging is not None and staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


def verify_backup(
    backup_dir: pathlib.Path,
    *,
    allow_extra_files: bool = False,
) -> dict[str, Any]:
    """Verify SHA-256 checksums, sizes, manifest completeness, catalog objects, and path safety."""
    errors: list[str] = []
    if not backup_dir.is_dir():
        return {"ok": False, "backup_dir": str(backup_dir), "errors": [f"backup directory missing: {backup_dir}"]}

    bm_path = backup_dir / BACKUP_MANIFEST_NAME
    if not bm_path.is_file():
        return {"ok": False, "backup_dir": str(backup_dir), "errors": [f"missing {BACKUP_MANIFEST_NAME}"]}

    try:
        bm = json.loads(bm_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {"ok": False, "backup_dir": str(backup_dir), "errors": [f"invalid {BACKUP_MANIFEST_NAME}: {exc}"]}

    if not isinstance(bm, dict):
        return {"ok": False, "backup_dir": str(backup_dir), "errors": [f"{BACKUP_MANIFEST_NAME} must be a JSON object"]}

    if bm.get("format_version") != BACKUP_FORMAT_VERSION:
        errors.append(f"unsupported backup format_version: {bm.get('format_version')!r}")

    files = bm.get("files")
    if not isinstance(files, list):
        errors.append("backup_manifest.json missing 'files' list")
        return {"ok": False, "backup_dir": str(backup_dir), "errors": errors}

    expected_digest = bm.get("files_sha256")
    if expected_digest is not None:
        actual_digest = canonical_files_digest(files)
        if actual_digest != expected_digest:
            errors.append(
                f"files_sha256 mismatch: expected {expected_digest}, got {actual_digest}"
            )

    expected_paths: dict[str, dict[str, Any]] = {}
    verified_files = 0
    verified_bytes = 0

    for entry in files:
        if not isinstance(entry, dict):
            errors.append(f"invalid file entry in manifest: {entry!r}")
            continue
        raw_path = entry.get("path")
        expected_sha = entry.get("sha256")
        expected_size = entry.get("size_bytes")
        try:
            rel = validate_safe_relpath(raw_path)
            full_path = resolve_within(backup_dir, rel)
        except BackupError as exc:
            errors.append(str(exc))
            continue

        rel_str = rel.as_posix()
        if rel_str in expected_paths:
            errors.append(f"duplicate file entry in manifest: {rel_str}")
            continue
        expected_paths[rel_str] = entry

        if not full_path.exists():
            errors.append(f"missing file: {rel_str}")
            continue
        if not full_path.is_file():
            errors.append(f"not a regular file: {rel_str}")
            continue

        actual_sha, actual_size = sha256_file(full_path)
        if expected_size is not None and actual_size != int(expected_size):
            errors.append(
                f"size mismatch for {rel_str}: expected {expected_size}, got {actual_size}"
            )
            continue
        if not isinstance(expected_sha, str) or actual_sha != expected_sha:
            errors.append(
                f"SHA-256 mismatch for {rel_str}: expected {expected_sha}, got {actual_sha}"
            )
            continue
        verified_files += 1
        verified_bytes += actual_size

    # Verify active segments referenced by manifest.json + manifest.deltas.jsonl exist in backup
    if (backup_dir / MANIFEST_NAME).is_file() or (backup_dir / MANIFEST_DELTAS_NAME).is_file():
        try:
            disc = discover_manifest_references(backup_dir, tolerate_torn_tail=False)
            for seg_name in sorted(disc.active_segments):
                if seg_name not in expected_paths:
                    errors.append(f"active segment referenced by manifest missing from backup_manifest: {seg_name}")
        except BackupError as exc:
            errors.append(f"manifest integrity error: {exc}")

    # Verify Multi-VM catalog referenced ObjectStore keys exist in backup
    cat_path = backup_dir / MULTIVM_CATALOG_RELPATH
    if cat_path.is_file():
        try:
            for lineno, line in enumerate(cat_path.read_text(encoding="utf-8").splitlines(), start=1):
                text = line.strip()
                if not text:
                    continue
                row = json.loads(text)
                obj_key = validate_safe_relpath(row["object_key"]).as_posix()
                obj_rel = f"{MULTIVM_OBJECTS_PREFIX}/{obj_key}"
                if obj_rel not in expected_paths:
                    errors.append(f"catalog object missing from backup_manifest ({MULTIVM_CATALOG_RELPATH}:{lineno}): {obj_rel}")
                else:
                    cat_sha = str(row.get("sha256") or "").strip()
                    if cat_sha and SHA256_HEX_RE.fullmatch(cat_sha):
                        if str(expected_paths[obj_rel].get("sha256", "")).lower() != cat_sha.lower():
                            errors.append(f"catalog SHA-256 mismatch for {obj_rel}")
        except (OSError, ValueError, KeyError, BackupError) as exc:
            errors.append(f"multi-VM catalog integrity error: {exc}")

    # Detect unexpected extra files unless explicitly permitted
    if not allow_extra_files:
        for dirpath, dirnames, filenames in os.walk(backup_dir, followlinks=False):
            dirnames.sort()
            filenames.sort()
            cur = pathlib.Path(dirpath)
            for d in dirnames:
                if (cur / d).is_symlink():
                    errors.append(f"unexpected symlink directory: {(cur / d).relative_to(backup_dir).as_posix()}")
            for fname in filenames:
                full = cur / fname
                rel_str = full.relative_to(backup_dir).as_posix()
                if full.is_symlink():
                    errors.append(f"unexpected symlink file: {rel_str}")
                elif rel_str != BACKUP_MANIFEST_NAME and rel_str not in expected_paths:
                    errors.append(f"unexpected untracked file in backup: {rel_str}")

    return {
        "ok": len(errors) == 0,
        "backup_dir": str(backup_dir),
        "mode": bm.get("mode", "single"),
        "verified_files": verified_files,
        "verified_bytes": verified_bytes,
        "includes_postgres": bool(bm.get("includes_postgres", False)),
        "includes_multivm_catalog": bool(bm.get("includes_multivm_catalog", False)),
        "includes_events": bool(bm.get("includes_events", True)),
        "includes_license_witness": bool(bm.get("includes_license_witness", False)),
        "license_witness_note": bm.get("license_witness_note")
        or build_license_witness_note(bool(bm.get("includes_license_witness", False))),
        "manifest_generation": bm.get("manifest_generation", 0),
        "errors": errors,
    }


def _atomic_swap_directory(
    staging: pathlib.Path,
    target: pathlib.Path,
    *,
    force: bool,
    keep_previous: bool,
) -> pathlib.Path | None:
    """Atomically swap `staging` into `target` on the same filesystem with rollback on failure."""
    fsync_dir(staging)
    if target.is_symlink():
        raise BackupError(f"refusing to replace symlink target: {target}")
    if not target.exists():
        os.rename(staging, target)
        fsync_dir(target.parent)
        return None

    if not force:
        raise BackupError(f"target directory already exists (use --force to replace): {target}")

    prev_dir = target.parent / f".{target.name}.prev.{os.getpid()}.{secrets.token_hex(6)}"
    os.rename(target, prev_dir)
    try:
        os.rename(staging, target)
        fsync_dir(target.parent)
    except BaseException:
        try:
            if not target.exists() and prev_dir.exists():
                os.rename(prev_dir, target)
                fsync_dir(target.parent)
        except OSError:
            pass
        raise

    if keep_previous:
        return prev_dir
    shutil.rmtree(prev_dir, ignore_errors=True)
    return None


def download_backup_from_s3(s3_cfg: S3Config, dest_dir: pathlib.Path) -> pathlib.Path:
    """Download `backup_manifest.json` and all listed files from S3/RustFS into `dest_dir` (`0o700`/`0o600`)."""
    client = S3Client(s3_cfg)
    ensure_private_dir(dest_dir)
    bm_path = dest_dir / BACKUP_MANIFEST_NAME
    client.get_file(BACKUP_MANIFEST_NAME, bm_path, root_boundary=dest_dir)
    try:
        bm = json.loads(bm_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BackupError(f"downloaded {BACKUP_MANIFEST_NAME} is invalid JSON: {exc}") from exc
    files = bm.get("files")
    if not isinstance(files, list):
        raise BackupError(f"downloaded {BACKUP_MANIFEST_NAME} missing 'files' list")
    for entry in files:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise BackupError(f"invalid entry in downloaded {BACKUP_MANIFEST_NAME}: {entry!r}")
        rel = validate_safe_relpath(entry["path"])
        dst = resolve_within(dest_dir, rel)
        client.get_file(rel.as_posix(), dst, root_boundary=dest_dir)
    return dest_dir


def strip_parser_yaml_samples(text: str) -> tuple[str, int]:
    """Wave 6B (R3-a6-15): a metadata-only backup must not carry raw log lines. Forge writes
    `parser.yaml` (and `.revisions/.../vN.yaml`) with serde_yaml: a top-level `samples:` list and
    `ir.golden_samples:`, both raw source events. Each such block becomes an empty list; the
    parser itself (VRL, routing, mappings) is kept, so a restored node parses exactly as before.
    Drift repair of such a parser needs fresh golden samples (it fails closed without them).
    Returns (new_text, blocks_stripped)."""
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    stripped = 0
    i = 0
    in_ir = False
    while i < len(lines):
        line = lines[i]
        bare = line.rstrip("\r\n")
        indent = len(bare) - len(bare.lstrip(" "))
        if indent == 0 and bare and not bare.startswith(("-", "#", " ")):
            in_ir = bare.startswith("ir:")
        key = bare.strip()
        target = (indent == 0 and key.startswith("samples:")) or (
            in_ir and indent == 2 and key.startswith("golden_samples:")
        )
        if target and key.split(":", 1)[1].strip() not in ("[]",):
            out.append(" " * indent + key.split(":", 1)[0] + ": []\n")
            stripped += 1
            i += 1
            # The block: deeper lines, blank lines, and list items at the key's own indent.
            while i < len(lines):
                nxt = lines[i].rstrip("\r\n")
                n_indent = len(nxt) - len(nxt.lstrip(" "))
                if nxt.strip() == "" or n_indent > indent or (n_indent == indent and nxt.lstrip(" ").startswith("- ")) \
                        or (n_indent == indent and nxt.strip() == "-"):
                    i += 1
                    continue
                break
            continue
        out.append(line)
        i += 1
    return "".join(out), stripped


GDPR_RULES_FILENAME = "gdpr_erasure_rules.json"
GDPR_RECEIPTS_FILENAME = "gdpr_erasure_receipts.jsonl"
GDPR_REAPPLY_MARKER = ".gdpr_reapply_pending"
# Wave 6B (R3-a3-7): the install's key for keyed receipt hashes. Never put in a backup (with the
# receipts it would make them brute-forceable again); a restore keeps the target node's key.
GDPR_RECEIPT_KEY_FILENAME = "gdpr_receipt.key"
GDPR_DONE_JOBS_SQL = (
    "SELECT json_build_object('tenant_id', tenant_id, 'subject_hash', subject_sha256, "
    "'subject_len', subject_len, 'mode', mode, "
    "'created_at_ms', (extract(epoch from created_at) * 1000)::bigint, "
    "'updated_at_ms', (extract(epoch from COALESCE(updated_at, created_at)) * 1000)::bigint)::text "
    "FROM nanostore_gdpr_erase_jobs WHERE status IN ('done', 'pending') ORDER BY COALESCE(updated_at, created_at)"
)


def _iso_to_ms(value: str) -> int:
    try:
        return int(dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp() * 1000)
    except (TypeError, ValueError):
        return 0


def _read_gdpr_receipts(path: pathlib.Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(rec, dict) and rec.get("tenant_id") and rec.get("subject_hashes"):
            out.append(rec)
    return out


def fetch_done_gdpr_jobs(pg_url: str, *, psql_bin: str = "psql", pg_password: str | None = None) -> list[dict[str, Any]]:
    """Completed nanostore erasure jobs from the API's Postgres (hash + length, never plaintext)."""
    env, _db = pg_env_from_url(pg_url, pg_password=pg_password)
    cmd = [psql_bin, "--no-psqlrc", "--tuples-only", "--no-align", "-v", "ON_ERROR_STOP=1", "-c", GDPR_DONE_JOBS_SQL]
    try:
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    except FileNotFoundError as exc:
        raise BackupError(f"psql binary not found ({psql_bin!r}): {exc}") from exc
    if proc.returncode != 0:
        raise BackupError(f"reading completed GDPR erasure jobs failed: {proc.stderr.strip() or proc.stdout.strip()}")
    jobs = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line:
            jobs.append(json.loads(line))
    return jobs


def rearm_gdpr_erasures(
    target_dir: pathlib.Path,
    backup_created_ms: int,
    prior_receipts: list[dict[str, Any]],
    done_jobs: list[dict[str, Any]],
) -> int:
    """R3-a3-1: an events backup taken before an erasure brings the erased rows back. Every
    erasure that finished after the backup (from the replaced directory's receipts and the API's
    completed jobs) becomes an active rule again, and a marker makes nanostore re-run them at its
    next start before serving. Rules carry hashes and lengths only. Returns the number re-armed."""
    rules_path = target_dir / GDPR_RULES_FILENAME
    receipts_path = target_dir / GDPR_RECEIPTS_FILENAME
    try:
        rules = json.loads(rules_path.read_text(encoding="utf-8")) if rules_path.is_file() else []
        if not isinstance(rules, list):
            rules = []
    except json.JSONDecodeError:
        rules = []
    have = {r.get("rule_id") for r in rules if isinstance(r, dict)}
    restored_receipts = _read_gdpr_receipts(receipts_path)
    known_receipts = {r.get("rule_id") for r in restored_receipts}
    candidates: list[dict[str, Any]] = []
    for rec in prior_receipts:
        if int(rec.get("created_at_ms", 0)) >= backup_created_ms or rec.get("rule_id") not in known_receipts:
            candidates.append({
                "rule_id": rec.get("rule_id") or "",
                "tenant_id": rec["tenant_id"],
                "subject_hashes": list(rec["subject_hashes"]),
                "subject_lengths": list(rec.get("subject_lengths") or []),
                "created_at_ms": int(rec.get("created_at_ms", 0)),
                "mode": rec.get("mode", "drop_matching_rows"),
                # Wave 6B (R3-a3-7): receipts from this release hold keyed hashes; the re-armed
                # rule says so, and nanostore matches it with the install's receipt key
                # (gdpr_receipt.key in the data dir, kept across the restore, or
                # NANO_GDPR_RECEIPT_KEY). Older receipts have no field: plain SHA-256.
                **({"subject_hash_alg": rec["subject_hash_alg"]} if rec.get("subject_hash_alg") else {}),
            })
    for job in done_jobs:
        # Carbon-17 P1-10: compare max(created_at_ms, updated_at_ms) so a job queued before the
        # backup and executed after the backup is never skipped.
        effective_ts_ms = max(
            int(job.get("created_at_ms", 0)),
            int(job.get("updated_at_ms", 0)),
        )
        if effective_ts_ms < backup_created_ms:
            continue
        basis = f"{job['tenant_id']}|{job['subject_hash']}|{job['created_at_ms']}"
        candidates.append({
            "rule_id": "gdpr-rearm-" + hashlib.sha256(basis.encode()).hexdigest()[:24],
            "tenant_id": job["tenant_id"],
            "subject_hashes": [job["subject_hash"]],
            "subject_lengths": [int(job["subject_len"])] if job.get("subject_len") else [],
            # Re-armed rules erase everything ingested up to now: the job's own cutoff is
            # older than events that may have been restored.
            "created_at_ms": 0,
            "mode": job.get("mode", "drop_matching_rows"),
        })
    added = 0
    for c in candidates:
        if not c["rule_id"]:
            continue
        if c["rule_id"] in have:
            continue
        rules.append(c)
        have.add(c["rule_id"])
        added += 1
    if added:
        atomic_write_bytes(rules_path, (json.dumps(rules, indent=2) + "\n").encode(), mode=FILE_MODE_PRIVATE)
        # Keep the replaced directory's receipts as well, so a later restore still sees them.
        merged = restored_receipts + [r for r in prior_receipts if r.get("rule_id") not in known_receipts]
        atomic_write_bytes(
            receipts_path,
            "".join(json.dumps(r, sort_keys=True) + "\n" for r in merged).encode(),
            mode=FILE_MODE_PRIVATE,
        )
        atomic_write_bytes(target_dir / GDPR_REAPPLY_MARKER, f"{added}\n".encode(), mode=FILE_MODE_PRIVATE)
    return added


def restore_backup(
    backup_dir: pathlib.Path | None,
    target_dir: pathlib.Path,
    *,
    force: bool = False,
    keep_previous: bool = False,
    pg_url: str | None = None,
    pg_password: str | None = None,
    pg_restore_bin: str = "pg_restore",
    catalog_url: str | None = None,
    psql_bin: str = "psql",
    s3_cfg: S3Config | None = None,
    license_witness_dir: pathlib.Path | None = None,
    object_store_dir: pathlib.Path | None = None,
    target_s3_cfg: S3Config | None = None,
    gdpr_jobs_pg_url: str | None = None,
) -> dict[str, Any]:
    """Verify every SHA-256 in backup, stage on target FS, and atomically swap into `target_dir`.

    For Multi-VM backups, ObjectStore keys are restored BEFORE importing `catalog/nanostore_segments.jsonl`
    into PostgreSQL `nanostore_segments` via `--catalog-url` so reader nodes never see catalog rows
    referencing missing objects.
    """
    temp_s3_dir: tempfile.TemporaryDirectory[str] | None = None
    try:
        if s3_cfg is not None:
            temp_s3_dir = tempfile.TemporaryDirectory(prefix="nano-ocsf-s3-restore-")
            os.chmod(temp_s3_dir.name, DIR_MODE_PRIVATE)
            effective_backup = download_backup_from_s3(s3_cfg, pathlib.Path(temp_s3_dir.name))
        else:
            if backup_dir is None:
                raise BackupError("either --backup-dir or --s3-bucket must be specified")
            effective_backup = backup_dir

        # Step 1: Full pre-flight SHA-256 verification BEFORE touching target_dir
        report = verify_backup(effective_backup)
        if not report["ok"]:
            raise BackupError(
                "backup verification failed; target directory was NOT modified: "
                + "; ".join(report["errors"])
            )

        target_existed = target_dir.exists()
        if target_existed and not force:
            raise BackupError(f"target directory already exists (use --force to replace): {target_dir}")

        warnings: list[str] = []
        if target_existed and force:
            msg = (
                f"restoring into existing nanostore directory {target_dir}; ensure nano-ocsf writers/compactors "
                "are stopped before restore and restarted afterward to maintain manifest/WAL consistency"
            )
            warnings.append(msg)
            print(f"WARNING: {msg}", file=sys.stderr)
        if catalog_url:
            msg = (
                "importing Multi-VM catalog rows into live PostgreSQL nanostore_segments; "
                "ensure Multi-VM compactors/ingestors are paused or drained for point-in-time consistency"
            )
            warnings.append(msg)
            print(f"WARNING: {msg}", file=sys.stderr)

        bm = json.loads((effective_backup / BACKUP_MANIFEST_NAME).read_text(encoding="utf-8"))
        # Backups made before R2 E2-3 have no `includes_events` key and always held events.
        metadata_only = not bm.get("includes_events", True)
        # R3-a6-2: a metadata-only backup holds no manifest, segments, WAL, cold or OTel data, so it
        # must never replace a data directory: its files are restored IN PLACE and every existing
        # event file is kept.
        in_place = metadata_only and target_existed
        # R3-a3-1: receipts of erasures done on the directory being replaced (read before the swap).
        prior_receipts = (
            _read_gdpr_receipts(target_dir / GDPR_RECEIPTS_FILENAME) if target_existed and not metadata_only else []
        )
        # Wave 6B: the node's receipt key survives the swap (its receipts are keyed with it).
        prior_receipt_key: bytes | None = None
        if target_existed and not metadata_only and (target_dir / GDPR_RECEIPT_KEY_FILENAME).is_file():
            prior_receipt_key = (target_dir / GDPR_RECEIPT_KEY_FILENAME).read_bytes()
        if metadata_only:
            print(
                "nano-ocsf-backup: restoring a metadata-only backup "
                + (
                    "in place; existing event data in the target is kept."
                    if in_place
                    else "into a new directory; it holds no event data."
                ),
                file=sys.stderr,
            )
        target_dir.parent.mkdir(parents=True, exist_ok=True)
        staging = target_dir.parent / f".{target_dir.name}.restore-staging.{os.getpid()}.{secrets.token_hex(6)}"
        staging.mkdir(mode=DIR_MODE_PRIVATE, parents=False, exist_ok=False)
        os.chmod(staging, DIR_MODE_PRIVATE)

        restored_files = 0
        restored_bytes = 0
        multivm_objects_restored = 0
        license_witness_restored = False
        pg_dump_file: pathlib.Path | None = None
        catalog_jsonl_file: pathlib.Path | None = None
        witness_source_file: pathlib.Path | None = None
        multivm_objects: list[tuple[pathlib.PurePosixPath, pathlib.Path, dict[str, Any]]] = []

        try:
            for entry in bm["files"]:
                rel = validate_safe_relpath(entry["path"])
                rel_str = rel.as_posix()
                src = resolve_within(effective_backup, rel)
                category = entry.get("category", "")

                if category == "postgres" or rel_str == PG_DUMP_RELPATH:
                    pg_dump_file = src
                    continue

                if category == "multivm_catalog" or rel_str == MULTIVM_CATALOG_RELPATH:
                    catalog_jsonl_file = src

                if category == "license_witness" or rel_str in (
                    LICENSE_WITNESS_FILENAME,
                    LICENSE_WITNESS_BACKUP_RELPATH,
                ):
                    if license_witness_dir is not None:
                        witness_source_file = src
                        continue
                    # Restore .license_witness into target_dir/.license_witness when no separate dir given
                    target_witness_rel = validate_safe_relpath(LICENSE_WITNESS_FILENAME)
                    dst = resolve_within(staging, target_witness_rel)
                    actual_sha, actual_size = copy_file_durable(
                        src, dst, mode=FILE_MODE_PRIVATE, root_boundary=staging
                    )
                    if actual_sha != entry["sha256"] or actual_size != int(entry["size_bytes"]):
                        raise BackupError(f"staged copy integrity mismatch for {rel_str}")
                    restored_files += 1
                    restored_bytes += actual_size
                    license_witness_restored = True
                    continue

                if category == "multivm_object" and (object_store_dir is not None or target_s3_cfg is not None):
                    prefix_with_slash = f"{MULTIVM_OBJECTS_PREFIX}/"
                    obj_rel_str = rel_str[len(prefix_with_slash):] if rel_str.startswith(prefix_with_slash) else rel_str
                    multivm_objects.append((validate_safe_relpath(obj_rel_str), src, entry))
                    continue

                dst = resolve_within(staging, rel)
                actual_sha, actual_size = copy_file_durable(
                    src, dst, mode=FILE_MODE_PRIVATE, root_boundary=staging
                )
                if actual_sha != entry["sha256"] or actual_size != int(entry["size_bytes"]):
                    raise BackupError(
                        f"staged copy integrity mismatch for {rel_str}: "
                        f"expected {entry['sha256']} ({entry['size_bytes']}B), "
                        f"got {actual_sha} ({actual_size}B)"
                    )
                restored_files += 1
                restored_bytes += actual_size

            # Sync staged subdirectories for power-loss safety
            for sub in ("cold", "wal", "otel", "otel/spans", "otel/metrics", "auto_parsers", "catalog"):
                p = staging / sub
                if p.is_dir():
                    fsync_dir(p)

            # R2 E2-1: prove the catalog import works (in a rolled-back transaction) BEFORE the
            # swap and the object copy, so a failing import never leaves a half-restored node.
            if catalog_url and catalog_jsonl_file is not None and catalog_jsonl_file.is_file():
                restore_multivm_catalog(
                    catalog_url,
                    catalog_jsonl_file,
                    psql_bin=psql_bin,
                    pg_password=pg_password,
                    preflight=True,
                )

            # Carbon-04 P0-2: preserve `gdpr_receipt.key` and re-arm all post-backup GDPR
            # erasures inside `staging` BEFORE `_atomic_swap_directory` so a PG outage or crash
            # never exposes a restored directory without `.gdpr_reapply_pending`.
            gdpr_rearmed = 0
            if not metadata_only:
                if prior_receipt_key is not None and not (staging / GDPR_RECEIPT_KEY_FILENAME).exists():
                    atomic_write_bytes(
                        staging / GDPR_RECEIPT_KEY_FILENAME,
                        prior_receipt_key,
                        mode=FILE_MODE_PRIVATE,
                        root_boundary=staging,
                    )
                done_jobs = (
                    fetch_done_gdpr_jobs(gdpr_jobs_pg_url, psql_bin=psql_bin, pg_password=pg_password)
                    if gdpr_jobs_pg_url
                    else []
                )
                gdpr_rearmed = rearm_gdpr_erasures(
                    staging, _iso_to_ms(str(bm.get("created_at_utc", ""))), prior_receipts, done_jobs
                )
                fsync_dir(staging)

            if in_place:
                # Move each verified staged file over its target path (same filesystem, atomic
                # per file); nothing else in target_dir is touched.
                for staged in sorted(p for p in staging.rglob("*") if p.is_file()):
                    rel = staged.relative_to(staging)
                    dst = resolve_within(target_dir, validate_safe_relpath(rel.as_posix()))
                    dst.parent.mkdir(mode=DIR_MODE_PRIVATE, parents=True, exist_ok=True)
                    os.replace(staged, dst)
                    fsync_dir(dst.parent)
                previous_dir = None
            else:
                # Atomic swap on target filesystem
                previous_dir = _atomic_swap_directory(
                    staging, target_dir, force=force, keep_previous=keep_previous
                )
                staging = None  # type: ignore[assignment]
        finally:
            if staging is not None and staging.exists():
                shutil.rmtree(staging, ignore_errors=True)

        # Restore dedicated .license_witness atomically if requested
        if witness_source_file is not None and license_witness_dir is not None:
            ensure_private_dir(license_witness_dir)
            witness_dst = resolve_within(license_witness_dir, validate_safe_relpath(LICENSE_WITNESS_FILENAME))
            raw = witness_source_file.read_bytes()
            atomic_write_bytes(witness_dst, raw, mode=FILE_MODE_PRIVATE, root_boundary=license_witness_dir)
            license_witness_restored = True
            restored_files += 1
            restored_bytes += len(raw)

        # Restore Multi-VM ObjectStore keys FIRST so catalog imports never reference missing objects
        if multivm_objects:
            if object_store_dir is not None:
                ensure_private_dir(object_store_dir)
                for obj_rel, src, entry in multivm_objects:
                    dst = resolve_within(object_store_dir, obj_rel)
                    actual_sha, actual_size = copy_file_durable(
                        src, dst, mode=FILE_MODE_PRIVATE, root_boundary=object_store_dir
                    )
                    if actual_sha != entry["sha256"] or actual_size != int(entry["size_bytes"]):
                        raise BackupError(f"object store restore integrity mismatch for {obj_rel}")
                    multivm_objects_restored += 1
                    restored_bytes += actual_size
            elif target_s3_cfg is not None:
                client = S3Client(target_s3_cfg)
                for obj_rel, src, entry in multivm_objects:
                    client.put_file(obj_rel.as_posix(), src, entry["sha256"], int(entry["size_bytes"]))
                    multivm_objects_restored += 1
                    restored_bytes += int(entry["size_bytes"])

        if not metadata_only:
            if gdpr_rearmed:
                msg = (
                    f"{gdpr_rearmed} GDPR erasure(s) completed after this backup were re-armed; nanostore "
                    "re-applies them at its next start before serving (marker .gdpr_reapply_pending)"
                )
                warnings.append(msg)
                print(f"WARNING: {msg}", file=sys.stderr)
            elif not gdpr_jobs_pg_url and not prior_receipts:
                msg = (
                    "this backup holds events and no record of later GDPR erasures was available; pass "
                    "--gdpr-jobs-pg-url (the API database) so erasures done after the backup are re-applied"
                )
                warnings.append(msg)
                print(f"WARNING: {msg}", file=sys.stderr)

        pg_restored = False
        if pg_url:
            if pg_dump_file is None or not pg_dump_file.is_file():
                raise BackupError(
                    "PostgreSQL restore requested (--pg-url), but backup contains no PostgreSQL dump"
                )
            run_pg_restore(pg_url, pg_dump_file, pg_restore_bin=pg_restore_bin, pg_password=pg_password)
            pg_restored = True

        catalog_restored = False
        catalog_rows_total = 0
        catalog_rows_imported = 0
        if catalog_url:
            if catalog_jsonl_file is None or not catalog_jsonl_file.is_file():
                raise BackupError(
                    "Multi-VM catalog restore requested (--catalog-url), but backup contains no "
                    f"{MULTIVM_CATALOG_RELPATH}"
                )
            catalog_rows_total, catalog_rows_imported = restore_multivm_catalog(
                catalog_url,
                catalog_jsonl_file,
                psql_bin=psql_bin,
                pg_password=pg_password,
            )
            catalog_restored = True
            msg = (
                "catalog restored from a backup: it may be older than the object store. The "
                "compactor holds its orphan sweep while unreferenced objects are newer than the "
                "catalog; run `nano-spool rebuild-catalog` to re-register them"
            )
            warnings.append(msg)
            print(f"WARNING: {msg}", file=sys.stderr)
        elif catalog_jsonl_file is not None and not pg_url:
            msg = (
                f"backup contains {MULTIVM_CATALOG_RELPATH}, but --catalog-url was not supplied; "
                "catalog JSONL was copied into target_dir only and NOT imported into PostgreSQL nanostore_segments"
            )
            warnings.append(msg)
            print(f"WARNING: {msg}", file=sys.stderr)

        return {
            "status": "ok",
            "target_dir": str(target_dir),
            "restored_files": restored_files,
            "restored_bytes": restored_bytes,
            "multivm_objects_restored": multivm_objects_restored,
            "license_witness_restored": license_witness_restored,
            "pg_restored": pg_restored,
            "catalog_restored": catalog_restored,
            "catalog_rows_total": catalog_rows_total,
            "catalog_rows_imported": catalog_rows_imported,
            "warnings": warnings,
            "previous_dir": str(previous_dir) if previous_dir else None,
            "restored_in_place": in_place,
            "gdpr_rearmed": gdpr_rearmed,
        }
    finally:
        if temp_s3_dir is not None:
            temp_s3_dir.cleanup()


# --------------------------------------------------------------------------- CLI

def _add_s3_args(parser: argparse.ArgumentParser, *, flag_prefix: str = "s3-", label: str = "S3 / RustFS") -> None:
    attr_prefix = flag_prefix.replace("-", "_")
    parser.add_argument(f"--{flag_prefix}endpoint", default="", help=f"{label} endpoint URL (e.g. http://127.0.0.1:9000)")
    parser.add_argument(f"--{flag_prefix}bucket", default="", help=f"{label} bucket name")
    parser.add_argument(f"--{flag_prefix}prefix", default="", help=f"Object key prefix inside {label} bucket")
    parser.add_argument(f"--{flag_prefix}region", default="", help=f"{label} region (default: us-east-1)")
    parser.add_argument(
        f"--{flag_prefix}access-key",
        default="",
        help=f"{label} access key (or NANO_BACKUP_S3_ACCESS_KEY / NANO_COLD_TIER_ACCESS_KEY_ID / AWS_ACCESS_KEY_ID)",
    )
    parser.add_argument(
        f"--{flag_prefix}secret-key-file",
        default="",
        help=f"File containing {label} secret key (or set NANO_BACKUP_S3_SECRET_KEY / AWS_SECRET_ACCESS_KEY)",
    )
    parser.add_argument(
        f"--{flag_prefix}session-token-file",
        default="",
        help=f"File containing optional {label} STS session token (or set NANO_BACKUP_S3_SESSION_TOKEN / AWS_SESSION_TOKEN)",
    )
    # Deprecated plaintext flags kept solely to fail closed with an actionable security error.
    parser.add_argument(f"--{flag_prefix}secret-key", default=None, help=argparse.SUPPRESS)
    parser.add_argument(f"--{flag_prefix}session-token", default=None, help=argparse.SUPPRESS)
    parser.add_argument(
        f"--{flag_prefix}path-style",
        dest=f"{attr_prefix}path_style",
        action="store_true",
        default=None,
        help=f"Force path-style {label} URLs (default: auto, true for non-AWS endpoints)",
    )
    parser.add_argument(
        f"--{flag_prefix}virtual-host",
        dest=f"{attr_prefix}path_style",
        action="store_false",
        help=f"Use virtual-hosted-style {label} URLs",
    )


def _resolve_pg_url_and_password(
    cli_url: str,
    url_file: str,
    password_file: str,
    flag_name: str,
) -> tuple[str | None, str | None]:
    reject_url_embedded_password(cli_url, flag_name)
    url: str | None = None
    if url_file:
        url = read_secret_file(url_file, f"{flag_name}-file")
    elif cli_url:
        url = cli_url
    pg_password = read_secret_file(password_file, "--pg-password-file") if password_file else None
    return url, pg_password


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nano-ocsf-backup.py",
        description="Atomic backup, offline verification, and validated restore for NanoSIEM nanostore.",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    sub = parser.add_subparsers(dest="command", required=True)

    p_backup = sub.add_parser("backup", help="Create an atomic SHA-256 verified backup snapshot")
    p_backup.add_argument("--data-dir", default="", help="Source nanostore data directory (NANO_OCSF_DATA_DIR)")
    p_backup.add_argument("--dest", required=True, help="Destination snapshot directory")
    p_backup.add_argument("--force", action="store_true", help="Replace existing destination directory atomically")
    p_backup.add_argument(
        "--license-witness-dir",
        default="",
        help="Optional dedicated directory holding .license_witness (only created by offline/sovereign C05 licenses; not used by online token licenses)",
    )
    p_backup.add_argument(
        "--pg-url",
        default="",
        help="Optional password-free PostgreSQL URL for pg_dump (supply password via PGPASSWORD or --pg-password-file)",
    )
    p_backup.add_argument("--pg-url-file", default="", help="File containing PostgreSQL DATABASE_URL")
    p_backup.add_argument("--pg-password-file", default="", help="File containing PostgreSQL password (or PGPASSWORD env)")
    p_backup.add_argument("--pg-dump-bin", default="pg_dump", help="Override pg_dump executable path")
    p_backup.add_argument(
        "--pg-dump-file",
        default="",
        help="Include a pre-generated PostgreSQL custom-format dump file as postgres/nanosiem.pgdump",
    )
    p_backup.add_argument(
        "--catalog-url",
        default="",
        help="Multi-VM PostgreSQL catalog URL (dumps nanostore_segments + syncs referenced ObjectStore keys)",
    )
    p_backup.add_argument("--catalog-url-file", default="", help="File containing Multi-VM NANO_CATALOG_URL")
    p_backup.add_argument("--psql-bin", default="psql", help="Override psql executable path for Multi-VM catalog dump")
    p_backup.add_argument(
        "--object-store-dir",
        default="",
        help="Local Multi-VM ObjectStore root directory when syncing referenced catalog keys from filesystem",
    )
    p_backup.add_argument(
        "--include-events",
        action="store_true",
        help="Also copy event data (segments, WAL, cold parquet, OTel, Multi-VM catalog objects). "
        "Default: metadata-only (PostgreSQL, license witness, parsers, prevalence).",
    )
    p_backup.add_argument(
        "--metadata-only",
        action="store_true",
        help="Accepted for compatibility; metadata-only is the default.",
    )
    p_backup.add_argument(
        "--incremental",
        action="store_true",
        help="With --include-events: hardlink unchanged immutable .seg files from the latest verified prior "
        "snapshot under the destination's parent directory (falls back transparently to copy on EXDEV/unsupported FS).",
    )
    p_backup.add_argument(
        "--link-dest",
        default="",
        help="With --include-events: explicit prior verified snapshot directory to hardlink unchanged immutable .seg files from.",
    )
    _add_s3_args(p_backup, flag_prefix="s3-", label="Backup S3 / RustFS")
    _add_s3_args(p_backup, flag_prefix="source-s3-", label="Multi-VM Source ObjectStore S3 / RustFS")

    p_verify = sub.add_parser("verify", help="Verify backup integrity offline via SHA-256 manifest")
    p_verify.add_argument("--backup-dir", default="", help="Local backup directory to verify")
    p_verify.add_argument("--allow-extra-files", action="store_true", help="Ignore extra files not listed in manifest")
    _add_s3_args(p_verify)

    p_restore = sub.add_parser("restore", help="Validate every SHA-256 and atomically restore into target directory")
    p_restore.add_argument("--backup-dir", default="", help="Source local backup directory")
    p_restore.add_argument("--target-dir", required=True, help="Target nanostore data directory to restore into")
    p_restore.add_argument("--force", action="store_true", help="Atomically replace an existing target directory")
    p_restore.add_argument("--keep-previous", action="store_true", help="Retain previous target directory after swap")
    p_restore.add_argument("--license-witness-dir", default="", help="Optional dedicated directory to restore .license_witness")
    p_restore.add_argument("--object-store-dir", default="", help="Optional local Multi-VM ObjectStore dir to restore objects into")
    p_restore.add_argument(
        "--pg-url",
        default="",
        help="Optional password-free PostgreSQL URL for pg_restore (supply password via PGPASSWORD or --pg-password-file)",
    )
    p_restore.add_argument(
        "--gdpr-jobs-pg-url",
        default="",
        help="API PostgreSQL URL (password-free) to read completed nanostore GDPR erasure jobs; "
        "erasures done after the backup are re-armed and re-applied at nanostore's next start",
    )
    p_restore.add_argument("--pg-url-file", default="", help="File containing PostgreSQL DATABASE_URL")
    p_restore.add_argument("--pg-password-file", default="", help="File containing PostgreSQL password (or PGPASSWORD env)")
    p_restore.add_argument("--pg-restore-bin", default="pg_restore", help="Override pg_restore executable path")
    p_restore.add_argument(
        "--catalog-url",
        default="",
        help="Multi-VM PostgreSQL catalog URL to import catalog/nanostore_segments.jsonl rows into nanostore_segments",
    )
    p_restore.add_argument("--catalog-url-file", default="", help="File containing Multi-VM NANO_CATALOG_URL")
    p_restore.add_argument("--psql-bin", default="psql", help="Override psql executable path for Multi-VM catalog restore")
    _add_s3_args(p_restore, flag_prefix="s3-", label="Backup S3 / RustFS")
    _add_s3_args(p_restore, flag_prefix="target-s3-", label="Multi-VM Target ObjectStore S3 / RustFS")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "backup":
            pg_url, pg_password = _resolve_pg_url_and_password(
                args.pg_url, args.pg_url_file, args.pg_password_file, "--pg-url"
            )
            catalog_url, cat_pw = _resolve_pg_url_and_password(
                args.catalog_url, args.catalog_url_file, args.pg_password_file, "--catalog-url"
            )
            effective_pw = pg_password or cat_pw
            if args.include_events and args.metadata_only:
                raise BackupError("--include-events and --metadata-only cannot be used together")
            if args.include_events:
                print("nano-ocsf-backup: full backup including event data (--include-events).", file=sys.stderr)
            else:
                print(
                    "nano-ocsf-backup: metadata-only backup (no event data); "
                    "pass --include-events to also copy events.",
                    file=sys.stderr,
                )
            result = create_backup(
                pathlib.Path(args.data_dir) if args.data_dir else None,
                pathlib.Path(args.dest),
                force=args.force,
                pg_url=pg_url,
                pg_password=effective_pw,
                pg_dump_bin=args.pg_dump_bin,
                pg_dump_file=pathlib.Path(args.pg_dump_file) if args.pg_dump_file else None,
                s3_cfg=s3_config_from_args(args),
                license_witness_dir=pathlib.Path(args.license_witness_dir) if args.license_witness_dir else None,
                catalog_url=catalog_url,
                psql_bin=args.psql_bin,
                source_s3_cfg=source_s3_config_from_args(args),
                object_store_dir=pathlib.Path(args.object_store_dir) if args.object_store_dir else None,
                include_events=args.include_events,
                incremental=args.incremental,
                link_dest=pathlib.Path(args.link_dest) if args.link_dest else None,
            )
            if not result["includes_license_witness"]:
                print(
                    f"nano-ocsf-backup: note: includes_license_witness=false ({result['license_witness_note']})",
                    file=sys.stderr,
                )
            if args.json:
                print(json.dumps(result, indent=2, sort_keys=True))
            else:
                inc_summary = ""
                if result.get("incremental_enabled") or result.get("incremental_hardlinked_segments", 0) > 0:
                    hl_n = result.get("incremental_hardlinked_segments", 0)
                    cp_n = result.get("incremental_copied_segments", 0)
                    saved = result.get("bytes_saved_by_hardlinks", 0)
                    inc_summary = f", incremental: {hl_n} hardlinked / {cp_n} copied segments, {saved} bytes saved"
                print(
                    f"Backup OK ({result['mode']}): {result['dest_dir']} "
                    f"({result['file_count']} files, {result['segment_count']} segments, "
                    f"{result['cold_parquet_count']} cold parquet, {result['wal_file_count']} wal, "
                    f"{result['total_bytes']} bytes, gen={result['manifest_generation']}{inc_summary})"
                )
            return 0

        if args.command == "verify":
            s3_cfg = s3_config_from_args(args)
            if s3_cfg is not None:
                with tempfile.TemporaryDirectory(prefix="nano-ocsf-s3-verify-") as tmpdir:
                    os.chmod(tmpdir, DIR_MODE_PRIVATE)
                    dl_dir = download_backup_from_s3(s3_cfg, pathlib.Path(tmpdir))
                    report = verify_backup(dl_dir, allow_extra_files=args.allow_extra_files)
            else:
                if not args.backup_dir:
                    raise BackupError("verify requires --backup-dir or --s3-bucket")
                report = verify_backup(pathlib.Path(args.backup_dir), allow_extra_files=args.allow_extra_files)
            if args.json:
                print(json.dumps(report, indent=2, sort_keys=True))
            elif report["ok"]:
                print(
                    f"Verify OK ({report['mode']}): {report['backup_dir']} "
                    f"({report['verified_files']} files, {report['verified_bytes']} bytes, "
                    f"gen={report['manifest_generation']})"
                )
            else:
                print(f"Verify FAILED ({len(report['errors'])} error(s)):", file=sys.stderr)
                for err in report["errors"]:
                    print(f"  - {err}", file=sys.stderr)
            return 0 if report["ok"] else 1

        if args.command == "restore":
            pg_url, pg_password = _resolve_pg_url_and_password(
                args.pg_url, args.pg_url_file, args.pg_password_file, "--pg-url"
            )
            catalog_url, cat_pw = _resolve_pg_url_and_password(
                args.catalog_url, args.catalog_url_file, args.pg_password_file, "--catalog-url"
            )
            effective_pw = pg_password or cat_pw
            result = restore_backup(
                pathlib.Path(args.backup_dir) if args.backup_dir else None,
                pathlib.Path(args.target_dir),
                force=args.force,
                keep_previous=args.keep_previous,
                pg_url=pg_url,
                pg_password=effective_pw,
                pg_restore_bin=args.pg_restore_bin,
                catalog_url=catalog_url,
                psql_bin=args.psql_bin,
                s3_cfg=s3_config_from_args(args),
                license_witness_dir=pathlib.Path(args.license_witness_dir) if args.license_witness_dir else None,
                object_store_dir=pathlib.Path(args.object_store_dir) if args.object_store_dir else None,
                target_s3_cfg=target_s3_config_from_args(args),
                gdpr_jobs_pg_url=(reject_url_embedded_password(args.gdpr_jobs_pg_url, "--gdpr-jobs-pg-url") or args.gdpr_jobs_pg_url) or None,
            )
            if args.json:
                print(json.dumps(result, indent=2, sort_keys=True))
            else:
                cat_info = (
                    f", catalog_rows={result['catalog_rows_imported']}/{result['catalog_rows_total']}"
                    if result.get("catalog_restored")
                    else ""
                )
                print(
                    f"Restore OK: {result['target_dir']} "
                    f"({result['restored_files']} files, {result['restored_bytes']} bytes{cat_info})"
                )
            return 0

        raise BackupError(f"unknown command: {args.command}")
    except BackupError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2, sort_keys=True))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
