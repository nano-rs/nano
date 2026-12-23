// SPDX-License-Identifier: AGPL-3.0-or-later

//! Stateless Multi-Cloud (`s3`, `gcs`, `azure`, `r2`, `rustfs`, `local`) Byte-Range Object-Store
//! Backends & Local NVMe Read-Through Cache:
//!
//! 1. **`SegmentByteSource`** trait + `LocalFileSource`, `MemorySource`, and `CachedObjectSource`
//!    implementations wiring directly into `SegmentReader::open_source` for targeted byte-range
//!    reads (trailer/footer, `BinaryFuse8` filters, column chunks, and PAX-256 mini-blocks).
//! 2. **`ObjectStore`** trait with `head`, `get_range`, `get_all`, `put`, atomic CAS
//!    `put_if_match` (`If-Match` / `If-None-Match: *` / `x-goog-if-generation-match` for lock-free
//!    `manifest.json` updates), `delete`, and `list_prefix`:
//!    - **`InMemoryObjectStore`**: thread-safe in-memory store with real SHA-256 ETag versioning
//!      and strict CAS conflict detection.
//!    - **`LocalFsObjectStore`**: crash-safe atomic write-temp + `sync_all` + `rename` + sidecar
//!      ETag store using lock-free positional `pread(2)` for byte-range reads.
//!    - **`S3CompatObjectStore`**: zero-SDK pure-Rust AWS Signature Version 4 (`HMAC-SHA256`
//!      reusing our FIPS 180-4 `Sha256Hasher`) over `reqwest` (`rustls-tls`) supporting AWS S3,
//!      Cloudflare R2, RustFS (latest), and GCS S3-interop HMAC in path-style and virtual-host-style.
//!    - **`GcsObjectStore`**: zero-SDK pure-Rust native Google Cloud Storage HTTP client over
//!      `reqwest` (`rustls-tls`) supporting OAuth2 Bearer, ADC (`authorized_user` refresh / token
//!      file), and GCP Workload Identity metadata server auth, `Range`, `x-goog-if-generation-match`
//!      + `If-Match` CAS, JSON & XML list pagination, and `DELETE`.
//!    - **`AzureBlobObjectStore`**: zero-SDK pure-Rust Azure Blob Storage HTTP client over
//!      `reqwest` (`rustls-tls`) supporting SharedKey (`HMAC-SHA256`), SAS token, and Entra ID /
//!      Managed Identity Bearer auth, BlockBlob `PUT` (`x-ms-blob-type: BlockBlob`), `x-ms-range`,
//!      `If-Match`/`If-None-Match` CAS, `?restype=container&comp=list` XML pagination, `DELETE`,
//!      and `az://` + `*.blob.core.windows.net` URI parsing.
//! 3. **`NvmeRangeCache`**: local NVMe read-through LRU disk cache with configurable `cache_dir`
//!    and `max_bytes`, atomic write-temp + `rename`, exact LRU eviction, hit/miss/eviction metrics,
//!    optional hot full-segment caching, and zero stale reads (self-describing cache entries keyed
//!    by `(object_key, etag, offset, len)`).
//! 4. **`SimulatedS3Store`**: latency-injecting `ObjectStore` wrapper with atomic telemetry
//!    (`range_gets`, `full_gets`, `head_ops`, `put_ops`, `delete_ops`, `list_ops`,
//!    `bytes_transferred`, `cache_hits`, `simulated_rtt_ms`) for cold-S3 proof gates.

use crate::storage::reader::{ByteRangeReader, IoTelemetry, LocalFileReader};
use crate::storage::{hex_encode, sha256, Result, Sha256Hasher, StorageError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, UNIX_EPOCH};
use xxhash_rust::xxh3::xxh3_64_with_seed;

const CACHE_FILE_MAGIC: [u8; 8] = *b"OCSFCCH1";
const CACHE_EXT: &str = "rng";
const CACHE_INDEX_LOG_NAME: &str = "index.log";
const CACHE_INDEX_LOG_MAGIC: [u8; 8] = *b"OCSFIDX1";
const CACHE_INDEX_LOG_VERSION: u32 = 1;
const CACHE_INDEX_OP_PUT: u8 = 1;
const CACHE_INDEX_OP_DEL: u8 = 2;
const MAX_INDEX_LOG_RECORD_BYTES: usize = 16 * 1024;
const INDEX_LOG_COMPACT_MIN_OPS: usize = 4_096;
const ETAG_SIDECAR_SUFFIX: &str = ".ocsf_etag";
const TMP_FILE_MARKER: &str = ".ocsf_tmp.";
const MAX_S3_LIST_PAGES: usize = 10_000;
const EMPTY_SHA256_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Default maximum HTTP attempts (1 initial + 3 retries) for transient object-store failures
/// (`429 Too Many Requests`, `503 SlowDown`/`ServiceUnavailable`, `500`/`502`/`504`, resets).
pub const DEFAULT_OBJECT_STORE_MAX_ATTEMPTS: usize = 4;
/// Default exponential backoff base delay for transient object-store HTTP retries.
pub const DEFAULT_OBJECT_STORE_RETRY_BASE_MS: u64 = 100;
const OBJECT_STORE_RETRY_MAX_DELAY_MS: u64 = 5_000;

/// Default payload size threshold above which `S3CompatObjectStore::put` automatically uses S3
/// Multipart Upload (`CreateMultipartUpload` / `UploadPart` / `CompleteMultipartUpload`, 64 MiB).
pub const DEFAULT_S3_MULTIPART_THRESHOLD_BYTES: usize = 64 * 1024 * 1024;
/// Default part size for S3 Multipart Uploads (16 MiB, well above S3's 5 MiB minimum part size).
pub const DEFAULT_S3_MULTIPART_PART_SIZE_BYTES: usize = 16 * 1024 * 1024;
const LARGE_UPLOAD_TIMEOUT_THRESHOLD_BYTES: usize = 8 * 1024 * 1024;
const LARGE_UPLOAD_MIN_TIMEOUT: Duration = Duration::from_secs(300);
/// Bounded streaming chunk size (`64 KiB`) used by `ObjectStore::download_to_path` so cold-tier
/// Parquet/segment downloads consume `O(64 KiB)` RAM instead of `2×` the whole object size.
const STREAM_DOWNLOAD_CHUNK_BYTES: usize = 64 * 1024;
/// Maximum HTTP error response body retained in RAM when a streaming `GET` returns non-2xx.
const STREAM_ERROR_BODY_CAP_BYTES: usize = 64 * 1024;

enum StreamDownloadOutcome {
    Downloaded { bytes: u64, sha256: String },
    ErrorBody(Vec<u8>),
}

async fn stream_reqwest_response_to_path(
    mut resp: reqwest::Response,
    dest: &Path,
    backend: &'static str,
    err_target: &str,
) -> std::result::Result<(u16, reqwest::header::HeaderMap, StreamDownloadOutcome), (bool, StorageError)>
{
    use tokio::io::AsyncWriteExt;

    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    if !(200..=299).contains(&status) {
        let mut err_body = Vec::new();
        while err_body.len() < STREAM_ERROR_BODY_CAP_BYTES {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    let take = (STREAM_ERROR_BODY_CAP_BYTES - err_body.len()).min(chunk.len());
                    err_body.extend_from_slice(&chunk[..take]);
                    if take < chunk.len() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
        return Ok((status, headers, StreamDownloadOutcome::ErrorBody(err_body)));
    }

    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(e) = tokio::fs::create_dir_all(parent).await {
                return Err((false, StorageError::Io(e)));
            }
        }
    }
    let file = match tokio::fs::File::create(dest).await {
        Ok(f) => f,
        Err(e) => return Err((false, StorageError::Io(e))),
    };
    let mut writer = tokio::io::BufWriter::with_capacity(STREAM_DOWNLOAD_CHUNK_BYTES, file);
    let mut hasher = Sha256Hasher::new();
    let mut total_written = 0u64;

    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if chunk.is_empty() {
                    continue;
                }
                if let Err(e) = writer.write_all(&chunk).await {
                    let _ = tokio::fs::remove_file(dest).await;
                    return Err((false, StorageError::Io(e)));
                }
                hasher.update(&chunk);
                total_written = total_written.saturating_add(chunk.len() as u64);
            }
            Ok(None) => break,
            Err(e) => {
                let _ = tokio::fs::remove_file(dest).await;
                let retryable = is_retryable_reqwest_error(&e);
                return Err((
                    retryable,
                    StorageError::ObjectStore {
                        backend,
                        detail: format!(
                            "failed streaming HTTP response body{err_target}: {}",
                            e.without_url()
                        ),
                    },
                ));
            }
        }
    }
    if let Err(e) = writer.flush().await {
        let _ = tokio::fs::remove_file(dest).await;
        return Err((false, StorageError::Io(e)));
    }
    let sha = hex_encode(&hasher.finalize());
    Ok((
        status,
        headers,
        StreamDownloadOutcome::Downloaded {
            bytes: total_written,
            sha256: sha,
        },
    ))
}

#[inline]
fn is_retryable_http_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

fn is_retryable_reqwest_error(err: &reqwest::Error) -> bool {
    if err.is_builder() || err.is_redirect() {
        return false;
    }
    if err.is_timeout() || err.is_connect() || err.is_body() || err.is_request() {
        return true;
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("connection reset")
        || msg.contains("broken pipe")
        || msg.contains("unexpected eof")
        || msg.contains("connection closed")
}

fn parse_retry_after_secs(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

/// Deterministic bounded exponential backoff + jitter (no RNG contention; honors `Retry-After`).
fn compute_retry_backoff(
    attempt_idx: usize,
    base_delay: Duration,
    seed: &str,
    retry_after_secs: Option<u64>,
) -> Duration {
    if base_delay.is_zero() {
        return Duration::ZERO;
    }
    let base_ms = (base_delay.as_millis() as u64).max(1);
    let exp_ms = base_ms
        .saturating_mul(1u64 << attempt_idx.min(6))
        .min(OBJECT_STORE_RETRY_MAX_DELAY_MS);
    // Deterministic FNV-1a jitter in `0..=(exp_ms / 2)` keyed by `(seed, attempt_idx)`.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ (attempt_idx as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for &b in seed.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x1000_0000_01b3);
    }
    let jitter_span = (exp_ms / 2).max(1);
    let jitter_ms = h % (jitter_span + 1);
    let mut total_ms = exp_ms
        .saturating_add(jitter_ms)
        .min(OBJECT_STORE_RETRY_MAX_DELAY_MS);
    if let Some(ra_secs) = retry_after_secs {
        let ra_ms = ra_secs
            .saturating_mul(1_000)
            .min(OBJECT_STORE_RETRY_MAX_DELAY_MS);
        total_ms = total_ms.max(ra_ms);
    }
    Duration::from_millis(total_ms)
}

fn sleep_retry_backoff(delay: Duration) {
    if !delay.is_zero() {
        run_s3_async(async move {
            tokio::time::sleep(delay).await;
        });
    }
}

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

// =============================================================================
// Pure-Rust RFC 2104 HMAC-SHA256 (reusing `crate::storage::Sha256Hasher`)
// =============================================================================

/// Pure-Rust RFC 2104 HMAC-SHA256 reusing our FIPS 180-4 `Sha256Hasher` (zero external crates).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256Hasher::new();
    inner.update(&ipad);
    inner.update(msg);
    let inner_digest = inner.finalize();

    let mut outer = Sha256Hasher::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

/// Pure-Rust RFC 5869 HKDF-SHA256 deriving a 32-byte key (reusing [`hmac_sha256`], zero external crates).
pub(crate) fn hkdf_sha256_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let prk = hmac_sha256(salt, ikm);
    let mut expand_input = Vec::with_capacity(info.len() + 1);
    expand_input.extend_from_slice(info);
    expand_input.push(1u8);
    hmac_sha256(&prk, &expand_input)
}

/// Pure-Rust RFC 1321 MD5 digest (zero external crates, zero `unsafe`).
///
/// Used ONLY for the S3 / Cloudflare R2 `x-amz-server-side-encryption-customer-key-MD5`
/// integrity header required by the S3 SSE-C protocol — NEVER for cryptographic security.
pub(crate) fn md5_digest(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
        0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
        0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
        0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
        0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
        0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
        0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
        0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            let off = i * 4;
            *word = u32::from_le_bytes([
                chunk[off],
                chunk[off + 1],
                chunk[off + 2],
                chunk[off + 3],
            ]);
        }

        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let tmp = f
                .wrapping_add(a)
                .wrapping_add(K[i])
                .wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(tmp.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

// =============================================================================
// Pure-Rust RFC 4648 Standard Base64 (zero external crates, zero `unsafe`)
// =============================================================================

/// Pure-Rust RFC 4648 standard Base64 encoder (used for Azure SharedKey HMAC-SHA256 signatures).
pub(crate) fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);
    for c in &mut chunks {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
    }
    match chunks.remainder() {
        [b0] => {
            let n = (*b0 as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [b0, b1] => {
            let n = ((*b0 as u32) << 16) | ((*b1 as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

/// Pure-Rust RFC 4648 standard Base64 decoder (used for Azure Storage account keys).
pub(crate) fn base64_decode(input: &str) -> Result<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if cleaned.len() % 4 != 0 {
        return Err(StorageError::ObjectStore {
            backend: "Base64",
            detail: format!("invalid base64 length {} (must be multiple of 4)", cleaned.len()),
        });
    }

    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    let num_chunks = cleaned.len() / 4;
    for (idx, chunk) in cleaned.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == num_chunks;
        let a = val(chunk[0]).ok_or_else(|| StorageError::ObjectStore {
            backend: "Base64",
            detail: "invalid base64 character".into(),
        })?;
        let b = val(chunk[1]).ok_or_else(|| StorageError::ObjectStore {
            backend: "Base64",
            detail: "invalid base64 character".into(),
        })?;
        match (chunk[2], chunk[3]) {
            (b'=', b'=') if is_last => {
                out.push((a << 2) | (b >> 4));
            }
            (c2, b'=') if is_last => {
                let c = val(c2).ok_or_else(|| StorageError::ObjectStore {
                    backend: "Base64",
                    detail: "invalid base64 character".into(),
                })?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            }
            (c2, c3) => {
                let c = val(c2).ok_or_else(|| StorageError::ObjectStore {
                    backend: "Base64",
                    detail: "invalid base64 character".into(),
                })?;
                let d = val(c3).ok_or_else(|| StorageError::ObjectStore {
                    backend: "Base64",
                    detail: "invalid base64 character".into(),
                })?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

// =============================================================================
// Shared Key Validation, ETag Normalization, and Crash-Safe Atomic Disk I/O
// =============================================================================

fn now_unix_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Strip surrounding quotes and weak-ETag `W/` prefix so ETags compare identically across
/// AWS S3, Cloudflare R2, RustFS, GCS, and local stores.
pub(crate) fn normalize_etag(raw: &str) -> String {
    let trimmed = raw.trim();
    let no_weak = trimmed
        .strip_prefix("W/")
        .or_else(|| trimmed.strip_prefix("w/"))
        .unwrap_or(trimmed);
    no_weak.trim_matches('"').to_string()
}

/// Validate and normalize an object key (`a/b/c.seg`). Rejects path traversal (`..`), backslashes,
/// NUL bytes, leading/trailing slashes, empty segments, and internal sidecar/temp suffixes.
pub(crate) fn validate_object_key(key: &str) -> Result<String> {
    if key.is_empty() {
        return Err(StorageError::InvalidKey {
            key: key.to_string(),
            detail: "object key cannot be empty".into(),
        });
    }
    if key.starts_with('/') || key.ends_with('/') {
        return Err(StorageError::InvalidKey {
            key: key.to_string(),
            detail: "object key must not start or end with '/'".into(),
        });
    }
    if key.contains('\\') || key.contains('\0') {
        return Err(StorageError::InvalidKey {
            key: key.to_string(),
            detail: "object key contains illegal character".into(),
        });
    }
    for seg in key.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(StorageError::InvalidKey {
                key: key.to_string(),
                detail: format!("illegal path segment {seg:?}"),
            });
        }
        if seg.ends_with(ETAG_SIDECAR_SUFFIX) || seg.contains(TMP_FILE_MARKER) {
            return Err(StorageError::InvalidKey {
                key: key.to_string(),
                detail: format!("reserved internal filename segment {seg:?}"),
            });
        }
    }
    Ok(key.to_string())
}

/// Validate an object-listing prefix (may be empty to list all objects).
fn validate_prefix(prefix: &str) -> Result<&str> {
    if prefix.is_empty() {
        return Ok(prefix);
    }
    if prefix.starts_with('/') || prefix.contains('\\') || prefix.contains('\0') {
        return Err(StorageError::InvalidKey {
            key: prefix.to_string(),
            detail: "prefix must be relative and use '/' separators".into(),
        });
    }
    for seg in prefix.split('/') {
        if seg == "." || seg == ".." {
            return Err(StorageError::InvalidKey {
                key: prefix.to_string(),
                detail: format!("illegal prefix segment {seg:?}"),
            });
        }
    }
    Ok(prefix)
}

fn sync_dir_best_effort(dir: &Path) {
    #[cfg(unix)]
    {
        if let Ok(f) = File::open(dir) {
            let _ = f.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

/// Crash-safe atomic file write: unique sibling temp file -> `write_all` -> optional `sync_all` ->
/// `rename` -> `sync_dir`.
fn atomic_write_file(target_path: &Path, bytes: &[u8], durable_fsync: bool) -> Result<()> {
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let fname = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("obj");
    let pid = std::process::id();
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{fname}{TMP_FILE_MARKER}{pid}.{seq}"));

    let write_res = (|| -> Result<()> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(bytes)?;
        if durable_fsync {
            f.sync_all()?;
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(StorageError::Io(err));
    }
    if durable_fsync {
        sync_dir_best_effort(parent);
    }
    Ok(())
}

/// Read exact range `[offset .. offset + len]` from an open `File` using positional `pread(2)` on
/// Unix (lock-free, safe for concurrent reads) and seek+read fallback on non-Unix.
fn read_file_exact_range(file: &File, file_len: u64, offset: u64, len: usize) -> Result<Vec<u8>> {
    let end = offset.checked_add(len as u64).ok_or_else(|| StorageError::Corrupt {
        kind: "RangeRead",
        detail: format!("range overflow: offset={offset} len={len}"),
    })?;
    if end > file_len {
        return Err(StorageError::Corrupt {
            kind: "RangeRead",
            detail: format!("range {offset}..{end} exceeds file length {file_len}"),
        });
    }
    if len == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; len];
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(&mut buf, offset)?;
    }
    #[cfg(not(unix))]
    {
        use std::io::{Seek, SeekFrom};
        let mut cloned = file.try_clone()?;
        cloned.seek(SeekFrom::Start(offset))?;
        cloned.read_exact(&mut buf)?;
    }
    Ok(buf)
}

// =============================================================================
// 1. Byte-Range `SegmentByteSource` Trait & Impls
// =============================================================================

/// Random-access byte-range source for `SegmentReader::open_source`.
///
/// Designed for stateless S3/R2/GCS query nodes: opening a segment reads only the tail trailer +
/// footer (`1–2` tiny range-GETs), and column/filter/mini-block reads fetch only the exact offsets
/// requested.
pub trait SegmentByteSource: Send + Sync {
    /// Total byte length of the underlying immutable segment object.
    fn len(&self) -> u64;

    /// Read exact byte range `[offset .. offset + len]`.
    fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>>;

    /// Serve `[offset .. offset + len]` directly from RAM if already resident (zero disk/network
    /// I/O), allowing callers to avoid cross-thread I/O-pool dispatch hops on warm reads.
    fn try_read_range_in_ram(&self, _offset: u64, _len: usize) -> Option<Vec<u8>> {
        None
    }

    /// Serve `[offset .. offset + len]` from local RAM or NVMe cache ONLY (never issues a remote
    /// object-store GET). Used by `read_ranges_coalesced_parallel` to probe individual column
    /// chunks BEFORE coalescing cold misses (`CP-1`).
    fn try_read_range_cached(&self, offset: u64, len: usize) -> Result<Option<Vec<u8>>> {
        Ok(self.try_read_range_in_ram(offset, len))
    }

    /// Read `[offset .. offset + len]` directly from the backing store without inserting the
    /// combined span into cache (used for multi-chunk coalesced cold GETs whose members are
    /// subsequently cached individually via `cache_range_hint`).
    fn read_range_uncached(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        self.read_range(offset, len)
    }

    /// Best-effort cache population hint for an individual chunk sliced from a coalesced cold GET.
    fn cache_range_hint(&self, _offset: u64, _data: &[u8]) {}

    /// Returns `true` if the source has zero bytes.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Local NVMe / POSIX disk `SegmentByteSource` backed by lock-free `pread(2)`.
pub struct LocalFileSource {
    reader: LocalFileReader,
    file_len: u64,
}

impl LocalFileSource {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let reader = LocalFileReader::open(path)?;
        let file_len = reader.len()?;
        Ok(Self { reader, file_len })
    }

    pub fn open_with_telemetry(
        path: impl AsRef<Path>,
        telemetry: Arc<IoTelemetry>,
    ) -> Result<Self> {
        let reader = LocalFileReader::open_with_telemetry(path, telemetry)?;
        let file_len = reader.len()?;
        Ok(Self { reader, file_len })
    }

    pub fn path(&self) -> &Path {
        self.reader.path()
    }
}

impl SegmentByteSource for LocalFileSource {
    fn len(&self) -> u64 {
        self.file_len
    }

    fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        self.reader.read_range(offset, len)
    }
}

/// In-memory `SegmentByteSource` for unit tests and zero-disk pipelines.
pub struct MemorySource {
    bytes: Arc<Vec<u8>>,
    telemetry: Arc<IoTelemetry>,
}

impl MemorySource {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self::with_telemetry(bytes, IoTelemetry::new())
    }

    pub fn from_arc(bytes: Arc<Vec<u8>>) -> Self {
        Self {
            bytes,
            telemetry: IoTelemetry::new(),
        }
    }

    pub fn with_telemetry(bytes: Vec<u8>, telemetry: Arc<IoTelemetry>) -> Self {
        Self {
            bytes: Arc::new(bytes),
            telemetry,
        }
    }

    pub fn telemetry(&self) -> &Arc<IoTelemetry> {
        &self.telemetry
    }
}

impl SegmentByteSource for MemorySource {
    fn len(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let start = usize::try_from(offset).map_err(|_| StorageError::Corrupt {
            kind: "MemorySource",
            detail: format!("offset {offset} exceeds usize"),
        })?;
        let end = start.checked_add(len).ok_or_else(|| StorageError::Corrupt {
            kind: "MemorySource",
            detail: "range overflow".into(),
        })?;
        if end > self.bytes.len() {
            return Err(StorageError::Corrupt {
                kind: "MemorySource",
                detail: format!("range {start}..{end} exceeds len {}", self.bytes.len()),
            });
        }
        self.telemetry.record_read(len as u64, 0);
        Ok(self.bytes[start..end].to_vec())
    }

    fn try_read_range_in_ram(&self, offset: u64, len: usize) -> Option<Vec<u8>> {
        self.read_range(offset, len).ok()
    }
}

/// Remote `ObjectStore`-backed `SegmentByteSource` with optional local NVMe read-through
/// `NvmeRangeCache`.
///
/// Keyed by `(key, etag, offset, len)` inside `NvmeRangeCache`, guaranteeing **zero stale reads**
/// even if an object key is overwritten, and **zero remote GETs** on warm cache hits.
pub struct CachedObjectSource {
    store: Arc<dyn ObjectStore>,
    cache: Option<Arc<NvmeRangeCache>>,
    meta: ObjectMeta,
    /// `NvmeRangeCache::invalidation_epoch()` captured when this source was opened so any
    /// later `invalidate_object(self.meta.key)` permanently prevents this stale handle from
    /// repopulating RAM or NVMe cache (P1-17).
    source_invalidation_epoch: u64,
}

impl CachedObjectSource {
    /// Open an object by issuing one `HEAD` request to discover `(size, etag)`.
    pub fn open(
        store: Arc<dyn ObjectStore>,
        cache: Option<Arc<NvmeRangeCache>>,
        key: impl AsRef<str>,
    ) -> Result<Self> {
        let source_invalidation_epoch = cache.as_ref().map(|c| c.invalidation_epoch()).unwrap_or(0);
        let meta = store.head(key.as_ref())?;
        Ok(Self {
            store,
            cache,
            meta,
            source_invalidation_epoch,
        })
    }

    /// Construct directly from already-known `ObjectMeta` (e.g. from `manifest.json` or
    /// `list_prefix`) with **0 network `HEAD` calls**.
    pub fn from_meta(
        store: Arc<dyn ObjectStore>,
        cache: Option<Arc<NvmeRangeCache>>,
        meta: ObjectMeta,
    ) -> Self {
        let source_invalidation_epoch = cache.as_ref().map(|c| c.invalidation_epoch()).unwrap_or(0);
        Self {
            store,
            cache,
            meta,
            source_invalidation_epoch,
        }
    }

    /// Construct from `ObjectMeta` with an explicit pre-captured `NvmeRangeCache` invalidation
    /// epoch (e.g. captured before reading from the catalog / opening the reader handle, P1-17).
    pub fn from_meta_with_epoch(
        store: Arc<dyn ObjectStore>,
        cache: Option<Arc<NvmeRangeCache>>,
        meta: ObjectMeta,
        source_invalidation_epoch: u64,
    ) -> Self {
        Self {
            store,
            cache,
            meta,
            source_invalidation_epoch,
        }
    }

    #[inline]
    pub fn key(&self) -> &str {
        &self.meta.key
    }

    #[inline]
    pub fn etag(&self) -> &str {
        &self.meta.etag
    }

    #[inline]
    pub fn meta(&self) -> &ObjectMeta {
        &self.meta
    }

    /// Warm the entire hot segment into local NVMe cache in one `get_all` call.
    pub fn prefetch_full_segment(&self) -> Result<()> {
        let Some(cache) = &self.cache else {
            return Ok(());
        };
        if cache.is_key_retired_since(&self.meta.key, self.source_invalidation_epoch) {
            return Ok(());
        }
        if cache.has_full_segment(&self.meta.key, &self.meta.etag) {
            return Ok(());
        }
        let fetch_epoch = cache.invalidation_epoch();
        let all = self.store.get_all(&self.meta.key)?;
        cache.put_full_segment_for_source_checked(
            &self.meta.key,
            &self.meta.etag,
            &all,
            self.source_invalidation_epoch,
            fetch_epoch,
        )?;
        Ok(())
    }

    /// Read the full segment bytes in 1 HTTP `Range` GET (`0..size`, honoring `NEW-P0-7` zero-`get_all`
    /// accounting), hitting local NVMe `FullSegment` cache when warm or caching as `FullSegment`
    /// when cold. Ideal for tiny L1 segments (`<= 512 KiB`) so opening + scanning takes 1 GCS
    /// range GET total instead of 5-10!
    pub fn read_full_segment_cached(&self) -> Result<Vec<u8>> {
        let total_len = usize::try_from(self.meta.size).map_err(|_| StorageError::Corrupt {
            kind: "CachedObjectSource",
            detail: format!("segment {} size {} exceeds usize", self.meta.key, self.meta.size),
        })?;
        let fetch_epoch = if let Some(cache) = &self.cache {
            if !cache.is_key_retired_since(&self.meta.key, self.source_invalidation_epoch) {
                if let Some(bytes) = cache.get_range(&self.meta.key, &self.meta.etag, 0, total_len)?
                {
                    self.store.record_cache_hit(bytes.len() as u64);
                    return Ok(bytes);
                }
            }
            Some(cache.invalidation_epoch())
        } else {
            None
        };
        let all = self.store.get_range(&self.meta.key, 0, total_len)?;
        if all.len() != total_len {
            return Err(StorageError::Corrupt {
                kind: "CachedObjectSource",
                detail: format!(
                    "short full-range read for {}: expected {total_len} bytes, got {}",
                    self.meta.key,
                    all.len()
                ),
            });
        }
        if let (Some(cache), Some(ep)) = (&self.cache, fetch_epoch) {
            let _ = cache.put_full_segment_for_source_checked(
                &self.meta.key,
                &self.meta.etag,
                &all,
                self.source_invalidation_epoch,
                ep,
            );
        }
        Ok(all)
    }
}

impl SegmentByteSource for CachedObjectSource {
    fn len(&self) -> u64 {
        self.meta.size
    }

    fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let end = offset.checked_add(len as u64).ok_or_else(|| StorageError::Corrupt {
            kind: "CachedObjectSource",
            detail: format!("range overflow for {}: offset={offset} len={len}", self.meta.key),
        })?;
        if end > self.meta.size {
            return Err(StorageError::Corrupt {
                kind: "CachedObjectSource",
                detail: format!(
                    "range {offset}..{end} exceeds object {} size {}",
                    self.meta.key, self.meta.size
                ),
            });
        }
        if len == 0 {
            return Ok(Vec::new());
        }

        if let Some(cache) = &self.cache {
            // P1-17: If this source's immutable key has already been invalidated/tombstoned since
            // this handle opened, bypass cache fill & singleflight so old readers draining after
            // invalidation can NEVER repopulate RAM or NVMe cache!
            if !cache.is_key_retired_since(&self.meta.key, self.source_invalidation_epoch) {
                match cache.get_range(&self.meta.key, &self.meta.etag, offset, len) {
                    Ok(Some(bytes)) => {
                        self.store.record_cache_hit(bytes.len() as u64);
                        return Ok(bytes);
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::warn!(
                            key = %self.meta.key,
                            offset,
                            len,
                            error = %err,
                            "NvmeRangeCache::get_range failed; falling back to object store"
                        );
                    }
                }
                // Keyed singleflight (`FP-5B`): coalesce concurrent cold GETs for the identical
                // immutable `(key, etag, offset, len, cache_fill=true)` across queries sharing cache.
                let etag_norm = normalize_etag(&self.meta.etag);
                let fkey = (self.meta.key.clone(), etag_norm, offset, len, true);
                let store = Arc::clone(&self.store);
                let key_cl = self.meta.key.clone();
                let etag_cl = self.meta.etag.clone();
                let cache_cl = Arc::clone(cache);
                let source_epoch = self.source_invalidation_epoch;
                let (arc_bytes, was_follower) = cache.fetch_range_singleflight(fkey, move || {
                    // Re-check cache after winning leader slot in case a previous leader just populated it.
                    if !cache_cl.is_key_retired_since(&key_cl, source_epoch) {
                        if let Ok(Some(bytes)) = cache_cl.get_range(&key_cl, &etag_cl, offset, len) {
                            store.record_cache_hit(bytes.len() as u64);
                            return Ok(bytes);
                        }
                    }
                    // Capture invalidation epoch BEFORE issuing the remote GET so any concurrent
                    // `invalidate_object` aborts RAM + NVMe cache insertion under the lock (P1-17).
                    let fetch_epoch = cache_cl.invalidation_epoch();
                    let bytes = store.get_range(&key_cl, offset, len)?;
                    if bytes.len() != len {
                        return Err(StorageError::Corrupt {
                            kind: "CachedObjectSource",
                            detail: format!(
                                "short range read for {} at {offset}..{end}: expected {len} bytes, got {}",
                                key_cl,
                                bytes.len()
                            ),
                        });
                    }
                    // WS3 P0-4 + P1-17: Local NVMe cache writes are strictly best-effort AND fenced
                    // by `(source_epoch, fetch_epoch)` so invalidations can never be undone.
                    if let Err(err) = cache_cl.put_range_for_source_checked(
                        &key_cl,
                        &etag_cl,
                        offset,
                        &bytes,
                        source_epoch,
                        fetch_epoch,
                    ) {
                        tracing::warn!(
                            key = %key_cl,
                            offset,
                            len = bytes.len(),
                            error = %err,
                            "NvmeRangeCache::put_range failed; returning healthy object-store bytes without caching"
                        );
                    }
                    Ok(bytes)
                })?;
                if was_follower {
                    self.store.record_cache_hit(arc_bytes.len() as u64);
                }
                return Ok(arc_bytes.as_ref().clone());
            }
        }

        let bytes = self.store.get_range(&self.meta.key, offset, len)?;
        if bytes.len() != len {
            return Err(StorageError::Corrupt {
                kind: "CachedObjectSource",
                detail: format!(
                    "short range read for {} at {offset}..{end}: expected {len} bytes, got {}",
                    self.meta.key,
                    bytes.len()
                ),
            });
        }
        Ok(bytes)
    }

    fn try_read_range_in_ram(&self, offset: u64, len: usize) -> Option<Vec<u8>> {
        let end = offset.checked_add(len as u64)?;
        if end > self.meta.size {
            return None;
        }
        if len == 0 {
            return Some(Vec::new());
        }
        let cache = self.cache.as_ref()?;
        let bytes = cache.get_ram_range(&self.meta.key, &self.meta.etag, offset, len)?;
        self.store.record_cache_hit(bytes.len() as u64);
        Some(bytes)
    }

    fn try_read_range_cached(&self, offset: u64, len: usize) -> Result<Option<Vec<u8>>> {
        let end = offset.checked_add(len as u64).ok_or_else(|| StorageError::Corrupt {
            kind: "CachedObjectSource",
            detail: format!("range overflow for {}: offset={offset} len={len}", self.meta.key),
        })?;
        if end > self.meta.size {
            return Err(StorageError::Corrupt {
                kind: "CachedObjectSource",
                detail: format!(
                    "range {offset}..{end} exceeds object {} size {}",
                    self.meta.key, self.meta.size
                ),
            });
        }
        if len == 0 {
            return Ok(Some(Vec::new()));
        }
        if let Some(cache) = &self.cache {
            if let Some(bytes) = cache.get_range(&self.meta.key, &self.meta.etag, offset, len)? {
                self.store.record_cache_hit(bytes.len() as u64);
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }

    fn read_range_uncached(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let end = offset.checked_add(len as u64).ok_or_else(|| StorageError::Corrupt {
            kind: "CachedObjectSource",
            detail: format!("range overflow for {}: offset={offset} len={len}", self.meta.key),
        })?;
        if end > self.meta.size {
            return Err(StorageError::Corrupt {
                kind: "CachedObjectSource",
                detail: format!(
                    "range {offset}..{end} exceeds object {} size {}",
                    self.meta.key, self.meta.size
                ),
            });
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        if let Some(cache) = &self.cache {
            let etag_norm = normalize_etag(&self.meta.etag);
            let fkey = (self.meta.key.clone(), etag_norm, offset, len, false);
            let store = Arc::clone(&self.store);
            let key_cl = self.meta.key.clone();
            let (arc_bytes, was_follower) = cache.fetch_range_singleflight(fkey, move || {
                let bytes = store.get_range(&key_cl, offset, len)?;
                if bytes.len() != len {
                    return Err(StorageError::Corrupt {
                        kind: "CachedObjectSource",
                        detail: format!(
                            "short range read for {} at {offset}..{end}: expected {len} bytes, got {}",
                            key_cl,
                            bytes.len()
                        ),
                    });
                }
                Ok(bytes)
            })?;
            if was_follower {
                self.store.record_cache_hit(arc_bytes.len() as u64);
            }
            return Ok(arc_bytes.as_ref().clone());
        }
        let bytes = self.store.get_range(&self.meta.key, offset, len)?;
        if bytes.len() != len {
            return Err(StorageError::Corrupt {
                kind: "CachedObjectSource",
                detail: format!(
                    "short range read for {} at {offset}..{end}: expected {len} bytes, got {}",
                    self.meta.key,
                    bytes.len()
                ),
            });
        }
        Ok(bytes)
    }

    fn cache_range_hint(&self, offset: u64, data: &[u8]) {
        if let Some(cache) = &self.cache {
            cache.put_range_background(&self.meta.key, &self.meta.etag, offset, data);
        }
    }
}

// =============================================================================
// 2. `ObjectStore` Trait + Metadata + InMemory / LocalFs / S3-Compat Backends
// =============================================================================

/// Metadata for a stored object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectMeta {
    pub key: String,
    pub size: u64,
    pub etag: String,
    pub last_modified_ms: Option<i64>,
}

/// Stateless object-storage abstraction supporting AWS S3, Cloudflare R2, RustFS (latest), GCS
/// S3-interop, local filesystem, and in-memory backends.
pub trait ObjectStore: Send + Sync {
    /// Fetch object metadata without downloading payload bytes (`HEAD`).
    fn head(&self, key: &str) -> Result<ObjectMeta>;

    /// Fetch exact byte range `[offset .. offset + len]` (`GET` with `Range: bytes=start-end`).
    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>>;

    /// Fetch the entire object payload (`GET`).
    fn get_all(&self, key: &str) -> Result<Vec<u8>>;

    /// Stream the entire object payload directly to `dest` (creating parent directories as needed)
    /// in bounded 64 KiB chunks while computing its SHA-256 digest incrementally, returning
    /// `(bytes_written, sha256_hex)`.
    ///
    /// HTTP backends (`S3CompatObjectStore`, `GcsObjectStore`, `AzureBlobObjectStore`) and
    /// `LocalFsObjectStore` override this to stream in `O(64 KiB)` RAM instead of buffering
    /// `2×` the whole object in memory.
    fn download_to_path(&self, key: &str, dest: &Path) -> Result<(u64, String)> {
        let bytes = self.get_all(key)?;
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let res = (|| -> Result<(u64, String)> {
            let mut file = File::create(dest)?;
            file.write_all(&bytes)?;
            file.flush()?;
            let sha = hex_encode(&sha256(&bytes));
            Ok((bytes.len() as u64, sha))
        })();
        if res.is_err() {
            let _ = fs::remove_file(dest);
        }
        res
    }

    /// Unconditionally upload/replace an object and return its new `ObjectMeta`.
    fn put(&self, key: &str, data: &[u8]) -> Result<ObjectMeta>;

    /// Conditional Compare-And-Swap upload for atomic `manifest.json` updates:
    /// - `expected_etag = None` -> `If-None-Match: *` (create only if absent).
    /// - `expected_etag = Some(etag)` -> `If-Match: "<etag>"` (update only if ETag matches).
    /// Fails with `StorageError::CasConflict` on mismatch!
    fn put_if_match(
        &self,
        key: &str,
        data: &[u8],
        expected_etag: Option<&str>,
    ) -> Result<ObjectMeta>;

    /// Delete an object (idempotent: deleting a missing key returns `Ok(())`).
    fn delete(&self, key: &str) -> Result<()>;

    /// List objects matching `prefix`, sorted lexicographically by key.
    fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>>;

    /// Optional telemetry hook invoked by read-through caches on NVMe cache hits.
    fn record_cache_hit(&self, _bytes: u64) {}
}

// -----------------------------------------------------------------------------
// 2a. `InMemoryObjectStore`
// -----------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct MemObject {
    bytes: Arc<Vec<u8>>,
    meta: ObjectMeta,
}

/// Thread-safe in-memory `ObjectStore` with real SHA-256 ETag versioning and strict CAS semantics.
#[derive(Debug, Default)]
pub struct InMemoryObjectStore {
    objects: RwLock<BTreeMap<String, MemObject>>,
}

impl InMemoryObjectStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn object_count(&self) -> usize {
        self.objects.read().map(|g| g.len()).unwrap_or(0)
    }
}

impl ObjectStore for InMemoryObjectStore {
    fn head(&self, key: &str) -> Result<ObjectMeta> {
        let key = validate_object_key(key)?;
        let guard = self.objects.read().map_err(|_| StorageError::ObjectStore {
            backend: "InMemoryObjectStore",
            detail: "lock poisoned".into(),
        })?;
        guard
            .get(&key)
            .map(|o| o.meta.clone())
            .ok_or(StorageError::NotFound { key })
    }

    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        let key = validate_object_key(key)?;
        let guard = self.objects.read().map_err(|_| StorageError::ObjectStore {
            backend: "InMemoryObjectStore",
            detail: "lock poisoned".into(),
        })?;
        let obj = guard.get(&key).ok_or_else(|| StorageError::NotFound {
            key: key.clone(),
        })?;
        let start = usize::try_from(offset).map_err(|_| StorageError::Corrupt {
            kind: "InMemoryObjectStore",
            detail: format!("offset {offset} exceeds usize"),
        })?;
        let end = start.checked_add(len).ok_or_else(|| StorageError::Corrupt {
            kind: "InMemoryObjectStore",
            detail: "range overflow".into(),
        })?;
        if end > obj.bytes.len() {
            return Err(StorageError::Corrupt {
                kind: "InMemoryObjectStore",
                detail: format!(
                    "range {start}..{end} exceeds object {key} len {}",
                    obj.bytes.len()
                ),
            });
        }
        Ok(obj.bytes[start..end].to_vec())
    }

    fn get_all(&self, key: &str) -> Result<Vec<u8>> {
        let key = validate_object_key(key)?;
        let guard = self.objects.read().map_err(|_| StorageError::ObjectStore {
            backend: "InMemoryObjectStore",
            detail: "lock poisoned".into(),
        })?;
        let obj = guard.get(&key).ok_or(StorageError::NotFound { key })?;
        Ok(obj.bytes.as_ref().clone())
    }

    fn download_to_path(&self, key: &str, dest: &Path) -> Result<(u64, String)> {
        let key = validate_object_key(key)?;
        let bytes_arc = {
            let guard = self.objects.read().map_err(|_| StorageError::ObjectStore {
                backend: "InMemoryObjectStore",
                detail: "lock poisoned".into(),
            })?;
            let obj = guard.get(&key).ok_or(StorageError::NotFound { key })?;
            Arc::clone(&obj.bytes)
        };
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let res = (|| -> Result<(u64, String)> {
            let mut file = File::create(dest)?;
            let mut hasher = Sha256Hasher::new();
            for chunk in bytes_arc.chunks(STREAM_DOWNLOAD_CHUNK_BYTES) {
                file.write_all(chunk)?;
                hasher.update(chunk);
            }
            file.flush()?;
            Ok((bytes_arc.len() as u64, hex_encode(&hasher.finalize())))
        })();
        if res.is_err() {
            let _ = fs::remove_file(dest);
        }
        res
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<ObjectMeta> {
        let key = validate_object_key(key)?;
        let etag = hex_encode(&sha256(data));
        let meta = ObjectMeta {
            key: key.clone(),
            size: data.len() as u64,
            etag,
            last_modified_ms: Some(now_unix_ms()),
        };
        let mut guard = self.objects.write().map_err(|_| StorageError::ObjectStore {
            backend: "InMemoryObjectStore",
            detail: "lock poisoned".into(),
        })?;
        guard.insert(
            key,
            MemObject {
                bytes: Arc::new(data.to_vec()),
                meta: meta.clone(),
            },
        );
        Ok(meta)
    }

    fn put_if_match(
        &self,
        key: &str,
        data: &[u8],
        expected_etag: Option<&str>,
    ) -> Result<ObjectMeta> {
        let key = validate_object_key(key)?;
        let new_etag = hex_encode(&sha256(data));
        let expected_norm = expected_etag.map(normalize_etag);

        let mut guard = self.objects.write().map_err(|_| StorageError::ObjectStore {
            backend: "InMemoryObjectStore",
            detail: "lock poisoned".into(),
        })?;

        let current_etag = guard.get(&key).map(|o| normalize_etag(&o.meta.etag));
        match (&expected_norm, &current_etag) {
            (None, Some(actual)) => {
                return Err(StorageError::CasConflict {
                    key,
                    expected: None,
                    actual: Some(actual.clone()),
                });
            }
            (Some(exp), Some(actual)) if exp != actual => {
                return Err(StorageError::CasConflict {
                    key,
                    expected: Some(exp.clone()),
                    actual: Some(actual.clone()),
                });
            }
            (Some(exp), None) => {
                return Err(StorageError::CasConflict {
                    key,
                    expected: Some(exp.clone()),
                    actual: None,
                });
            }
            _ => {}
        }

        let meta = ObjectMeta {
            key: key.clone(),
            size: data.len() as u64,
            etag: new_etag,
            last_modified_ms: Some(now_unix_ms()),
        };
        guard.insert(
            key,
            MemObject {
                bytes: Arc::new(data.to_vec()),
                meta: meta.clone(),
            },
        );
        Ok(meta)
    }

    fn delete(&self, key: &str) -> Result<()> {
        let key = validate_object_key(key)?;
        let mut guard = self.objects.write().map_err(|_| StorageError::ObjectStore {
            backend: "InMemoryObjectStore",
            detail: "lock poisoned".into(),
        })?;
        guard.remove(&key);
        Ok(())
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        let prefix = validate_prefix(prefix)?;
        let guard = self.objects.read().map_err(|_| StorageError::ObjectStore {
            backend: "InMemoryObjectStore",
            detail: "lock poisoned".into(),
        })?;
        let mut out = Vec::new();
        for (k, v) in guard.iter() {
            if k.starts_with(prefix) {
                out.push(v.meta.clone());
            }
        }
        Ok(out)
    }
}

// -----------------------------------------------------------------------------
// 2b. `LocalFsObjectStore` (atomic rename + sidecar ETag)
// -----------------------------------------------------------------------------

/// Local-filesystem `ObjectStore` with crash-safe atomic write-temp + `fsync` + `rename`,
/// sibling `.ocsf_etag` sidecar files for strong CAS, and lock-free `pread(2)` range reads.
pub struct LocalFsObjectStore {
    root: PathBuf,
    write_lock: Mutex<()>,
}

impl std::fmt::Debug for LocalFsObjectStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalFsObjectStore")
            .field("root", &self.root)
            .finish()
    }
}

impl LocalFsObjectStore {
    pub fn new(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root)?;
        Ok(Self {
            root,
            write_lock: Mutex::new(()),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn object_path(&self, key: &str) -> Result<PathBuf> {
        let norm = validate_object_key(key)?;
        let mut p = self.root.clone();
        for seg in norm.split('/') {
            p.push(seg);
        }
        Ok(p)
    }

    fn etag_sidecar_path(obj_path: &Path) -> PathBuf {
        let fname = obj_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("obj");
        let parent = obj_path.parent().unwrap_or_else(|| Path::new("."));
        parent.join(format!(".{fname}{ETAG_SIDECAR_SUFFIX}"))
    }

    fn compute_file_sha256(path: &Path) -> Result<String> {
        let mut file = File::open(path)?;
        let mut hasher = Sha256Hasher::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(hex_encode(&hasher.finalize()))
    }

    fn read_or_compute_etag(obj_path: &Path) -> Result<String> {
        let sidecar = Self::etag_sidecar_path(obj_path);
        if let Ok(raw) = fs::read_to_string(&sidecar) {
            let etag = normalize_etag(&raw);
            if !etag.is_empty() {
                return Ok(etag);
            }
        }
        Self::compute_file_sha256(obj_path)
    }

    fn metadata_for_path(key: String, obj_path: &Path) -> Result<ObjectMeta> {
        let md = match fs::symlink_metadata(obj_path) {
            Ok(m) if m.file_type().is_file() => m,
            Ok(_) => return Err(StorageError::NotFound { key }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(StorageError::NotFound { key });
            }
            Err(e) => return Err(StorageError::Io(e)),
        };
        let last_modified_ms = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64);
        let etag = Self::read_or_compute_etag(obj_path)?;
        Ok(ObjectMeta {
            key,
            size: md.len(),
            etag,
            last_modified_ms,
        })
    }

    fn walk_dir_collect(
        root: &Path,
        dir: &Path,
        prefix: &str,
        out: &mut Vec<ObjectMeta>,
    ) -> Result<()> {
        let rd = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(StorageError::Io(e)),
        };
        for entry_res in rd {
            let entry = entry_res?;
            let path = entry.path();
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                Self::walk_dir_collect(root, &path, prefix, out)?;
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let Some(fname) = entry.file_name().to_str().map(|s| s.to_string()) else {
                continue;
            };
            if fname.ends_with(ETAG_SIDECAR_SUFFIX) || fname.contains(TMP_FILE_MARKER) {
                continue;
            }
            let Ok(rel) = path.strip_prefix(root) else {
                continue;
            };
            let mut segs = Vec::new();
            let mut valid = true;
            for comp in rel.components() {
                match comp {
                    Component::Normal(s) => match s.to_str() {
                        Some(st) => segs.push(st),
                        None => {
                            valid = false;
                            break;
                        }
                    },
                    _ => {
                        valid = false;
                        break;
                    }
                }
            }
            if !valid || segs.is_empty() {
                continue;
            }
            let key = segs.join("/");
            if key.starts_with(prefix) {
                if let Ok(meta) = Self::metadata_for_path(key, &path) {
                    out.push(meta);
                }
            }
        }
        Ok(())
    }
}

impl ObjectStore for LocalFsObjectStore {
    fn head(&self, key: &str) -> Result<ObjectMeta> {
        let norm = validate_object_key(key)?;
        let path = self.object_path(&norm)?;
        Self::metadata_for_path(norm, &path)
    }

    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        let norm = validate_object_key(key)?;
        let path = self.object_path(&norm)?;
        let file = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(StorageError::NotFound { key: norm });
            }
            Err(e) => return Err(StorageError::Io(e)),
        };
        let file_len = file.metadata()?.len();
        read_file_exact_range(&file, file_len, offset, len)
    }

    fn get_all(&self, key: &str) -> Result<Vec<u8>> {
        let norm = validate_object_key(key)?;
        let path = self.object_path(&norm)?;
        match fs::read(&path) {
            Ok(bytes) => Ok(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Err(StorageError::NotFound { key: norm })
            }
            Err(e) => Err(StorageError::Io(e)),
        }
    }

    fn download_to_path(&self, key: &str, dest: &Path) -> Result<(u64, String)> {
        let norm = validate_object_key(key)?;
        let src_path = self.object_path(&norm)?;
        let mut src = match File::open(&src_path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(StorageError::NotFound { key: norm });
            }
            Err(e) => return Err(StorageError::Io(e)),
        };
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let res = (|| -> Result<(u64, String)> {
            let mut dst = std::io::BufWriter::with_capacity(
                STREAM_DOWNLOAD_CHUNK_BYTES,
                File::create(dest)?,
            );
            let mut hasher = Sha256Hasher::new();
            let mut buf = [0u8; STREAM_DOWNLOAD_CHUNK_BYTES];
            let mut total = 0u64;
            loop {
                let n = src.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                dst.write_all(&buf[..n])?;
                hasher.update(&buf[..n]);
                total = total.saturating_add(n as u64);
            }
            dst.flush()?;
            Ok((total, hex_encode(&hasher.finalize())))
        })();
        if res.is_err() {
            let _ = fs::remove_file(dest);
        }
        res
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<ObjectMeta> {
        let norm = validate_object_key(key)?;
        let obj_path = self.object_path(&norm)?;
        let sidecar = Self::etag_sidecar_path(&obj_path);
        let etag = hex_encode(&sha256(data));

        let _guard = self.write_lock.lock().map_err(|_| StorageError::ObjectStore {
            backend: "LocalFsObjectStore",
            detail: "write lock poisoned".into(),
        })?;

        atomic_write_file(&obj_path, data, true)?;
        atomic_write_file(&sidecar, etag.as_bytes(), true)?;

        Ok(ObjectMeta {
            key: norm,
            size: data.len() as u64,
            etag,
            last_modified_ms: Some(now_unix_ms()),
        })
    }

    fn put_if_match(
        &self,
        key: &str,
        data: &[u8],
        expected_etag: Option<&str>,
    ) -> Result<ObjectMeta> {
        let norm = validate_object_key(key)?;
        let obj_path = self.object_path(&norm)?;
        let sidecar = Self::etag_sidecar_path(&obj_path);
        let new_etag = hex_encode(&sha256(data));
        let expected_norm = expected_etag.map(normalize_etag);

        let _guard = self.write_lock.lock().map_err(|_| StorageError::ObjectStore {
            backend: "LocalFsObjectStore",
            detail: "write lock poisoned".into(),
        })?;

        let exists = obj_path.is_file();
        let current_etag = if exists {
            Some(Self::read_or_compute_etag(&obj_path)?)
        } else {
            None
        };

        match (&expected_norm, &current_etag) {
            (None, Some(actual)) => {
                return Err(StorageError::CasConflict {
                    key: norm,
                    expected: None,
                    actual: Some(actual.clone()),
                });
            }
            (Some(exp), Some(actual)) if exp != actual => {
                return Err(StorageError::CasConflict {
                    key: norm,
                    expected: Some(exp.clone()),
                    actual: Some(actual.clone()),
                });
            }
            (Some(exp), None) => {
                return Err(StorageError::CasConflict {
                    key: norm,
                    expected: Some(exp.clone()),
                    actual: None,
                });
            }
            _ => {}
        }

        atomic_write_file(&obj_path, data, true)?;
        atomic_write_file(&sidecar, new_etag.as_bytes(), true)?;

        Ok(ObjectMeta {
            key: norm,
            size: data.len() as u64,
            etag: new_etag,
            last_modified_ms: Some(now_unix_ms()),
        })
    }

    fn delete(&self, key: &str) -> Result<()> {
        let norm = validate_object_key(key)?;
        let obj_path = self.object_path(&norm)?;
        let sidecar = Self::etag_sidecar_path(&obj_path);

        let _guard = self.write_lock.lock().map_err(|_| StorageError::ObjectStore {
            backend: "LocalFsObjectStore",
            detail: "write lock poisoned".into(),
        })?;

        if let Err(e) = fs::remove_file(&obj_path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(StorageError::Io(e));
            }
        }
        if let Err(e) = fs::remove_file(&sidecar) {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(StorageError::Io(e));
            }
        }
        Ok(())
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        let prefix = validate_prefix(prefix)?;
        let mut out = Vec::new();
        Self::walk_dir_collect(&self.root, &self.root, prefix, &mut out)?;
        out.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(out)
    }
}

// -----------------------------------------------------------------------------
// 2c. `S3CompatObjectStore` (Pure-Rust AWS SigV4 over `reqwest` + `tokio`)
// -----------------------------------------------------------------------------

/// Idle timeout for pooled object-store HTTPS keepalive sockets. Kept strictly under 60s
/// (AWS S3/NAT/egress proxy close windows) so requests avoid half-closed socket retry penalties.
const OBJECT_STORE_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(50);
/// TCP keepalive interval for pooled object-store sockets to keep NAT/LB conntrack entries warm.
const OBJECT_STORE_TCP_KEEPALIVE: Duration = Duration::from_secs(30);

/// Compute per-host idle keepalive socket cap from cgroup memory so small pods (`<= 4 GiB`)
/// avoid wasting tens of MiB of TLS/kernel socket buffers while 16 GiB+ search pods keep 128
/// warm sockets for high-concurrency cold range-GET fan-out.
pub(crate) fn object_store_pool_max_idle_per_host(mem_mib: u64) -> usize {
    if mem_mib <= 4_096 {
        32
    } else if mem_mib <= 8_192 {
        64
    } else {
        128
    }
}

/// Compute the Tokio worker-thread count for [`s3_http_runtime`] from BOTH cgroup-effective CPUs
/// and cgroup memory (`<= 2.5 GiB -> 4`, `<= 5 GiB -> 4..=6`, `<= 10 GiB -> 4..=8`, `> 10 GiB ->
/// 4..=16`) so small pods on large hosts without CPU limits stay lean while 16 GiB+ search pods
/// never contend on TLS decryption during cold GCS/S3 fan-out.
pub(crate) fn s3_http_runtime_worker_threads(effective_cpus: usize, mem_mib: u64) -> usize {
    let ram_cap = if mem_mib <= 2_560 {
        4
    } else if mem_mib <= 5_120 {
        6
    } else if mem_mib <= 10_240 {
        8
    } else {
        16
    };
    effective_cpus.clamp(4, ram_cap)
}

/// Dedicated lightweight multi-threaded Tokio runtime for S3/GCS/Azure HTTP calls so sync
/// `ObjectStore` methods work seamlessly from both `rayon` I/O pool threads and existing async
/// Tokio tasks!
fn s3_http_runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        let workers = s3_http_runtime_worker_threads(
            crate::sizing::effective_container_cpus(),
            crate::sizing::effective_container_memory_mib(),
        );
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_all()
            .thread_name("ocsf-s3-http")
            .build()
            .expect("build S3 HTTP tokio runtime")
    })
}

fn run_s3_async<F, T>(fut: F) -> T
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let rt = s3_http_runtime();
    if tokio::runtime::Handle::try_current().is_ok() {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        rt.spawn(async move {
            let _ = tx.send(fut.await);
        });
        rx.recv().expect("S3 HTTP runtime task dropped unexpectedly")
    } else {
        rt.block_on(fut)
    }
}

/// Server-side encryption algorithm for S3-compatible object stores (AWS S3, Cloudflare R2, RustFS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum S3SseAlgorithm {
    /// SSE-S3 (`x-amz-server-side-encryption: AES256`).
    #[serde(rename = "AES256")]
    Aes256,
    /// SSE-KMS (`x-amz-server-side-encryption: aws:kms`).
    #[serde(rename = "aws:kms")]
    AwsKms,
}

impl S3SseAlgorithm {
    /// Parse an S3 SSE algorithm (`AES256` / `sse-s3`, `aws:kms` / `sse-kms`). Fails closed on unknown values.
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.bytes().any(|b| b.is_ascii_control()) || raw.chars().any(|c| c.is_control()) {
            return Err(StorageError::ObjectStore {
                backend: "ColdTierConfig",
                detail: "NANO_COLD_TIER_SSE contains forbidden CR/LF/NUL or ASCII control characters"
                    .into(),
            });
        }
        match raw.trim().to_ascii_lowercase().as_str() {
            "aes256" | "sse-s3" | "sse_s3" => Ok(Self::Aes256),
            "aws:kms" | "sse-kms" | "sse_kms" => Ok(Self::AwsKms),
            other => Err(StorageError::ObjectStore {
                backend: "ColdTierConfig",
                detail: format!(
                    "unsupported NANO_COLD_TIER_SSE {other:?} (expected AES256 or aws:kms)"
                ),
            }),
        }
    }

    /// Canonical HTTP header value for `x-amz-server-side-encryption`.
    #[inline]
    pub fn as_header_value(&self) -> &'static str {
        match self {
            Self::Aes256 => "AES256",
            Self::AwsKms => "aws:kms",
        }
    }
}

impl std::fmt::Display for S3SseAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_header_value())
    }
}

/// Domain separation salt for HKDF-SHA256 derivation of per-enclave S3 / Cloudflare R2 SSE-C keys.
const ENCLAVE_SSE_C_HKDF_SALT: &[u8] = b"nano-cold-tier-sse-c-v1";

/// Customer-provided 256-bit AES key for S3 / Cloudflare R2 **SSE-C**
/// (`x-amz-server-side-encryption-customer-*`).
///
/// Split-key defense: the object-store provider only verifies the key's MD5 and never persists
/// the raw AES-256 key, so compromising an R2/S3 bucket API token alone cannot decrypt any
/// `.seg` object without this separate enclave key.
#[derive(Clone, PartialEq, Eq)]
pub struct S3SseCustomerKey {
    key_b64: String,
    key_md5_b64: String,
}

impl std::fmt::Debug for S3SseCustomerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("S3SseCustomerKey([REDACTED])")
    }
}

impl Drop for S3SseCustomerKey {
    fn drop(&mut self) {
        let mut key_bytes = std::mem::take(&mut self.key_b64).into_bytes();
        for b in &mut key_bytes {
            *b = 0;
        }
        std::hint::black_box(&key_bytes);
        let mut md5_bytes = std::mem::take(&mut self.key_md5_b64).into_bytes();
        for b in &mut md5_bytes {
            *b = 0;
        }
        std::hint::black_box(&md5_bytes);
    }
}

fn decode_hex_32(raw: &str) -> Option<[u8; 32]> {
    if raw.len() != 64 {
        return None;
    }
    let bytes = raw.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = match bytes[i * 2] {
            b'0'..=b'9' => bytes[i * 2] - b'0',
            b'a'..=b'f' => bytes[i * 2] - b'a' + 10,
            b'A'..=b'F' => bytes[i * 2] - b'A' + 10,
            _ => return None,
        };
        let lo = match bytes[i * 2 + 1] {
            b'0'..=b'9' => bytes[i * 2 + 1] - b'0',
            b'a'..=b'f' => bytes[i * 2 + 1] - b'a' + 10,
            b'A'..=b'F' => bytes[i * 2 + 1] - b'A' + 10,
            _ => return None,
        };
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

impl S3SseCustomerKey {
    /// Construct an SSE-C key from an exact 32-byte (256-bit) AES key.
    pub fn from_raw_bytes(key: [u8; 32]) -> Self {
        let key_b64 = base64_encode(&key);
        let key_md5_b64 = base64_encode(&md5_digest(&key));
        Self {
            key_b64,
            key_md5_b64,
        }
    }

    /// Parse an explicit SSE-C key encoded as either 64 hex chars (32 bytes) or standard
    /// base64 decoding to exactly 32 bytes. Fails closed on control characters or wrong length.
    pub fn parse_encoded(raw: &str) -> Result<Self> {
        if raw.bytes().any(|b| b.is_ascii_control()) || raw.chars().any(|c| c.is_control()) {
            return Err(StorageError::ObjectStore {
                backend: "ColdTierConfig",
                detail: "NANO_COLD_TIER_SSE_C_KEY contains forbidden CR/LF/NUL or control characters"
                    .into(),
            });
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(StorageError::ObjectStore {
                backend: "ColdTierConfig",
                detail: "NANO_COLD_TIER_SSE_C_KEY cannot be empty".into(),
            });
        }
        if let Some(bytes) = decode_hex_32(trimmed) {
            return Ok(Self::from_raw_bytes(bytes));
        }
        let decoded = base64_decode(trimmed).map_err(|_| StorageError::ObjectStore {
            backend: "ColdTierConfig",
            detail: "NANO_COLD_TIER_SSE_C_KEY must be 64 hex characters or standard base64 decoding to exactly 32 bytes"
                .into(),
        })?;
        let raw_32: [u8; 32] = decoded.try_into().map_err(|v: Vec<u8>| StorageError::ObjectStore {
            backend: "ColdTierConfig",
            detail: format!(
                "NANO_COLD_TIER_SSE_C_KEY decoded to {} bytes (SSE-C AES256 requires exactly 32 bytes)",
                v.len()
            ),
        })?;
        Ok(Self::from_raw_bytes(raw_32))
    }

    /// Derive a domain-separated 256-bit SSE-C key for a hosted/MSSP enclave from
    /// `NANOSIEM_ENCRYPTION_KEY` + `NANO_ENCLAVE_ID` using RFC 5869 HKDF-SHA256.
    pub fn derive_enclave_hkdf(master_key: &str, enclave_id: &str) -> Result<Self> {
        if master_key.bytes().any(|b| b.is_ascii_control())
            || master_key.chars().any(|c| c.is_control())
        {
            return Err(StorageError::ObjectStore {
                backend: "ColdTierConfig",
                detail: "NANOSIEM_ENCRYPTION_KEY contains forbidden control characters for SSE-C key derivation"
                    .into(),
            });
        }
        let mk = master_key.trim();
        if mk.len() < 32 {
            return Err(StorageError::ObjectStore {
                backend: "ColdTierConfig",
                detail: "NANO_COLD_TIER_SSE_C_MODE=enclave_hkdf requires NANOSIEM_ENCRYPTION_KEY (>= 32 chars)"
                    .into(),
            });
        }
        let eid = validate_http_header_value("ColdTierConfig", "NANO_ENCLAVE_ID", enclave_id)?;
        let info = format!("enclave:{eid}");
        let derived = hkdf_sha256_32(ENCLAVE_SSE_C_HKDF_SALT, mk.as_bytes(), info.as_bytes());
        Ok(Self::from_raw_bytes(derived))
    }

    /// Base64-encoded MD5 of the 32-byte key (non-secret integrity header value).
    pub fn key_md5_b64(&self) -> &str {
        &self.key_md5_b64
    }

    /// The three S3/R2 SSE-C request headers to attach and SigV4-sign.
    pub(crate) fn headers(&self) -> [(&'static str, &str); 3] {
        [
            ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
            ("x-amz-server-side-encryption-customer-key", &self.key_b64),
            (
                "x-amz-server-side-encryption-customer-key-md5",
                &self.key_md5_b64,
            ),
        ]
    }
}

fn is_loopback_host(host_authority: &str) -> bool {
    let trimmed = host_authority.trim();
    let host_only = if trimmed.starts_with('[') {
        match trimmed.find(']') {
            Some(end) => &trimmed[1..end],
            None => return false,
        }
    } else {
        // Unbracketed IPv6 literal (multiple colons) vs host[:port].
        match trimmed.matches(':').count() {
            0 => trimmed,
            1 => trimmed.split(':').next().unwrap_or(trimmed),
            _ => trimmed,
        }
    };
    if host_only.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host_only
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn validate_sse_c_transport(backend: &'static str, endpoint: &ParsedEndpoint) -> Result<()> {
    if endpoint.scheme != "https" && !is_loopback_host(&endpoint.host_authority) {
        return Err(StorageError::ObjectStore {
            backend,
            detail: format!(
                "SSE-C requires an https:// endpoint so customer encryption keys are never sent over plaintext HTTP (got {}://{})",
                endpoint.scheme, endpoint.host_authority
            ),
        });
    }
    Ok(())
}

/// Validate a header value emitted for Layer 1 SSE / KMS / encryption-scope headers.
/// Fails closed on any CR (`\r`), LF (`\n`), NUL (`\0`), ASCII/Unicode control character,
/// empty/whitespace-only input, or invalid HTTP header byte sequence.
fn validate_http_header_value(backend: &'static str, field: &str, raw: &str) -> Result<String> {
    if raw.bytes().any(|b| b.is_ascii_control()) || raw.chars().any(|c| c.is_control()) {
        return Err(StorageError::ObjectStore {
            backend,
            detail: format!("{field} contains forbidden CR/LF/NUL or ASCII control characters"),
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StorageError::ObjectStore {
            backend,
            detail: format!("{field} cannot be empty"),
        });
    }
    if reqwest::header::HeaderValue::from_str(trimmed).is_err() {
        return Err(StorageError::ObjectStore {
            backend,
            detail: format!("{field} contains invalid HTTP header characters"),
        });
    }
    Ok(trimmed.to_string())
}

fn validate_tenant_id_key(backend: &'static str, raw: &str) -> Result<String> {
    if raw.bytes().any(|b| b.is_ascii_control()) || raw.chars().any(|c| c.is_control()) {
        return Err(StorageError::ObjectStore {
            backend,
            detail: "tenant_kms_keys tenant ID contains forbidden CR/LF/NUL or control characters"
                .into(),
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." || trimmed.contains('/') {
        return Err(StorageError::ObjectStore {
            backend,
            detail: format!("invalid tenant ID {raw:?} in tenant_kms_keys"),
        });
    }
    Ok(trimmed.to_string())
}

/// Parse `NANO_COLD_TIER_TENANT_KMS_KEYS` JSON object (`{"tenant-id": "arn:aws:kms:..."}`) with
/// strict validation of tenant IDs, duplicate/case-collision/sanitization-collision rejection,
/// and header-injection checks on every value.
fn parse_tenant_kms_keys_json(raw: &str) -> Result<BTreeMap<String, String>> {
    struct TenantKmsMapVisitor;

    impl<'de> serde::de::Visitor<'de> for TenantKmsMapVisitor {
        type Value = BTreeMap<String, String>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON object mapping tenant IDs to KMS key ARNs or encryption scopes")
        }

        fn visit_map<M>(self, mut access: M) -> std::result::Result<Self::Value, M::Error>
        where
            M: serde::de::MapAccess<'de>,
        {
            let mut out = BTreeMap::new();
            let mut seen_lower: HashSet<String> = HashSet::new();
            let mut seen_sanitized: HashMap<String, String> = HashMap::new();
            while let Some((raw_tid, raw_val)) =
                access.next_entry::<String, serde_json::Value>()?
            {
                let tid = validate_tenant_id_key("ColdTierConfig", &raw_tid)
                    .map_err(serde::de::Error::custom)?;
                let Some(raw_val_str) = raw_val.as_str() else {
                    return Err(serde::de::Error::custom(format!(
                        "NANO_COLD_TIER_TENANT_KMS_KEYS[{tid:?}] must be a non-empty string"
                    )));
                };
                let key_val = validate_http_header_value(
                    "ColdTierConfig",
                    &format!("NANO_COLD_TIER_TENANT_KMS_KEYS[{tid:?}]"),
                    raw_val_str,
                )
                .map_err(serde::de::Error::custom)?;
                let lower = tid.to_ascii_lowercase();
                if !seen_lower.insert(lower) {
                    return Err(serde::de::Error::custom(format!(
                        "duplicate or case-colliding tenant ID {tid:?} in NANO_COLD_TIER_TENANT_KMS_KEYS"
                    )));
                }
                let san = crate::storage::catalog::sanitize_key_component(&tid, "");
                if !san.is_empty() {
                    if let Some(prev) = seen_sanitized.insert(san.clone(), tid.clone()) {
                        return Err(serde::de::Error::custom(format!(
                            "tenant IDs {prev:?} and {tid:?} collide after key sanitization ({san:?}) in NANO_COLD_TIER_TENANT_KMS_KEYS"
                        )));
                    }
                }
                out.insert(tid, key_val);
            }
            Ok(out)
        }
    }

    let mut de = serde_json::Deserializer::from_str(raw);
    let map = serde::Deserializer::deserialize_map(&mut de, TenantKmsMapVisitor).map_err(|e| {
        StorageError::ObjectStore {
            backend: "ColdTierConfig",
            detail: format!("invalid NANO_COLD_TIER_TENANT_KMS_KEYS JSON: {e}"),
        }
    })?;
    de.end().map_err(|e| StorageError::ObjectStore {
        backend: "ColdTierConfig",
        detail: format!("trailing data in NANO_COLD_TIER_TENANT_KMS_KEYS JSON: {e}"),
    })?;
    Ok(map)
}

fn validate_and_normalize_tenant_kms_map(
    backend: &'static str,
    map: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>> {
    let mut normalized = BTreeMap::new();
    let mut seen_lower: HashSet<String> = HashSet::new();
    let mut seen_sanitized: HashMap<String, String> = HashMap::new();
    for (raw_tid, raw_val) in map {
        let tid = validate_tenant_id_key(backend, raw_tid)?;
        let val = validate_http_header_value(backend, &format!("tenant_kms_keys[{tid:?}]"), raw_val)?;
        let lower = tid.to_ascii_lowercase();
        if !seen_lower.insert(lower) {
            return Err(StorageError::ObjectStore {
                backend,
                detail: format!("duplicate or case-colliding tenant ID {tid:?} in tenant_kms_keys"),
            });
        }
        let san = crate::storage::catalog::sanitize_key_component(&tid, "");
        if !san.is_empty() {
            if let Some(prev) = seen_sanitized.insert(san.clone(), tid.clone()) {
                return Err(StorageError::ObjectStore {
                    backend,
                    detail: format!(
                        "tenant IDs {prev:?} and {tid:?} collide after key sanitization ({san:?}) in tenant_kms_keys"
                    ),
                });
            }
        }
        normalized.insert(tid, val);
    }
    Ok(normalized)
}

fn validate_s3_sse_settings(
    backend: &'static str,
    sse_algorithm: Option<S3SseAlgorithm>,
    kms_key_id: Option<&str>,
    bucket_key_enabled: Option<bool>,
    tenant_kms_keys: &BTreeMap<String, String>,
) -> Result<(Option<S3SseAlgorithm>, Option<String>, BTreeMap<String, String>)> {
    let norm_kms = match kms_key_id {
        Some(raw) => Some(validate_http_header_value(backend, "kms_key_id", raw)?),
        None => None,
    };
    let norm_tenants = validate_and_normalize_tenant_kms_map(backend, tenant_kms_keys)?;

    let effective_alg = match sse_algorithm {
        Some(S3SseAlgorithm::Aes256) => {
            if norm_kms.is_some() {
                return Err(StorageError::ObjectStore {
                    backend,
                    detail: "kms_key_id cannot be combined with SSE algorithm AES256 (use aws:kms or omit NANO_COLD_TIER_SSE)".into(),
                });
            }
            if !norm_tenants.is_empty() {
                return Err(StorageError::ObjectStore {
                    backend,
                    detail: "tenant_kms_keys cannot be combined with SSE algorithm AES256 (use aws:kms or omit NANO_COLD_TIER_SSE)".into(),
                });
            }
            if bucket_key_enabled.is_some() {
                return Err(StorageError::ObjectStore {
                    backend,
                    detail: "bucket_key_enabled cannot be combined with SSE algorithm AES256 (only valid with aws:kms)".into(),
                });
            }
            Some(S3SseAlgorithm::Aes256)
        }
        Some(S3SseAlgorithm::AwsKms) => Some(S3SseAlgorithm::AwsKms),
        None => {
            if norm_kms.is_some() {
                Some(S3SseAlgorithm::AwsKms)
            } else {
                if !norm_tenants.is_empty() {
                    return Err(StorageError::ObjectStore {
                        backend,
                        detail: "tenant_kms_keys requires a default S3 SSE-KMS setting (set NANO_COLD_TIER_SSE=aws:kms and/or NANO_COLD_TIER_KMS_KEY_ID) so shared and unmapped-tenant objects are never written without SSE".into(),
                    });
                }
                if bucket_key_enabled.is_some() {
                    return Err(StorageError::ObjectStore {
                        backend,
                        detail: "bucket_key_enabled requires default aws:kms SSE (set NANO_COLD_TIER_SSE=aws:kms or NANO_COLD_TIER_KMS_KEY_ID)".into(),
                    });
                }
                None
            }
        }
    };
    Ok((effective_alg, norm_kms, norm_tenants))
}

fn is_reserved_non_tenant_segment(seg: &str) -> bool {
    let lower = seg.to_ascii_lowercase();
    lower.starts_with("manifest")
        || matches!(
            lower.as_str(),
            "cold"
                | "segments"
                | "packfiles"
                | "compacted"
                | "l1"
                | "l2"
                | "prevalence"
                | "enrichment_feeds"
                | "enrichment-feeds"
                | "otel"
                | "spans"
                | "metrics"
                | "shared"
                | "system"
        )
}

/// Extract an explicit tenant marker (`tenant=<id>` or `tenants/<id>` / `tenant/<id>`) from
/// directory segments only. Safe to apply to bucket prefixes as well as logical object keys.
fn extract_explicit_tenant_from_dirs<'a>(dirs: &[&'a str]) -> Option<&'a str> {
    // 1. Unambiguous Hive partition `tenant=<id>`.
    for &seg in dirs {
        if let Some(tid) = seg.strip_prefix("tenant=") {
            if !tid.is_empty() {
                return Some(tid);
            }
        }
    }
    // 2. Explicit `tenants/<id>` or `tenant/<id>`.
    for i in 0..dirs.len().saturating_sub(1) {
        if dirs[i] == "tenants" || dirs[i] == "tenant" {
            let candidate = dirs[i + 1];
            if !candidate.is_empty() && !candidate.contains('=') {
                return Some(candidate);
            }
        }
    }
    None
}

/// Extract an explicit tenant marker from a configured bucket prefix (ONLY `tenant=<id>` or
/// `tenants/<id>`; NEVER applies section heuristic Rule 3 across the `prefix`/`norm_key` seam).
fn extract_explicit_tenant_from_prefix(prefix: &str) -> Option<&str> {
    let trimmed = prefix.trim_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    extract_explicit_tenant_from_dirs(&parts)
}

/// Extract a tenant identifier from a normalized logical `nano/spool` object key.
///
/// Recognizes all `nano/spool` multi-tenant key layouts:
/// - Hive-partitioned directory segment `tenant=<id>` (e.g. `cold/tenant=acme/class=4001/day=.../seg.parquet`,
///   `prod/cold/tenant=acme/...`, `segments/tenant=acme/...`, `packfiles/tenant=acme/...`)
/// - Explicit `tenants/<id>/...` or `tenant/<id>/...`
/// - Direct `<section>/<id>/...` under `cold`, `segments`, `packfiles`, or `compacted` (restricted
///   strictly to `norm_key` directory segments, excluding Hive `k=v` partitions and shared/reserved
///   sub-prefixes such as `l2`, `prevalence`, `enrichment_feeds`, `otel`, `manifest*`, `compacted`).
pub(crate) fn extract_tenant_from_object_key(key: &str) -> Option<&str> {
    let trimmed = key.trim_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() < 2 {
        return None;
    }
    // Inspect only directory segments (never the leaf object filename).
    let dirs = &parts[..parts.len() - 1];

    if let Some(tid) = extract_explicit_tenant_from_dirs(dirs) {
        return Some(tid);
    }

    // 3. Direct `<section>/<id>/...` for `cold`, `segments`, `packfiles`, `compacted` on `norm_key` ONLY.
    for i in 0..dirs.len().saturating_sub(1) {
        if matches!(dirs[i], "cold" | "segments" | "packfiles" | "compacted") {
            let candidate = dirs[i + 1];
            if !candidate.is_empty()
                && !candidate.contains('=')
                && !is_reserved_non_tenant_segment(candidate)
            {
                return Some(candidate);
            }
        }
    }

    None
}

fn lookup_tenant_in_map<'a>(
    tid: &str,
    tenant_map: &'a BTreeMap<String, String>,
) -> Option<&'a str> {
    if let Some(v) = tenant_map.get(tid) {
        return Some(v.as_str());
    }
    let tid_lower = tid.to_ascii_lowercase();
    if let Some((_, v)) = tenant_map
        .iter()
        .find(|(k, _)| k.to_ascii_lowercase() == tid_lower)
    {
        return Some(v.as_str());
    }
    let tid_san = crate::storage::catalog::sanitize_key_component(tid, "");
    if !tid_san.is_empty() {
        if let Some((_, v)) = tenant_map
            .iter()
            .find(|(k, _)| crate::storage::catalog::sanitize_key_component(k, "") == tid_san)
        {
            return Some(v.as_str());
        }
    }
    None
}

/// Resolve a per-tenant KMS key ARN / CMEK name / encryption scope for `(norm_key, normalized_prefix)`.
/// Never runs section heuristic Rule 3 across the `prefix`/`norm_key` seam:
/// - If `norm_key` identifies a tenant, looks up ONLY that tenant (never bleeding a prefix tenant).
/// - Otherwise inspects `normalized_prefix` ONLY for explicit `tenant=<id>` or `tenants/<id>`.
fn resolve_tenant_encryption_value<'a>(
    norm_key: &str,
    normalized_prefix: &str,
    tenant_map: &'a BTreeMap<String, String>,
) -> Option<&'a str> {
    if tenant_map.is_empty() {
        return None;
    }
    if let Some(tid) = extract_tenant_from_object_key(norm_key) {
        return lookup_tenant_in_map(tid, tenant_map);
    }
    extract_explicit_tenant_from_prefix(normalized_prefix)
        .and_then(|tid| lookup_tenant_in_map(tid, tenant_map))
}

/// Credential source for [`S3CompatObjectStore`].
#[derive(Clone, Default)]
pub enum S3CredentialsProvider {
    /// Static `access_key` / `secret_key` (plus optional `session_token`) on [`S3Config`].
    #[default]
    Static,
    /// EKS Pod Identity (`AWS_CONTAINER_CREDENTIALS_FULL_URI` + optional auth token / token file)
    /// or ECS task metadata (`AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`).
    ContainerCredentials {
        credentials_url: String,
        auth_token_file: Option<String>,
        auth_token: Option<String>,
    },
    /// EKS IRSA (`AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN` via AWS STS
    /// `AssumeRoleWithWebIdentity`).
    WebIdentity {
        role_arn: String,
        token_file: String,
        role_session_name: String,
        sts_endpoint: String,
    },
    /// EC2 Instance Metadata Service v2 (`PUT /latest/api/token` + role credential lookup).
    ImdsV2 {
        imds_base_url: String,
    },
}

impl std::fmt::Debug for S3CredentialsProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Static => f.write_str("S3CredentialsProvider::Static"),
            Self::ContainerCredentials {
                credentials_url,
                auth_token_file,
                auth_token,
            } => f
                .debug_struct("S3CredentialsProvider::ContainerCredentials")
                .field(
                    "credentials_url",
                    &redact_credential_url_for_debug(credentials_url),
                )
                .field("auth_token_file", auth_token_file)
                .field("has_auth_token", &auth_token.is_some())
                .finish(),
            Self::WebIdentity {
                role_arn,
                token_file,
                role_session_name,
                sts_endpoint,
            } => f
                .debug_struct("S3CredentialsProvider::WebIdentity")
                .field("role_arn", role_arn)
                .field("token_file", token_file)
                .field("role_session_name", role_session_name)
                .field("sts_endpoint", sts_endpoint)
                .finish(),
            Self::ImdsV2 { imds_base_url } => f
                .debug_struct("S3CredentialsProvider::ImdsV2")
                .field("imds_base_url", imds_base_url)
                .finish(),
        }
    }
}

/// Configuration for `S3CompatObjectStore` (AWS S3, Cloudflare R2, RustFS, GCS S3-interop).
#[derive(Clone)]
pub struct S3Config {
    /// Endpoint URL, e.g. `https://s3.us-east-1.amazonaws.com`,
    /// `https://<acct>.r2.cloudflarestorage.com`, `https://storage.googleapis.com`,
    /// or `http://127.0.0.1:9000`.
    pub endpoint: String,
    /// Bucket name.
    pub bucket: String,
    /// Signing region (e.g. `"us-east-1"`, `"auto"` for R2, `"us"` for GCS).
    pub region: String,
    /// Optional logical key prefix inside the bucket (no leading/trailing slash required).
    pub prefix: String,
    /// Access key ID (used when `credentials_provider == S3CredentialsProvider::Static`).
    pub access_key: String,
    /// Secret access key (redacted in `Debug`; used with `S3CredentialsProvider::Static`).
    pub secret_key: String,
    /// Optional temporary STS session token (`x-amz-security-token`) for static credentials.
    pub session_token: Option<String>,
    /// Credential acquisition mode (`Static`, EKS Pod Identity, EKS IRSA, or EC2 IMDSv2).
    pub credentials_provider: S3CredentialsProvider,
    /// `true` = path-style (`https://endpoint/bucket/key`), `false` = virtual-host-style
    /// (`https://bucket.endpoint_host/key`).
    pub force_path_style: bool,
    /// Per-request HTTP timeout (default 30s; large uploads automatically bump to >= 300s).
    pub timeout: Duration,
    /// Maximum HTTP attempts on transient errors (`429`/`503`/`500`/`502`/`504`/connection reset, default `4`).
    pub max_attempts: usize,
    /// Exponential backoff base delay between transient HTTP retries (default `100ms`).
    pub retry_base_delay: Duration,
    /// Payload size threshold in bytes above which `S3CompatObjectStore::put` uses S3 Multipart Upload
    /// (`CreateMultipartUpload` / `UploadPart` / `CompleteMultipartUpload`, default `64 MiB`).
    pub multipart_threshold_bytes: usize,
    /// Part size in bytes for S3 Multipart Uploads (default `16 MiB`).
    pub multipart_part_size_bytes: usize,
    /// Hard upper bound on `ListObjectsV2` pages before failing loudly with `StorageError::ObjectStore`
    /// instead of returning a silently truncated listing (default `10_000`).
    pub max_list_pages: usize,
    /// Optional Layer 1 server-side encryption algorithm (`AES256` or `aws:kms`).
    pub sse_algorithm: Option<S3SseAlgorithm>,
    /// Optional AWS KMS key ARN/ID/alias (implicitly selects `aws:kms` when `sse_algorithm` is `None`).
    pub kms_key_id: Option<String>,
    /// Optional S3 Bucket Key toggle (`x-amz-server-side-encryption-bucket-key-enabled`) for `aws:kms`.
    pub bucket_key_enabled: Option<bool>,
    /// Optional per-tenant BYOK KMS key ARN map (`tenant-id -> arn:aws:kms:...`).
    pub tenant_kms_keys: BTreeMap<String, String>,
    /// Optional S3 / Cloudflare R2 SSE-C customer-provided 256-bit key (redacted in `Debug`).
    /// Mutually exclusive with `sse_algorithm`, `kms_key_id`, `bucket_key_enabled`, and `tenant_kms_keys`.
    pub sse_c_key: Option<S3SseCustomerKey>,
    /// When `true` alongside `sse_c_key`, if `HEAD`/`GET` returns HTTP 400 indicating a pre-upgrade
    /// legacy object was not encrypted with SSE-C (never `403 AccessDenied` wrong-key errors),
    /// retry the read once without SSE-C headers. All writes still enforce SSE-C.
    pub sse_c_allow_legacy_unencrypted_reads: bool,
    /// Internal marker set by [`S3Config::for_gcs_hmac`] so `S3CompatObjectStore::new` fails closed
    /// if SSE/KMS headers are configured on GCS S3-interop HMAC even with a custom/proxy endpoint.
    pub(crate) is_gcs_hmac_preset: bool,
    /// When `true` (only enabled for self-hosted `ColdTierProvider::RustFs`), a `404 NoSuchBucket`
    /// on object upload automatically calls [`S3CompatObjectStore::ensure_bucket`] once and retries
    /// the upload so cold-boot pod startup ordering never wedges flushes. Never enabled for AWS S3,
    /// GCS, Azure, or R2.
    pub auto_create_bucket: bool,
}

impl std::fmt::Debug for S3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("prefix", &self.prefix)
            .field("access_key", &self.access_key)
            .field("secret_key", &"[REDACTED]")
            .field("has_session_token", &self.session_token.is_some())
            .field("credentials_provider", &self.credentials_provider)
            .field("force_path_style", &self.force_path_style)
            .field("timeout", &self.timeout)
            .field("max_attempts", &self.max_attempts)
            .field("retry_base_delay", &self.retry_base_delay)
            .field("multipart_threshold_bytes", &self.multipart_threshold_bytes)
            .field("multipart_part_size_bytes", &self.multipart_part_size_bytes)
            .field("max_list_pages", &self.max_list_pages)
            .field("sse_algorithm", &self.sse_algorithm)
            .field("kms_key_id", &self.kms_key_id)
            .field("bucket_key_enabled", &self.bucket_key_enabled)
            .field("tenant_kms_keys_count", &self.tenant_kms_keys.len())
            .field("has_sse_c_key", &self.sse_c_key.is_some())
            .field(
                "sse_c_allow_legacy_unencrypted_reads",
                &self.sse_c_allow_legacy_unencrypted_reads,
            )
            .field("auto_create_bucket", &self.auto_create_bucket)
            .finish()
    }
}

impl S3Config {
    pub fn new(
        endpoint: impl Into<String>,
        bucket: impl Into<String>,
        region: impl Into<String>,
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            bucket: bucket.into(),
            region: region.into(),
            prefix: String::new(),
            access_key: access_key.into(),
            secret_key: secret_key.into(),
            session_token: None,
            credentials_provider: S3CredentialsProvider::Static,
            force_path_style: true,
            timeout: Duration::from_secs(30),
            max_attempts: DEFAULT_OBJECT_STORE_MAX_ATTEMPTS,
            retry_base_delay: Duration::from_millis(DEFAULT_OBJECT_STORE_RETRY_BASE_MS),
            multipart_threshold_bytes: DEFAULT_S3_MULTIPART_THRESHOLD_BYTES,
            multipart_part_size_bytes: DEFAULT_S3_MULTIPART_PART_SIZE_BYTES,
            max_list_pages: MAX_S3_LIST_PAGES,
            sse_algorithm: None,
            kms_key_id: None,
            bucket_key_enabled: None,
            tenant_kms_keys: BTreeMap::new(),
            sse_c_key: None,
            sse_c_allow_legacy_unencrypted_reads: false,
            is_gcs_hmac_preset: false,
            auto_create_bucket: false,
        }
    }

    pub fn with_auto_create_bucket(mut self, enabled: bool) -> Self {
        self.auto_create_bucket = enabled;
        self
    }

    pub fn with_credentials_provider(mut self, provider: S3CredentialsProvider) -> Self {
        self.credentials_provider = provider;
        self
    }

    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    pub fn with_session_token(mut self, token: impl Into<String>) -> Self {
        self.session_token = Some(token.into());
        self
    }

    pub fn with_path_style(mut self, force_path_style: bool) -> Self {
        self.force_path_style = force_path_style;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_retry_config(mut self, max_attempts: usize, base_delay: Duration) -> Self {
        self.max_attempts = max_attempts.max(1);
        self.retry_base_delay = base_delay;
        self
    }

    pub fn with_multipart_threshold_bytes(mut self, threshold_bytes: usize) -> Self {
        self.multipart_threshold_bytes = threshold_bytes;
        self
    }

    pub fn with_multipart_part_size_bytes(mut self, part_size_bytes: usize) -> Self {
        self.multipart_part_size_bytes = part_size_bytes.max(1);
        self
    }

    pub fn with_max_list_pages(mut self, max_list_pages: usize) -> Self {
        self.max_list_pages = max_list_pages.max(1);
        self
    }

    pub fn with_sse_algorithm(mut self, algorithm: S3SseAlgorithm) -> Self {
        self.sse_algorithm = Some(algorithm);
        self
    }

    pub fn with_kms_key_id(mut self, kms_key_id: impl Into<String>) -> Self {
        self.kms_key_id = Some(kms_key_id.into());
        self
    }

    pub fn with_bucket_key_enabled(mut self, enabled: bool) -> Self {
        self.bucket_key_enabled = Some(enabled);
        self
    }

    pub fn with_tenant_kms_keys(mut self, tenant_kms_keys: BTreeMap<String, String>) -> Self {
        self.tenant_kms_keys = tenant_kms_keys;
        self
    }

    pub fn with_sse_c_key(mut self, sse_c_key: S3SseCustomerKey) -> Self {
        self.sse_c_key = Some(sse_c_key);
        self
    }

    pub fn with_sse_c_allow_legacy_unencrypted_reads(mut self, allow: bool) -> Self {
        self.sse_c_allow_legacy_unencrypted_reads = allow;
        self
    }

    /// Preset for self-hosted **RustFS (latest)** (`path_style = true`, region `"us-east-1"`).
    pub fn for_rustfs(
        endpoint: impl Into<String>,
        bucket: impl Into<String>,
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
    ) -> Self {
        Self::new(endpoint, bucket, "us-east-1", access_key, secret_key).with_path_style(true)
    }

    /// Preset for **Cloudflare R2** (`https://<account>.r2.cloudflarestorage.com`, region `"auto"`, `path_style = true`).
    pub fn for_r2(
        endpoint: impl Into<String>,
        bucket: impl Into<String>,
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
    ) -> Self {
        Self::new(endpoint, bucket, "auto", access_key, secret_key).with_path_style(true)
    }

    /// Preset for **AWS S3** (`https://s3.<region>.amazonaws.com`, virtual-host style by default).
    pub fn for_aws_s3(
        region: impl Into<String>,
        bucket: impl Into<String>,
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
    ) -> Self {
        let region_str = region.into();
        let endpoint = format!("https://s3.{region_str}.amazonaws.com");
        Self::new(endpoint, bucket, region_str, access_key, secret_key).with_path_style(false)
    }

    /// Preset for **Google Cloud Storage (GCS) S3-Interop HMAC**
    /// (`https://storage.googleapis.com`, region `"auto"`, `path_style = true`).
    /// Note: GCS S3-interop HMAC does not support CMEK (`x-goog-encryption-kms-key-name` cannot be
    /// mixed with AWS SigV4 `x-amz-*` headers on `storage.googleapis.com`); use native
    /// [`GcsObjectStore`] for GCS CMEK.
    pub fn for_gcs_hmac(
        bucket: impl Into<String>,
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
    ) -> Self {
        let mut cfg = Self::new(DEFAULT_GCS_ENDPOINT, bucket, "auto", access_key, secret_key)
            .with_path_style(true);
        cfg.is_gcs_hmac_preset = true;
        cfg
    }
}

// =============================================================================
// 2d. Cold-Tier Configuration (`ColdTierProvider`, `ColdTierConfig`, `ObjectStore` Factory)
// =============================================================================

/// Default age in days before sealed L2 segments become eligible for cold Parquet offload.
pub const DEFAULT_COLD_TIER_HOT_DAYS: u32 = 7;
/// Default cadence in seconds for the background cold-tiering lifecycle worker (5 min).
pub const DEFAULT_COLD_TIER_CHECK_SECS: u64 = 300;
/// Default local NVMe cache budget for downloaded cold Parquet objects (4 GiB, `D30-4`;
/// overridable via `NANO_COLD_CACHE_MAX_BYTES`).
pub const DEFAULT_COLD_CACHE_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Canonical Google Cloud Storage HTTPS endpoint (both S3-interop HMAC and native XML/JSON REST).
pub const DEFAULT_GCS_ENDPOINT: &str = "https://storage.googleapis.com";
/// Default GCP Compute / GKE / Cloud Run Workload Identity metadata server token URL.
pub const DEFAULT_GCS_METADATA_TOKEN_URL: &str =
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";
/// Default Google OAuth2 refresh token exchange endpoint for ADC `authorized_user` credentials.
pub const DEFAULT_GCS_OAUTH_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
/// Default Azure Storage REST API version header (`x-ms-version`).
pub const AZURE_STORAGE_API_VERSION: &str = "2023-11-03";
/// Default Azure Instance Metadata Service (IMDS) Managed Identity token URL for Azure Storage.
pub const DEFAULT_AZURE_IMDS_TOKEN_URL: &str =
    "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fstorage.azure.com%2F";
/// Default Microsoft Entra ID authority host for AKS Workload Identity OIDC exchange.
pub const DEFAULT_AZURE_AUTHORITY_HOST: &str = "https://login.microsoftonline.com";
/// OAuth2 scope for Azure Blob Storage Entra ID tokens.
const AZURE_STORAGE_OAUTH_SCOPE: &str = "https://storage.azure.com/.default";
/// RFC 7523 client assertion type for AKS Workload Identity federated JWT exchange.
const AZURE_CLIENT_ASSERTION_TYPE: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// Default EC2 IMDSv2 base URL.
pub const DEFAULT_AWS_IMDS_BASE_URL: &str = "http://169.254.169.254";
/// Default ECS task credentials metadata base URL (`AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`).
const DEFAULT_AWS_ECS_METADATA_BASE_URL: &str = "http://169.254.170.2";
/// Default AWS STS `AssumeRoleWithWebIdentity` role session name.
const DEFAULT_AWS_WEB_IDENTITY_SESSION_NAME: &str = "nano-spool-irsa";
/// Hard byte cap on projected Kubernetes ServiceAccount / Pod Identity token files (256 KiB).
const MAX_CREDENTIAL_TOKEN_FILE_BYTES: u64 = 256 * 1024;

/// Supported cold-tier & multi-VM object-storage providers.
///
/// Default is [`ColdTierProvider::None`] (100% self-hosted NVMe-only with zero required object store).
/// Supported providers: **AWS S3**, **Google Cloud Storage (GCS)** (S3-interop HMAC + native Bearer/ADC/Workload-Identity),
/// **Azure Blob Storage** (SharedKey HMAC-SHA256 + SAS + Entra/Managed Identity), **Cloudflare R2**,
/// **RustFS (latest)**, and **Local Filesystem** (discontinued `minio` is explicitly rejected in favor of RustFS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ColdTierProvider {
    #[default]
    None,
    Local,
    S3,
    Gcs,
    Azure,
    R2,
    RustFs,
}

impl ColdTierProvider {
    /// Parse a provider string (`none`, `local`, `s3`, `gcs`, `azure`, `r2`, `rustfs`).
    pub fn parse(raw: &str) -> Result<Self> {
        let norm = raw.trim().to_ascii_lowercase();
        match norm.as_str() {
            "" | "none" | "off" | "disabled" => Ok(Self::None),
            "local" | "local_fs" | "localfs" | "dir" | "filesystem" | "fs" => Ok(Self::Local),
            "s3" | "aws" | "aws_s3" | "aws-s3" => Ok(Self::S3),
            "gcs" | "gs" | "google" | "google_cloud_storage" | "google-cloud-storage" | "gcp" => {
                Ok(Self::Gcs)
            }
            "azure" | "azblob" | "azure_blob" | "azure-blob" | "abs" | "blob" | "az" => {
                Ok(Self::Azure)
            }
            "r2" | "cloudflare" | "cloudflare_r2" | "cloudflare-r2" => Ok(Self::R2),
            "rustfs" | "rust-fs" | "rust_fs" => Ok(Self::RustFs),
            "minio" => Err(StorageError::ObjectStore {
                backend: "ColdTierConfig",
                detail: "provider `minio` is discontinued and unsupported; migrate to latest RustFS (`NANO_COLD_TIER_PROVIDER=rustfs`)"
                    .into(),
            }),
            other => Err(StorageError::ObjectStore {
                backend: "ColdTierConfig",
                detail: format!(
                    "unsupported NANO_COLD_TIER_PROVIDER {other:?} (expected one of: none, local, s3, gcs, azure, r2, rustfs)"
                ),
            }),
        }
    }

    /// Infer provider from a canonical URI (`s3://`, `gs://`, `gcs://`, `az://`, `azblob://`,
    /// `abfs://`, `abfss://`, `https://*.blob.core.windows.net/...`, `https://storage.googleapis.com/...`,
    /// `r2://`, `rustfs://`, `file://`).
    pub fn from_uri_scheme(uri: &str) -> Option<Self> {
        let trimmed = uri.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("file://") {
            Some(Self::Local)
        } else if lower.starts_with("s3://") {
            Some(Self::S3)
        } else if lower.starts_with("gs://")
            || lower.starts_with("gcs://")
            || lower.starts_with("https://storage.googleapis.com/")
            || lower == "https://storage.googleapis.com"
        {
            Some(Self::Gcs)
        } else if lower.starts_with("az://")
            || lower.starts_with("azblob://")
            || lower.starts_with("abfs://")
            || lower.starts_with("abfss://")
            || extract_azure_account_from_host_url(trimmed).is_some()
        {
            Some(Self::Azure)
        } else if lower.starts_with("r2://") {
            Some(Self::R2)
        } else if lower.starts_with("rustfs://") {
            Some(Self::RustFs)
        } else {
            None
        }
    }

    #[inline]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Local => "local",
            Self::S3 => "s3",
            Self::Gcs => "gcs",
            Self::Azure => "azure",
            Self::R2 => "r2",
            Self::RustFs => "rustfs",
        }
    }

    #[inline]
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::None => "Disabled (NVMe-only)",
            Self::Local => "Local Filesystem",
            Self::S3 => "AWS S3",
            Self::Gcs => "Google Cloud Storage (GCS)",
            Self::Azure => "Azure Blob Storage",
            Self::R2 => "Cloudflare R2",
            Self::RustFs => "RustFS",
        }
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        !matches!(self, Self::None)
    }

    #[inline]
    pub fn is_s3_compat(&self) -> bool {
        matches!(self, Self::S3 | Self::R2 | Self::RustFs)
    }

    /// Canonical URI scheme used when recording `ColdSegmentRef::object_uri`.
    #[inline]
    pub fn uri_scheme(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Local => "file",
            Self::S3 => "s3",
            Self::Gcs => "gs",
            Self::Azure => "az",
            Self::R2 => "r2",
            Self::RustFs => "rustfs",
        }
    }
}

impl std::fmt::Display for ColdTierProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Cold-tier object format (`NANO_COLD_TIER_FORMAT`, default `seg`).
///
/// - **`Seg`** (default): Native `nano/spool` `.seg` columnar format — zero DuckDB re-encoding on
///   tiering, ~2× smaller storage footprint, and fast Gear-1 byte-range + BinaryFuse8 queries.
/// - **`Parquet`** (opt-in): Open Zstd-compressed Apache Parquet for external data-lake tools
///   (Athena, BigQuery, Spark); incurs re-encoding on tiering, slower queries, and ~2× larger storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ColdTierFormat {
    #[default]
    Seg,
    Parquet,
}

impl ColdTierFormat {
    /// Parse `NANO_COLD_TIER_FORMAT` (`""` / `"seg"` / `"native"` -> `Seg`, `"parquet"` -> `Parquet`).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "seg" | "native" => Ok(Self::Seg),
            "parquet" => Ok(Self::Parquet),
            other => Err(StorageError::ObjectStore {
                backend: "ColdTierConfig",
                detail: format!(
                    "unsupported NANO_COLD_TIER_FORMAT {other:?} (expected `seg` or `parquet`)"
                ),
            }),
        }
    }

    #[inline]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Seg => "seg",
            Self::Parquet => "parquet",
        }
    }

    #[inline]
    pub fn extension(&self) -> &'static str {
        self.as_str()
    }

    #[inline]
    pub fn is_seg(&self) -> bool {
        matches!(self, Self::Seg)
    }

    #[inline]
    pub fn is_parquet(&self) -> bool {
        matches!(self, Self::Parquet)
    }
}

impl std::fmt::Display for ColdTierFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Read-only cold-tier connectivity probe result (never writes objects).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdTierProbeResult {
    pub enabled: bool,
    pub reachable: bool,
    pub provider: ColdTierProvider,
    pub latency_ms: u64,
    pub message: String,
}

/// Unified cold-tier configuration resolved from CLI flags and/or `NANO_COLD_TIER_*` env vars.
///
/// Secrets (`secret_access_key`, `session_token`, `bearer_token`, `sas_token`) are ALWAYS
/// redacted in `Debug` and NEVER written to `manifest.json`.
#[derive(Clone)]
pub struct ColdTierConfig {
    pub provider: ColdTierProvider,
    /// Endpoint URL (`http://127.0.0.1:9000` for RustFS, `https://<account>.r2.cloudflarestorage.com`
    /// for R2, `https://storage.googleapis.com` for GCS, `https://<account>.blob.core.windows.net`
    /// for Azure, optional custom S3 endpoint) OR local filesystem directory path for `Local`.
    pub endpoint: Option<String>,
    /// Object storage bucket or Azure container name (required for `S3`, `Gcs`, `Azure`, `R2`, `RustFs`).
    pub bucket: Option<String>,
    /// Optional logical key prefix inside the bucket/container or local cold directory.
    pub prefix: String,
    /// Signing region (`"us-east-1"` default for S3/RustFS, `"auto"` default for R2/GCS, `"azure"` for Azure).
    pub region: String,
    /// Path-style addressing (`true` by default for RustFS, R2, GCS, Azure, and custom S3 endpoints;
    /// `false` by default for standard AWS S3).
    pub path_style: bool,
    /// Access key ID (`NANO_COLD_TIER_ACCESS_KEY_ID` / `AWS_ACCESS_KEY_ID` / `GCS_HMAC_ACCESS_KEY_ID`).
    pub access_key_id: Option<String>,
    /// Secret access key or Azure Base64 account key (`NANO_COLD_TIER_SECRET_ACCESS_KEY`,
    /// `AWS_SECRET_ACCESS_KEY`, `GCS_HMAC_SECRET_ACCESS_KEY`, `AZURE_STORAGE_KEY`).
    pub secret_access_key: Option<String>,
    /// Optional temporary STS session token (`NANO_COLD_TIER_SESSION_TOKEN` or `AWS_SESSION_TOKEN`).
    pub session_token: Option<String>,
    /// Azure Storage account name (`NANO_COLD_TIER_ACCOUNT` / `AZURE_STORAGE_ACCOUNT` or parsed from
    /// `*.blob.core.windows.net` endpoint/URI).
    pub account_name: Option<String>,
    /// OAuth2 / Entra ID / GCP Bearer access token (redacted in `Debug`).
    pub bearer_token: Option<String>,
    /// Azure Storage Shared Access Signature query string without leading `?` (redacted in `Debug`).
    pub sas_token: Option<String>,
    /// Optional custom Workload Identity / Managed Identity metadata token endpoint URL.
    pub auth_token_url: Option<String>,
    /// Optional ADC / bearer token file path (`NANO_COLD_TIER_CREDENTIALS_FILE` / `GOOGLE_APPLICATION_CREDENTIALS`).
    pub credentials_file: Option<String>,
    /// Enable GCP Workload Identity, AWS IRSA / Pod Identity / EC2 IMDSv2, or Azure Workload
    /// Identity / VM IMDS credential acquisition.
    pub use_managed_identity: bool,
    /// Optional AWS EKS IRSA role ARN (`AWS_ROLE_ARN`).
    pub aws_role_arn: Option<String>,
    /// Optional AWS EKS IRSA projected JWT file (`AWS_WEB_IDENTITY_TOKEN_FILE`).
    pub aws_web_identity_token_file: Option<String>,
    /// Optional AWS STS role session name (`AWS_ROLE_SESSION_NAME`).
    pub aws_role_session_name: Option<String>,
    /// Optional EKS Pod Identity / ECS credentials URI (`AWS_CONTAINER_CREDENTIALS_FULL_URI`
    /// or derived from `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`).
    pub aws_container_credentials_full_uri: Option<String>,
    /// Optional EKS Pod Identity auth token file (`AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`).
    pub aws_container_authorization_token_file: Option<String>,
    /// Optional inline EKS Pod Identity auth token (`AWS_CONTAINER_AUTHORIZATION_TOKEN`, redacted).
    pub aws_container_authorization_token: Option<String>,
    /// Optional Azure Entra tenant ID (`AZURE_TENANT_ID`) for AKS Workload Identity.
    pub azure_tenant_id: Option<String>,
    /// Optional Azure Entra / Managed Identity client ID (`AZURE_CLIENT_ID`).
    pub azure_client_id: Option<String>,
    /// Optional AKS Workload Identity projected JWT file (`AZURE_FEDERATED_TOKEN_FILE`).
    pub azure_federated_token_file: Option<String>,
    /// Optional Microsoft Entra authority host (`AZURE_AUTHORITY_HOST`).
    pub azure_authority_host: Option<String>,
    /// Hot NVMe retention window in days before L2 segments offload to cold storage.
    pub hot_days: u32,
    /// Cold-tier retention TTL in days (`0` = keep indefinitely when `retention_days_explicit` is
    /// `true`, or omitted / inherit hot retention when `retention_days_explicit` is `false`;
    /// `P0-10`).
    pub retention_days: u32,
    /// `true` when `retention_days` was explicitly supplied via `NANO_COLD_TIER_RETENTION_DAYS`,
    /// `--cold-tier-retention-days`, or [`ColdTierConfig::with_retention_days`]; `false` when
    /// omitted and defaulted to `0` so omission inherits hot retention instead of turning into
    /// `Forever` (`P0-10`).
    pub retention_days_explicit: bool,
    /// Cold-tier storage format (`seg` [default] or opt-in `parquet`; env `NANO_COLD_TIER_FORMAT`).
    pub format: ColdTierFormat,
    /// `true` when `format` was explicitly specified via [`ColdTierConfig::with_format`] or a
    /// non-empty `NANO_COLD_TIER_FORMAT` / `--cold-tier-format`; `false` when defaulted.
    ///
    /// When `false` and a store/catalog already holds active cold Parquet segments from pre-rc.12,
    /// tiering preserves `ColdTierFormat::Parquet` for N-1 rolling upgrade & lakehouse safety.
    pub format_explicit: bool,
    /// Background cold-tiering worker cadence in seconds.
    pub check_interval_secs: u64,
    /// Local NVMe cache budget for downloaded cold objects.
    pub cache_max_bytes: u64,
    /// Per-request HTTP timeout for cloud object stores.
    pub timeout: Duration,
    /// Optional Layer 1 S3 server-side encryption algorithm (`AES256` or `aws:kms`).
    pub sse_algorithm: Option<S3SseAlgorithm>,
    /// Optional KMS key identifier: AWS KMS Key ARN/ID/alias on S3/R2/RustFS, or Cloud KMS
    /// CryptoKey resource name (`projects/.../locations/.../keyRings/.../cryptoKeys/...`) on GCS.
    pub kms_key_id: Option<String>,
    /// Optional GCS-specific Cloud KMS CryptoKey resource name (`NANO_COLD_TIER_GCS_KMS_KEY_NAME`).
    /// Valid ONLY for `provider == ColdTierProvider::Gcs` (fails closed on non-GCS providers).
    pub gcs_kms_key_name: Option<String>,
    /// Optional S3 Bucket Key toggle (`x-amz-server-side-encryption-bucket-key-enabled`) for `aws:kms`.
    pub bucket_key_enabled: Option<bool>,
    /// Optional per-tenant BYOK map (`tenant-id -> KMS Key ARN` on S3, `GCS CryptoKey name` on GCS,
    /// or `encryption scope name` on Azure Blob). Redacted to count-only in `Debug`.
    pub tenant_kms_keys: BTreeMap<String, String>,
    /// Optional Azure Blob Storage encryption scope (`x-ms-encryption-scope`).
    pub encryption_scope: Option<String>,
    /// Optional S3 / Cloudflare R2 SSE-C customer-provided 256-bit key (redacted in `Debug`).
    pub sse_c_key: Option<S3SseCustomerKey>,
    /// Allow read-only fallback for pre-upgrade unencrypted legacy objects when SSE-C is enabled.
    pub sse_c_allow_legacy_unencrypted_reads: bool,
}

impl Default for ColdTierConfig {
    fn default() -> Self {
        Self::disabled()
    }
}

impl std::fmt::Debug for ColdTierConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ColdTierConfig")
            .field("provider", &self.provider)
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("region", &self.region)
            .field("path_style", &self.path_style)
            .field("account_name", &self.account_name)
            .field("access_key_id", &self.access_key_id)
            .field(
                "secret_access_key",
                &self.secret_access_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("sas_token", &self.sas_token.as_ref().map(|_| "[REDACTED]"))
            .field("auth_token_url", &self.auth_token_url)
            .field("credentials_file", &self.credentials_file)
            .field("use_managed_identity", &self.use_managed_identity)
            .field("aws_role_arn", &self.aws_role_arn)
            .field("aws_web_identity_token_file", &self.aws_web_identity_token_file)
            .field("aws_role_session_name", &self.aws_role_session_name)
            .field(
                "aws_container_credentials_full_uri",
                &self
                    .aws_container_credentials_full_uri
                    .as_deref()
                    .map(redact_credential_url_for_debug),
            )
            .field(
                "aws_container_authorization_token_file",
                &self.aws_container_authorization_token_file,
            )
            .field(
                "aws_container_authorization_token",
                &self
                    .aws_container_authorization_token
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field("azure_tenant_id", &self.azure_tenant_id)
            .field("azure_client_id", &self.azure_client_id)
            .field("azure_federated_token_file", &self.azure_federated_token_file)
            .field("azure_authority_host", &self.azure_authority_host)
            .field("hot_days", &self.hot_days)
            .field("retention_days", &self.retention_days)
            .field("retention_days_explicit", &self.retention_days_explicit)
            .field("format", &self.format)
            .field("format_explicit", &self.format_explicit)
            .field("check_interval_secs", &self.check_interval_secs)
            .field("cache_max_bytes", &self.cache_max_bytes)
            .field("timeout", &self.timeout)
            .field("sse_algorithm", &self.sse_algorithm)
            .field("kms_key_id", &self.kms_key_id)
            .field("gcs_kms_key_name", &self.gcs_kms_key_name)
            .field("bucket_key_enabled", &self.bucket_key_enabled)
            .field("tenant_kms_keys_count", &self.tenant_kms_keys.len())
            .field("encryption_scope", &self.encryption_scope)
            .field("has_sse_c_key", &self.sse_c_key.is_some())
            .field(
                "sse_c_allow_legacy_unencrypted_reads",
                &self.sse_c_allow_legacy_unencrypted_reads,
            )
            .finish()
    }
}

fn parse_env_bool(raw: &str, key: &str) -> Result<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(StorageError::ObjectStore {
            backend: "ColdTierConfig",
            detail: format!("invalid boolean {key}={other:?} (expected true/false)"),
        }),
    }
}

/// Split `s3://bucket/prefix/path` into `(bucket, prefix)`.
fn parse_bucket_uri(rest: &str) -> (Option<String>, Option<String>) {
    let trimmed = rest.trim().trim_matches('/');
    if trimmed.is_empty() {
        return (None, None);
    }
    match trimmed.split_once('/') {
        Some((b, p)) => (
            Some(b.to_string()).filter(|s| !s.is_empty()),
            Some(p.trim_matches('/').to_string()).filter(|s| !s.is_empty()),
        ),
        None => (Some(trimmed.to_string()), None),
    }
}

fn validate_container_or_bucket_name(backend: &'static str, name: &str) -> Result<()> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(StorageError::ObjectStore {
            backend,
            detail: format!("invalid bucket/container name {name:?}"),
        });
    }
    Ok(())
}

/// Parsed components of a Google Cloud Storage URI (`gs://`, `gcs://`, or `https://storage.googleapis.com/...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedGcsUri {
    pub endpoint: Option<String>,
    pub bucket: String,
    pub prefix: Option<String>,
}

/// Parse `gs://<bucket>[/<prefix>]`, `gcs://<bucket>[/<prefix>]`, or
/// `https://storage.googleapis.com/<bucket>[/<prefix>]`.
pub fn parse_gcs_uri(raw: &str) -> Result<ParsedGcsUri> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("gs://")
        .or_else(|| trimmed.strip_prefix("GS://"))
        .or_else(|| trimmed.strip_prefix("gcs://"))
        .or_else(|| trimmed.strip_prefix("GCS://"))
    {
        let (bucket, prefix) = parse_bucket_uri(rest);
        let bucket = bucket.ok_or_else(|| StorageError::ObjectStore {
            backend: "GcsObjectStore",
            detail: format!("GCS URI {raw:?} missing bucket name"),
        })?;
        validate_container_or_bucket_name("GcsObjectStore", &bucket)?;
        return Ok(ParsedGcsUri {
            endpoint: None,
            bucket,
            prefix,
        });
    }
    let parsed = parse_endpoint(trimmed)?;
    if parsed.host_authority.eq_ignore_ascii_case("storage.googleapis.com") {
        let path_trimmed = parsed.base_path.trim_matches('/');
        let (bucket, prefix) = if let Some(after_json) = path_trimmed.strip_prefix("storage/v1/b/") {
            match after_json.split_once("/o") {
                Some((b, tail)) => (
                    Some(b.to_string()).filter(|s| !s.is_empty()),
                    Some(tail.trim_matches('/').to_string()).filter(|s| !s.is_empty()),
                ),
                None => parse_bucket_uri(after_json),
            }
        } else {
            parse_bucket_uri(path_trimmed)
        };
        let bucket = bucket.ok_or_else(|| StorageError::ObjectStore {
            backend: "GcsObjectStore",
            detail: format!("GCS URL {raw:?} missing bucket name"),
        })?;
        validate_container_or_bucket_name("GcsObjectStore", &bucket)?;
        return Ok(ParsedGcsUri {
            endpoint: Some(format!("{}://{}", parsed.scheme, parsed.host_authority)),
            bucket,
            prefix,
        });
    }
    Err(StorageError::ObjectStore {
        backend: "GcsObjectStore",
        detail: format!("unrecognized GCS URI {raw:?}"),
    })
}

/// Extract the Azure Storage account name from a `https://<account>.blob.core.*` or
/// `<account>.dfs.core.*` host/URL.
pub(crate) fn extract_azure_account_from_host_url(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    let (scheme, rest) = if let Some((s, r)) = trimmed.split_once("://") {
        (s.to_ascii_lowercase(), r)
    } else {
        ("https".to_string(), trimmed)
    };
    let authority = rest.split('/').next()?.split('?').next()?;
    let host_only = authority.split(':').next()?;
    let lower_host = host_only.to_ascii_lowercase();
    for marker in [".blob.core.", ".dfs.core."] {
        if let Some(idx) = lower_host.find(marker) {
            let acct = &host_only[..idx];
            if !acct.is_empty() && !acct.contains('.') {
                let blob_host = if marker == ".dfs.core." {
                    format!("{acct}.blob.core.{}", &host_only[idx + marker.len()..])
                } else {
                    authority.to_string()
                };
                let eff_scheme = if scheme == "http" { "http" } else { "https" };
                return Some((acct.to_string(), format!("{eff_scheme}://{blob_host}")));
            }
        }
    }
    None
}

/// Parsed components of an Azure Blob Storage URI (`az://`, `azblob://`, `abfs://`, `abfss://`,
/// or `https://<account>.blob.core.windows.net/<container>[/<prefix>][?<sas>]`).
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedAzureUri {
    pub account_name: Option<String>,
    pub container: String,
    pub prefix: Option<String>,
    pub endpoint: Option<String>,
    pub sas_token: Option<String>,
}

impl std::fmt::Debug for ParsedAzureUri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedAzureUri")
            .field("account_name", &self.account_name)
            .field("container", &self.container)
            .field("prefix", &self.prefix)
            .field("endpoint", &self.endpoint)
            .field("sas_token", &self.sas_token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Parse Azure Blob URIs in any standard form:
/// - `az://<container>[/<prefix>]`
/// - `az://<account>@<container>[/<prefix>]`
/// - `az://<account>.blob.core.windows.net/<container>[/<prefix>]`
/// - `azblob://...` (alias of `az://`)
/// - `abfs[s]://<container>@<account>.dfs.core.windows.net[/<prefix>]`
/// - `https://<account>.blob.core.windows.net/<container>[/<prefix>][?<sas_token>]`
pub fn parse_azure_uri(raw: &str) -> Result<ParsedAzureUri> {
    let trimmed = raw.trim();
    let (without_query, sas_token) = match trimmed.split_once('?') {
        Some((base, q)) => (
            base,
            Some(q.trim_start_matches('?').to_string()).filter(|s| !s.is_empty()),
        ),
        None => (trimmed, None),
    };

    if let Some(rest) = without_query
        .strip_prefix("abfss://")
        .or_else(|| without_query.strip_prefix("ABFSS://"))
        .or_else(|| without_query.strip_prefix("abfs://"))
        .or_else(|| without_query.strip_prefix("ABFS://"))
    {
        let (container, after_at) = rest.split_once('@').ok_or_else(|| StorageError::ObjectStore {
            backend: "AzureBlobObjectStore",
            detail: format!("invalid abfs(s) URI {without_query:?} (expected abfss://<container>@<account>.dfs.core.windows.net/<prefix>)"),
        })?;
        validate_container_or_bucket_name("AzureBlobObjectStore", container)?;
        let (host, prefix_opt) = match after_at.split_once('/') {
            Some((h, p)) => (
                h,
                Some(p.trim_matches('/').to_string()).filter(|s| !s.is_empty()),
            ),
            None => (after_at, None),
        };
        let (account, endpoint) = extract_azure_account_from_host_url(host).ok_or_else(|| {
            StorageError::ObjectStore {
                backend: "AzureBlobObjectStore",
                detail: format!("invalid Azure host in URI {without_query:?}"),
            }
        })?;
        return Ok(ParsedAzureUri {
            account_name: Some(account),
            container: container.to_string(),
            prefix: prefix_opt,
            endpoint: Some(endpoint),
            sas_token,
        });
    }

    if let Some(rest) = without_query
        .strip_prefix("az://")
        .or_else(|| without_query.strip_prefix("AZ://"))
        .or_else(|| without_query.strip_prefix("azblob://"))
        .or_else(|| without_query.strip_prefix("AZBLOB://"))
    {
        let clean = rest.trim_matches('/');
        if clean.is_empty() {
            return Err(StorageError::ObjectStore {
                backend: "AzureBlobObjectStore",
                detail: format!("Azure URI {without_query:?} missing container name"),
            });
        }
        let (first, tail) = match clean.split_once('/') {
            Some((f, t)) => (f, Some(t.trim_matches('/'))),
            None => (clean, None),
        };
        // Form 1: `az://<account>.blob.core.windows.net/<container>[/<prefix>]`
        if let Some((account, endpoint)) = extract_azure_account_from_host_url(first) {
            let tail_str = tail.filter(|s| !s.is_empty()).ok_or_else(|| {
                StorageError::ObjectStore {
                    backend: "AzureBlobObjectStore",
                    detail: format!("Azure URI {without_query:?} missing container segment after host"),
                }
            })?;
            let (container, prefix) = parse_bucket_uri(tail_str);
            let container = container.ok_or_else(|| StorageError::ObjectStore {
                backend: "AzureBlobObjectStore",
                detail: format!("Azure URI {without_query:?} missing container name"),
            })?;
            validate_container_or_bucket_name("AzureBlobObjectStore", &container)?;
            return Ok(ParsedAzureUri {
                account_name: Some(account),
                container,
                prefix,
                endpoint: Some(endpoint),
                sas_token,
            });
        }
        // Form 2: `az://<account>@<container>[/<prefix>]` or `az://<container>@<account>.blob.core.windows.net[/<prefix>]`
        if let Some((lhs, rhs)) = first.split_once('@') {
            if let Some((account, endpoint)) = extract_azure_account_from_host_url(rhs) {
                validate_container_or_bucket_name("AzureBlobObjectStore", lhs)?;
                return Ok(ParsedAzureUri {
                    account_name: Some(account),
                    container: lhs.to_string(),
                    prefix: tail.filter(|s| !s.is_empty()).map(str::to_string),
                    endpoint: Some(endpoint),
                    sas_token,
                });
            }
            validate_container_or_bucket_name("AzureBlobObjectStore", rhs)?;
            let endpoint = format!("https://{lhs}.blob.core.windows.net");
            return Ok(ParsedAzureUri {
                account_name: Some(lhs.to_string()),
                container: rhs.to_string(),
                prefix: tail.filter(|s| !s.is_empty()).map(str::to_string),
                endpoint: Some(endpoint),
                sas_token,
            });
        }
        // Form 3: `az://<container>[/<prefix>]`
        validate_container_or_bucket_name("AzureBlobObjectStore", first)?;
        return Ok(ParsedAzureUri {
            account_name: None,
            container: first.to_string(),
            prefix: tail.filter(|s| !s.is_empty()).map(str::to_string),
            endpoint: None,
            sas_token,
        });
    }

    // Form 4: `https://<account>.blob.core.windows.net/<container>[/<prefix>][?<sas>]`
    if let Some((account, endpoint)) = extract_azure_account_from_host_url(without_query) {
        let parsed = parse_endpoint(without_query)?;
        let (container, prefix) = parse_bucket_uri(&parsed.base_path);
        let container = container.ok_or_else(|| StorageError::ObjectStore {
            backend: "AzureBlobObjectStore",
            detail: format!("Azure Blob URL {without_query:?} missing container segment"),
        })?;
        validate_container_or_bucket_name("AzureBlobObjectStore", &container)?;
        return Ok(ParsedAzureUri {
            account_name: Some(account),
            container,
            prefix,
            endpoint: Some(endpoint),
            sas_token,
        });
    }

    Err(StorageError::ObjectStore {
        backend: "AzureBlobObjectStore",
        detail: format!("unrecognized Azure Blob URI {without_query:?}"),
    })
}

/// Parse key-value pairs from an `AZURE_STORAGE_CONNECTION_STRING`.
fn parse_azure_connection_string(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if !key.is_empty() && !val.is_empty() {
                map.insert(key, val);
            }
        }
    }
    map
}

impl ColdTierConfig {
    /// Disabled (100% NVMe-only) default configuration.
    pub fn disabled() -> Self {
        Self {
            provider: ColdTierProvider::None,
            endpoint: None,
            bucket: None,
            prefix: String::new(),
            region: "us-east-1".to_string(),
            path_style: true,
            access_key_id: None,
            secret_access_key: None,
            session_token: None,
            account_name: None,
            bearer_token: None,
            sas_token: None,
            auth_token_url: None,
            credentials_file: None,
            use_managed_identity: false,
            aws_role_arn: None,
            aws_web_identity_token_file: None,
            aws_role_session_name: None,
            aws_container_credentials_full_uri: None,
            aws_container_authorization_token_file: None,
            aws_container_authorization_token: None,
            azure_tenant_id: None,
            azure_client_id: None,
            azure_federated_token_file: None,
            azure_authority_host: None,
            hot_days: DEFAULT_COLD_TIER_HOT_DAYS,
            retention_days: 0,
            retention_days_explicit: false,
            format: ColdTierFormat::Seg,
            format_explicit: false,
            check_interval_secs: DEFAULT_COLD_TIER_CHECK_SECS,
            cache_max_bytes: DEFAULT_COLD_CACHE_MAX_BYTES,
            timeout: Duration::from_secs(30),
            sse_algorithm: None,
            kms_key_id: None,
            gcs_kms_key_name: None,
            bucket_key_enabled: None,
            tenant_kms_keys: BTreeMap::new(),
            encryption_scope: None,
            sse_c_key: None,
            sse_c_allow_legacy_unencrypted_reads: false,
        }
    }

    /// Local filesystem directory cold-tier configuration (ideal for air-gapped / NAS / tests).
    pub fn local(dir: impl AsRef<Path>, hot_days: u32, retention_days: u32) -> Self {
        Self {
            provider: ColdTierProvider::Local,
            endpoint: Some(dir.as_ref().to_string_lossy().into_owned()),
            region: "local".to_string(),
            hot_days,
            retention_days,
            retention_days_explicit: retention_days > 0,
            ..Self::disabled()
        }
    }

    /// Self-hosted **RustFS (latest)** cold-tier configuration (`path_style = true`).
    pub fn rustfs(
        endpoint: impl Into<String>,
        bucket: impl Into<String>,
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
    ) -> Self {
        Self {
            provider: ColdTierProvider::RustFs,
            endpoint: Some(endpoint.into()),
            bucket: Some(bucket.into()),
            region: "us-east-1".to_string(),
            path_style: true,
            access_key_id: Some(access_key_id.into()),
            secret_access_key: Some(secret_access_key.into()),
            ..Self::disabled()
        }
    }

    /// **Cloudflare R2** cold-tier configuration (`region = "auto"`, `path_style = true`).
    pub fn r2(
        endpoint: impl Into<String>,
        bucket: impl Into<String>,
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
    ) -> Self {
        Self {
            provider: ColdTierProvider::R2,
            endpoint: Some(endpoint.into()),
            bucket: Some(bucket.into()),
            region: "auto".to_string(),
            path_style: true,
            access_key_id: Some(access_key_id.into()),
            secret_access_key: Some(secret_access_key.into()),
            ..Self::disabled()
        }
    }

    /// **AWS S3** cold-tier configuration (`path_style = false` by default).
    pub fn aws_s3(
        region: impl Into<String>,
        bucket: impl Into<String>,
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
    ) -> Self {
        Self {
            provider: ColdTierProvider::S3,
            endpoint: None,
            bucket: Some(bucket.into()),
            region: region.into(),
            path_style: false,
            access_key_id: Some(access_key_id.into()),
            secret_access_key: Some(secret_access_key.into()),
            ..Self::disabled()
        }
    }

    /// **Google Cloud Storage (GCS)** cold-tier configuration via S3-interop HMAC keys
    /// (`https://storage.googleapis.com`, `path_style = true`, `region = "auto"`).
    pub fn gcs_hmac(
        bucket: impl Into<String>,
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
    ) -> Self {
        Self {
            provider: ColdTierProvider::Gcs,
            endpoint: None,
            bucket: Some(bucket.into()),
            region: "auto".to_string(),
            path_style: true,
            access_key_id: Some(access_key_id.into()),
            secret_access_key: Some(secret_access_key.into()),
            ..Self::disabled()
        }
    }

    /// **Google Cloud Storage (GCS)** native HTTP cold-tier configuration with OAuth2 Bearer token.
    pub fn gcs_bearer(bucket: impl Into<String>, bearer_token: impl Into<String>) -> Self {
        Self {
            provider: ColdTierProvider::Gcs,
            endpoint: None,
            bucket: Some(bucket.into()),
            region: "auto".to_string(),
            path_style: true,
            bearer_token: Some(bearer_token.into()),
            ..Self::disabled()
        }
    }

    /// **Google Cloud Storage (GCS)** native HTTP cold-tier configuration via GKE/GCE Workload Identity.
    pub fn gcs_workload_identity(bucket: impl Into<String>) -> Self {
        Self {
            provider: ColdTierProvider::Gcs,
            endpoint: None,
            bucket: Some(bucket.into()),
            region: "auto".to_string(),
            path_style: true,
            use_managed_identity: true,
            ..Self::disabled()
        }
    }

    /// **Azure Blob Storage** cold-tier configuration using SharedKey (`HMAC-SHA256`).
    pub fn azure_shared_key(
        account_name: impl Into<String>,
        container: impl Into<String>,
        account_key_base64: impl Into<String>,
    ) -> Self {
        Self {
            provider: ColdTierProvider::Azure,
            endpoint: None,
            bucket: Some(container.into()),
            account_name: Some(account_name.into()),
            region: "azure".to_string(),
            path_style: true,
            secret_access_key: Some(account_key_base64.into()),
            ..Self::disabled()
        }
    }

    /// **Azure Blob Storage** cold-tier configuration using a SAS token.
    pub fn azure_sas(
        account_name: impl Into<String>,
        container: impl Into<String>,
        sas_token: impl Into<String>,
    ) -> Self {
        Self {
            provider: ColdTierProvider::Azure,
            endpoint: None,
            bucket: Some(container.into()),
            account_name: Some(account_name.into()),
            region: "azure".to_string(),
            path_style: true,
            sas_token: Some(sas_token.into().trim_start_matches('?').to_string()),
            ..Self::disabled()
        }
    }

    /// **Azure Blob Storage** cold-tier configuration using Entra ID Bearer token.
    pub fn azure_bearer(
        account_name: impl Into<String>,
        container: impl Into<String>,
        bearer_token: impl Into<String>,
    ) -> Self {
        Self {
            provider: ColdTierProvider::Azure,
            endpoint: None,
            bucket: Some(container.into()),
            account_name: Some(account_name.into()),
            region: "azure".to_string(),
            path_style: true,
            bearer_token: Some(bearer_token.into()),
            ..Self::disabled()
        }
    }

    /// **Azure Blob Storage** cold-tier configuration using Azure IMDS Managed Identity.
    pub fn azure_managed_identity(
        account_name: impl Into<String>,
        container: impl Into<String>,
    ) -> Self {
        Self {
            provider: ColdTierProvider::Azure,
            endpoint: None,
            bucket: Some(container.into()),
            account_name: Some(account_name.into()),
            region: "azure".to_string(),
            path_style: true,
            use_managed_identity: true,
            ..Self::disabled()
        }
    }

    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = Some(endpoint.into());
        self
    }

    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into().trim_matches('/').to_string();
        self
    }

    pub fn with_account_name(mut self, account_name: impl Into<String>) -> Self {
        self.account_name = Some(account_name.into());
        self
    }

    pub fn with_bearer_token(mut self, bearer_token: impl Into<String>) -> Self {
        self.bearer_token = Some(bearer_token.into());
        self
    }

    pub fn with_sas_token(mut self, sas_token: impl Into<String>) -> Self {
        self.sas_token = Some(sas_token.into().trim_start_matches('?').to_string());
        self
    }

    pub fn with_auth_token_url(mut self, token_url: impl Into<String>) -> Self {
        self.auth_token_url = Some(token_url.into());
        self
    }

    pub fn with_credentials_file(mut self, path: impl Into<String>) -> Self {
        self.credentials_file = Some(path.into());
        self
    }

    pub fn with_use_managed_identity(mut self, enabled: bool) -> Self {
        self.use_managed_identity = enabled;
        self
    }

    pub fn with_hot_days(mut self, hot_days: u32) -> Self {
        self.hot_days = hot_days;
        self
    }

    pub fn with_retention_days(mut self, retention_days: u32) -> Self {
        self.retention_days = retention_days;
        self.retention_days_explicit = true;
        self
    }

    /// Return explicitly configured cold-tier retention days (`Some(0)` = keep forever,
    /// `Some(d)` = finite days, `None` = omitted / inherit hot retention; `P0-10`).
    #[inline]
    pub fn explicit_retention_days(&self) -> Option<u32> {
        if self.retention_days_explicit || self.retention_days > 0 {
            Some(self.retention_days)
        } else {
            None
        }
    }

    pub fn with_format(mut self, format: ColdTierFormat) -> Self {
        self.format = format;
        self.format_explicit = true;
        self
    }

    /// Resolve effective cold-tier write format, preserving [`ColdTierFormat::Parquet`] when
    /// `format` was NOT explicitly configured (`!self.format_explicit`) and existing active cold
    /// Parquet segments are present (N-1 upgrade safety & external data-lake continuity).
    ///
    /// Returns `(effective_format, preserved_legacy_parquet)`.
    #[inline]
    pub fn resolve_effective_format(
        &self,
        has_existing_cold_parquet: bool,
    ) -> (ColdTierFormat, bool) {
        if !self.format_explicit && self.format == ColdTierFormat::Seg && has_existing_cold_parquet
        {
            (ColdTierFormat::Parquet, true)
        } else {
            (self.format, false)
        }
    }

    pub fn with_check_interval_secs(mut self, secs: u64) -> Self {
        self.check_interval_secs = secs.max(1);
        self
    }

    pub fn with_path_style(mut self, path_style: bool) -> Self {
        self.path_style = path_style;
        self
    }

    pub fn with_sse_algorithm(mut self, algorithm: S3SseAlgorithm) -> Self {
        self.sse_algorithm = Some(algorithm);
        self
    }

    pub fn with_kms_key_id(mut self, kms_key_id: impl Into<String>) -> Self {
        self.kms_key_id = Some(kms_key_id.into());
        self
    }

    pub fn with_gcs_kms_key_name(mut self, gcs_kms_key_name: impl Into<String>) -> Self {
        self.gcs_kms_key_name = Some(gcs_kms_key_name.into());
        self
    }

    pub fn with_bucket_key_enabled(mut self, enabled: bool) -> Self {
        self.bucket_key_enabled = Some(enabled);
        self
    }

    pub fn with_tenant_kms_keys(mut self, tenant_kms_keys: BTreeMap<String, String>) -> Self {
        self.tenant_kms_keys = tenant_kms_keys;
        self
    }

    pub fn with_encryption_scope(mut self, scope: impl Into<String>) -> Self {
        self.encryption_scope = Some(scope.into());
        self
    }

    pub fn with_sse_c_key(mut self, sse_c_key: S3SseCustomerKey) -> Self {
        self.sse_c_key = Some(sse_c_key);
        self
    }

    pub fn with_sse_c_allow_legacy_unencrypted_reads(mut self, allow: bool) -> Self {
        self.sse_c_allow_legacy_unencrypted_reads = allow;
        self
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.provider.is_enabled()
    }

    /// Resolve `ColdTierConfig` from process environment variables (`NANO_COLD_TIER_*`).
    ///
    /// When `NANO_COLD_TIER_PROVIDER` (and `NANO_COLD_TIER_URI` / `NANO_COLD_TIER_ENDPOINT`) are
    /// unset, returns [`ColdTierConfig::disabled()`] with zero errors — preserving 100% NVMe-only
    /// self-hosted behavior by default!
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Deterministic lookup-driven config parser (ideal for unit tests without mutating env vars).
    pub fn from_lookup<F>(lookup: F) -> Result<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let get = |k: &str| -> Option<String> {
            lookup(k)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };

        let raw_provider = get("NANO_COLD_TIER_PROVIDER");
        let raw_uri = get("NANO_COLD_TIER_URI");
        let raw_endpoint = get("NANO_COLD_TIER_ENDPOINT");
        let mut bucket = get("NANO_COLD_TIER_BUCKET")
            .or_else(|| get("NANO_COLD_TIER_CONTAINER"))
            .or_else(|| get("AZURE_STORAGE_CONTAINER"));
        let mut prefix = get("NANO_COLD_TIER_PREFIX")
            .map(|p| p.trim_matches('/').to_string())
            .unwrap_or_default();
        let mut account_name = get("NANO_COLD_TIER_ACCOUNT")
            .or_else(|| get("NANO_COLD_TIER_ACCOUNT_NAME"))
            .or_else(|| get("AZURE_STORAGE_ACCOUNT"));
        let mut sas_from_uri: Option<String> = None;

        // Parse URI shorthands (`file:///path`, `s3://bucket/prefix`, `gs://bucket/prefix`,
        // `gcs://bucket/prefix`, `az://container/prefix`, `az://acct.blob.core.windows.net/c/p`,
        // `abfs[s]://...`, `https://*.blob.core.windows.net/...`, `https://storage.googleapis.com/...`,
        // `r2://bucket/prefix`, `rustfs://bucket/prefix`, or `http(s)://endpoint`).
        let mut inferred_provider: Option<ColdTierProvider> = None;
        let mut endpoint: Option<String> = raw_endpoint;
        if let Some(ref uri) = raw_uri {
            if let Some(rest) = uri.strip_prefix("file://") {
                inferred_provider = Some(ColdTierProvider::Local);
                if endpoint.is_none() {
                    endpoint = Some(rest.to_string());
                }
            } else if let Some(rest) = uri.strip_prefix("s3://") {
                inferred_provider = Some(ColdTierProvider::S3);
                let (b, p) = parse_bucket_uri(rest);
                if bucket.is_none() {
                    bucket = b;
                }
                if prefix.is_empty() {
                    if let Some(p) = p {
                        prefix = p;
                    }
                }
            } else if uri.starts_with("gs://")
                || uri.starts_with("GS://")
                || uri.starts_with("gcs://")
                || uri.starts_with("GCS://")
                || uri
                    .to_ascii_lowercase()
                    .starts_with("https://storage.googleapis.com/")
            {
                inferred_provider = Some(ColdTierProvider::Gcs);
                let parsed = parse_gcs_uri(uri)?;
                if endpoint.is_none() {
                    endpoint = parsed.endpoint;
                }
                if bucket.is_none() {
                    bucket = Some(parsed.bucket);
                }
                if prefix.is_empty() {
                    if let Some(p) = parsed.prefix {
                        prefix = p;
                    }
                }
            } else if uri.starts_with("az://")
                || uri.starts_with("AZ://")
                || uri.starts_with("azblob://")
                || uri.starts_with("AZBLOB://")
                || uri.starts_with("abfs://")
                || uri.starts_with("ABFS://")
                || uri.starts_with("abfss://")
                || uri.starts_with("ABFSS://")
                || extract_azure_account_from_host_url(uri).is_some()
            {
                inferred_provider = Some(ColdTierProvider::Azure);
                let parsed = parse_azure_uri(uri)?;
                if account_name.is_none() {
                    account_name = parsed.account_name;
                }
                if endpoint.is_none() {
                    endpoint = parsed.endpoint;
                }
                if bucket.is_none() {
                    bucket = Some(parsed.container);
                }
                if prefix.is_empty() {
                    if let Some(p) = parsed.prefix {
                        prefix = p;
                    }
                }
                if sas_from_uri.is_none() {
                    sas_from_uri = parsed.sas_token;
                }
            } else if let Some(rest) = uri.strip_prefix("r2://") {
                inferred_provider = Some(ColdTierProvider::R2);
                let (b, p) = parse_bucket_uri(rest);
                if bucket.is_none() {
                    bucket = b;
                }
                if prefix.is_empty() {
                    if let Some(p) = p {
                        prefix = p;
                    }
                }
            } else if let Some(rest) = uri.strip_prefix("rustfs://") {
                inferred_provider = Some(ColdTierProvider::RustFs);
                let (b, p) = parse_bucket_uri(rest);
                if bucket.is_none() {
                    bucket = b;
                }
                if prefix.is_empty() {
                    if let Some(p) = p {
                        prefix = p;
                    }
                }
            } else if uri.starts_with("http://") || uri.starts_with("https://") {
                if endpoint.is_none() {
                    endpoint = Some(uri.clone());
                }
            } else if endpoint.is_none() {
                // Plain filesystem path supplied in `NANO_COLD_TIER_URI`
                endpoint = Some(uri.clone());
            }
        }

        // Also infer Azure account name if `NANO_COLD_TIER_ENDPOINT` is `https://<acct>.blob.core.windows.net`.
        if let Some(ref ep) = endpoint {
            if let Some((acct, _)) = extract_azure_account_from_host_url(ep) {
                if account_name.is_none() {
                    account_name = Some(acct);
                }
                if inferred_provider.is_none() && raw_provider.is_none() {
                    inferred_provider = Some(ColdTierProvider::Azure);
                }
            }
        }

        let (format, format_explicit) = match get("NANO_COLD_TIER_FORMAT") {
            Some(ref raw) => (ColdTierFormat::parse(raw)?, true),
            None => (ColdTierFormat::Seg, false),
        };

        let provider = match raw_provider {
            Some(ref p) => ColdTierProvider::parse(p)?,
            None => inferred_provider.unwrap_or(ColdTierProvider::None),
        };

        if !provider.is_enabled() {
            return Ok(Self {
                format,
                format_explicit,
                ..Self::disabled()
            });
        }

        // Optional Azure connection string (`AccountName=...;AccountKey=...;BlobEndpoint=...;SharedAccessSignature=...`).
        let azure_conn = if provider == ColdTierProvider::Azure {
            get("NANO_COLD_TIER_CONNECTION_STRING")
                .or_else(|| get("AZURE_STORAGE_CONNECTION_STRING"))
                .map(|raw| parse_azure_connection_string(&raw))
                .unwrap_or_default()
        } else {
            HashMap::new()
        };
        if account_name.is_none() {
            account_name = azure_conn.get("accountname").cloned();
        }
        if endpoint.is_none() {
            endpoint = azure_conn.get("blobendpoint").cloned();
        }

        let default_region = match provider {
            ColdTierProvider::R2 | ColdTierProvider::Gcs => "auto",
            ColdTierProvider::Azure => "azure",
            ColdTierProvider::Local => "local",
            _ => "us-east-1",
        };
        let region = get("NANO_COLD_TIER_REGION")
            .or_else(|| {
                if provider == ColdTierProvider::S3 {
                    get("AWS_REGION").or_else(|| get("AWS_DEFAULT_REGION"))
                } else {
                    None
                }
            })
            .unwrap_or_else(|| default_region.to_string());

        let has_custom_endpoint = endpoint.is_some();
        let default_path_style = match provider {
            ColdTierProvider::RustFs
            | ColdTierProvider::R2
            | ColdTierProvider::Gcs
            | ColdTierProvider::Azure
            | ColdTierProvider::Local
            | ColdTierProvider::None => true,
            ColdTierProvider::S3 => has_custom_endpoint,
        };
        let path_style = match get("NANO_COLD_TIER_PATH_STYLE") {
            Some(ref raw) => parse_env_bool(raw, "NANO_COLD_TIER_PATH_STYLE")?,
            None => default_path_style,
        };

        let hot_days = match get("NANO_COLD_TIER_HOT_DAYS") {
            Some(ref raw) => raw.parse::<u32>().map_err(|_| StorageError::ObjectStore {
                backend: "ColdTierConfig",
                detail: format!("invalid NANO_COLD_TIER_HOT_DAYS={raw:?} (expected u32)"),
            })?,
            None => DEFAULT_COLD_TIER_HOT_DAYS,
        };
        let (retention_days, retention_days_explicit) = match get("NANO_COLD_TIER_RETENTION_DAYS") {
            Some(ref raw) => (
                raw.parse::<u32>().map_err(|_| StorageError::ObjectStore {
                    backend: "ColdTierConfig",
                    detail: format!("invalid NANO_COLD_TIER_RETENTION_DAYS={raw:?} (expected u32)"),
                })?,
                true,
            ),
            None => (0, false),
        };
        let check_interval_secs = match get("NANO_COLD_TIER_CHECK_SECS") {
            Some(ref raw) => raw.parse::<u64>().map_err(|_| StorageError::ObjectStore {
                backend: "ColdTierConfig",
                detail: format!("invalid NANO_COLD_TIER_CHECK_SECS={raw:?} (expected u64)"),
            })?,
            None => DEFAULT_COLD_TIER_CHECK_SECS,
        }
        .max(1);
        let cache_max_bytes = match get("NANO_COLD_TIER_CACHE_MAX_BYTES")
            .or_else(|| get("NANO_COLD_CACHE_MAX_BYTES"))
        {
            Some(ref raw) if !nano_budget::is_auto_or_empty(raw) => {
                let trimmed = raw.trim();
                if trimmed == "0" {
                    0
                } else {
                    nano_budget::parse_human_memory_bytes_u64(trimmed).ok_or_else(|| {
                        StorageError::ObjectStore {
                            backend: "ColdTierConfig",
                            detail: format!(
                                "invalid NANO_COLD_TIER_CACHE_MAX_BYTES={raw:?} (expected u64, human size, or `auto`)"
                            ),
                        }
                    })?
                }
            }
            _ => {
                let probe_path = get("NANO_COLD_TIER_CACHE_DIR")
                    .or_else(|| get("NANO_OCSF_CACHE_DIR"))
                    .or_else(|| get("NANO_OCSF_SCRATCH_DIR"))
                    .or_else(|| get("NANO_OCSF_DATA_DIR"))
                    .map(PathBuf::from);
                probe_path
                    .as_deref()
                    .and_then(nano_budget::disk_budget)
                    .map(|d| d.nvme_cache_cap_bytes())
                    .unwrap_or(DEFAULT_COLD_CACHE_MAX_BYTES)
            }
        };

        let (access_key_id, secret_access_key, session_token) = match provider {
            ColdTierProvider::Azure => (
                get("NANO_COLD_TIER_ACCESS_KEY_ID"),
                get("NANO_COLD_TIER_SECRET_ACCESS_KEY")
                    .or_else(|| get("AZURE_STORAGE_KEY"))
                    .or_else(|| get("AZURE_STORAGE_ACCESS_KEY"))
                    .or_else(|| azure_conn.get("accountkey").cloned()),
                None,
            ),
            ColdTierProvider::Gcs => (
                get("NANO_COLD_TIER_ACCESS_KEY_ID")
                    .or_else(|| get("GCS_HMAC_ACCESS_KEY_ID"))
                    .or_else(|| get("AWS_ACCESS_KEY_ID")),
                get("NANO_COLD_TIER_SECRET_ACCESS_KEY")
                    .or_else(|| get("GCS_HMAC_SECRET_ACCESS_KEY"))
                    .or_else(|| get("AWS_SECRET_ACCESS_KEY")),
                get("NANO_COLD_TIER_SESSION_TOKEN").or_else(|| get("AWS_SESSION_TOKEN")),
            ),
            _ => (
                get("NANO_COLD_TIER_ACCESS_KEY_ID").or_else(|| get("AWS_ACCESS_KEY_ID")),
                get("NANO_COLD_TIER_SECRET_ACCESS_KEY").or_else(|| get("AWS_SECRET_ACCESS_KEY")),
                get("NANO_COLD_TIER_SESSION_TOKEN").or_else(|| get("AWS_SESSION_TOKEN")),
            ),
        };
        if provider == ColdTierProvider::Azure && account_name.is_none() {
            account_name = access_key_id.clone();
        }

        let bearer_token = match provider {
            ColdTierProvider::Gcs => get("NANO_COLD_TIER_BEARER_TOKEN")
                .or_else(|| get("GCS_BEARER_TOKEN"))
                .or_else(|| get("GOOGLE_OAUTH_ACCESS_TOKEN"))
                .or_else(|| get("GCS_ACCESS_TOKEN")),
            ColdTierProvider::Azure => get("NANO_COLD_TIER_BEARER_TOKEN")
                .or_else(|| get("AZURE_STORAGE_BEARER_TOKEN"))
                .or_else(|| get("AZURE_ACCESS_TOKEN")),
            _ => get("NANO_COLD_TIER_BEARER_TOKEN"),
        };

        let sas_token = if provider == ColdTierProvider::Azure {
            get("NANO_COLD_TIER_SAS_TOKEN")
                .or_else(|| get("AZURE_STORAGE_SAS_TOKEN"))
                .or_else(|| azure_conn.get("sharedaccesssignature").cloned())
                .or(sas_from_uri)
                .map(|s| s.trim_start_matches('?').to_string())
                .filter(|s| !s.is_empty())
        } else {
            None
        };

        let auth_token_url =
            get("NANO_COLD_TIER_TOKEN_URL").or_else(|| get("NANO_COLD_TIER_METADATA_URL"));
        let credentials_file = if provider == ColdTierProvider::Gcs {
            get("NANO_COLD_TIER_CREDENTIALS_FILE")
                .or_else(|| get("GOOGLE_APPLICATION_CREDENTIALS"))
        } else {
            get("NANO_COLD_TIER_CREDENTIALS_FILE")
        };

        let use_managed_identity = match get("NANO_COLD_TIER_USE_MANAGED_IDENTITY")
            .or_else(|| get("NANO_COLD_TIER_WORKLOAD_IDENTITY"))
        {
            Some(ref raw) => parse_env_bool(raw, "NANO_COLD_TIER_USE_MANAGED_IDENTITY")?,
            None => false,
        };

        let (
            aws_role_arn,
            aws_web_identity_token_file,
            aws_role_session_name,
            aws_container_credentials_full_uri,
            aws_container_authorization_token_file,
            aws_container_authorization_token,
        ) = if provider == ColdTierProvider::S3 {
            let full_uri = get("AWS_CONTAINER_CREDENTIALS_FULL_URI").or_else(|| {
                get("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI").map(|rel| {
                    if rel.starts_with('/') {
                        format!("{DEFAULT_AWS_ECS_METADATA_BASE_URL}{rel}")
                    } else {
                        format!("{DEFAULT_AWS_ECS_METADATA_BASE_URL}/{rel}")
                    }
                })
            });
            (
                get("AWS_ROLE_ARN"),
                get("AWS_WEB_IDENTITY_TOKEN_FILE"),
                get("AWS_ROLE_SESSION_NAME"),
                full_uri,
                get("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"),
                match lookup("AWS_CONTAINER_AUTHORIZATION_TOKEN") {
                    None => None,
                    Some(raw) => {
                        if raw.bytes().any(|b| b.is_ascii_control())
                            || raw.chars().any(char::is_control)
                        {
                            return Err(StorageError::ObjectStore {
                                backend: "ColdTierConfig",
                                detail: "AWS_CONTAINER_AUTHORIZATION_TOKEN contains forbidden control characters".into(),
                            });
                        }
                        let trimmed = raw.trim();
                        if trimmed.is_empty() {
                            None
                        } else {
                            Some(validate_http_header_value(
                                "ColdTierConfig",
                                "AWS_CONTAINER_AUTHORIZATION_TOKEN",
                                trimmed,
                            )?)
                        }
                    }
                },
            )
        } else {
            (None, None, None, None, None, None)
        };

        let (azure_tenant_id, azure_client_id, azure_federated_token_file, azure_authority_host) =
            if provider == ColdTierProvider::Azure {
                (
                    get("AZURE_TENANT_ID"),
                    get("AZURE_CLIENT_ID"),
                    get("AZURE_FEDERATED_TOKEN_FILE"),
                    get("AZURE_AUTHORITY_HOST"),
                )
            } else {
                (None, None, None, None)
            };

        // Layer 1 Server-Side Encryption at Rest (strict header-injection check BEFORE trimming).
        let get_header_opt = |k: &str| -> Result<Option<String>> {
            match lookup(k) {
                None => Ok(None),
                Some(raw) => {
                    if raw.bytes().any(|b| b.is_ascii_control())
                        || raw.chars().any(|c| c.is_control())
                    {
                        return Err(StorageError::ObjectStore {
                            backend: "ColdTierConfig",
                            detail: format!(
                                "{k} contains forbidden CR/LF/NUL or ASCII control characters"
                            ),
                        });
                    }
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        Ok(None)
                    } else {
                        Ok(Some(validate_http_header_value(
                            "ColdTierConfig",
                            k,
                            trimmed,
                        )?))
                    }
                }
            }
        };
        let get_header_first = |keys: &[&str]| -> Result<Option<String>> {
            let mut first: Option<String> = None;
            for &k in keys {
                if let Some(v) = get_header_opt(k)? {
                    if first.is_none() {
                        first = Some(v);
                    }
                }
            }
            Ok(first)
        };

        let mut sse_algorithm = match get_header_first(&[
            "NANO_COLD_TIER_SSE",
            "NANO_OBJECT_STORE_SSE",
        ])? {
            Some(ref raw) => Some(S3SseAlgorithm::parse(raw)?),
            None => None,
        };
        let gcs_kms_key_name = get_header_first(&[
            "NANO_COLD_TIER_GCS_KMS_KEY_NAME",
            "NANO_OBJECT_STORE_GCS_KMS_KEY_NAME",
        ])?;
        let raw_kms_key_id = get_header_first(&[
            "NANO_COLD_TIER_KMS_KEY_ID",
            "NANO_OBJECT_STORE_KMS_KEY_ID",
        ])?;
        let kms_key_id = if provider == ColdTierProvider::Gcs {
            gcs_kms_key_name.clone().or(raw_kms_key_id)
        } else {
            raw_kms_key_id
        };
        let bucket_key_enabled = match get_header_first(&[
            "NANO_COLD_TIER_BUCKET_KEY_ENABLED",
            "NANO_OBJECT_STORE_BUCKET_KEY_ENABLED",
        ])? {
            Some(ref raw) => Some(parse_env_bool(
                raw,
                "NANO_COLD_TIER_BUCKET_KEY_ENABLED",
            )?),
            None => None,
        };
        let encryption_scope = get_header_first(&[
            "NANO_COLD_TIER_AZURE_ENCRYPTION_SCOPE",
            "NANO_COLD_TIER_ENCRYPTION_SCOPE",
            "NANO_OBJECT_STORE_AZURE_ENCRYPTION_SCOPE",
            "NANO_OBJECT_STORE_ENCRYPTION_SCOPE",
        ])?;
        let raw_tenant_kms = lookup("NANO_COLD_TIER_TENANT_KMS_KEYS")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                lookup("NANO_OBJECT_STORE_TENANT_KMS_KEYS").filter(|s| !s.trim().is_empty())
            });
        let tenant_kms_keys = match raw_tenant_kms {
            Some(ref raw) => parse_tenant_kms_keys_json(raw)?,
            None => BTreeMap::new(),
        };
        let raw_sse_c_key = lookup("NANO_COLD_TIER_SSE_C_KEY")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| lookup("NANO_OBJECT_STORE_SSE_C_KEY").filter(|s| !s.trim().is_empty()));
        let raw_sse_c_mode = get_header_first(&[
            "NANO_COLD_TIER_SSE_C_MODE",
            "NANO_OBJECT_STORE_SSE_C_MODE",
        ])?;
        let sse_c_allow_legacy_unencrypted_reads = match get_header_first(&[
            "NANO_COLD_TIER_SSE_C_ALLOW_LEGACY_UNENCRYPTED_READS",
            "NANO_OBJECT_STORE_SSE_C_ALLOW_LEGACY_UNENCRYPTED_READS",
        ])? {
            Some(ref raw) => parse_env_bool(
                raw,
                "NANO_COLD_TIER_SSE_C_ALLOW_LEGACY_UNENCRYPTED_READS",
            )?,
            None => false,
        };
        let sse_c_key = match (raw_sse_c_key, raw_sse_c_mode.as_deref()) {
            (Some(_), Some(mode)) if !matches!(mode.to_ascii_lowercase().as_str(), "key" | "explicit") => {
                return Err(StorageError::ObjectStore {
                    backend: "ColdTierConfig",
                    detail: format!(
                        "cannot combine explicit NANO_COLD_TIER_SSE_C_KEY with NANO_COLD_TIER_SSE_C_MODE={mode:?}"
                    ),
                });
            }
            (Some(ref raw_key), _) => Some(S3SseCustomerKey::parse_encoded(raw_key)?),
            (None, Some(mode)) => match mode.to_ascii_lowercase().as_str() {
                "off" | "none" | "disabled" => None,
                "enclave_hkdf" => {
                    let master_key = lookup("NANOSIEM_ENCRYPTION_KEY").ok_or_else(|| {
                        StorageError::ObjectStore {
                            backend: "ColdTierConfig",
                            detail: "NANO_COLD_TIER_SSE_C_MODE=enclave_hkdf requires NANOSIEM_ENCRYPTION_KEY"
                                .into(),
                        }
                    })?;
                    let enclave_id = lookup("NANO_ENCLAVE_ID").ok_or_else(|| {
                        StorageError::ObjectStore {
                            backend: "ColdTierConfig",
                            detail: "NANO_COLD_TIER_SSE_C_MODE=enclave_hkdf requires NANO_ENCLAVE_ID"
                                .into(),
                        }
                    })?;
                    Some(S3SseCustomerKey::derive_enclave_hkdf(&master_key, &enclave_id)?)
                }
                other => {
                    return Err(StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: format!(
                            "unsupported NANO_COLD_TIER_SSE_C_MODE {other:?} (expected enclave_hkdf or off)"
                        ),
                    });
                }
            },
            (None, None) => None,
        };
        if provider.is_s3_compat() && sse_algorithm.is_none() && kms_key_id.is_some() {
            sse_algorithm = Some(S3SseAlgorithm::AwsKms);
        }

        let cfg = Self {
            provider,
            endpoint,
            bucket,
            prefix,
            region,
            path_style,
            access_key_id,
            secret_access_key,
            session_token,
            account_name,
            bearer_token,
            sas_token,
            auth_token_url,
            credentials_file,
            use_managed_identity,
            aws_role_arn,
            aws_web_identity_token_file,
            aws_role_session_name,
            aws_container_credentials_full_uri,
            aws_container_authorization_token_file,
            aws_container_authorization_token,
            azure_tenant_id,
            azure_client_id,
            azure_federated_token_file,
            azure_authority_host,
            hot_days,
            retention_days,
            retention_days_explicit,
            format,
            format_explicit,
            check_interval_secs,
            cache_max_bytes,
            timeout: Duration::from_secs(30),
            sse_algorithm,
            kms_key_id,
            gcs_kms_key_name,
            bucket_key_enabled,
            tenant_kms_keys,
            encryption_scope,
            sse_c_key,
            sse_c_allow_legacy_unencrypted_reads,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Resolve effective endpoint URL (filling in standard AWS S3, GCS, or Azure Blob endpoints
    /// when omitted).
    pub fn effective_endpoint(&self) -> Option<String> {
        match self.provider {
            ColdTierProvider::None => None,
            ColdTierProvider::Local => self.endpoint.clone(),
            ColdTierProvider::S3 => self.endpoint.clone().or_else(|| {
                let r = self.region.trim();
                let suffix = if r.starts_with("cn-") {
                    "amazonaws.com.cn"
                } else {
                    "amazonaws.com"
                };
                Some(format!("https://s3.{r}.{suffix}"))
            }),
            ColdTierProvider::Gcs => self
                .endpoint
                .clone()
                .or_else(|| Some(DEFAULT_GCS_ENDPOINT.to_string())),
            ColdTierProvider::Azure => self.endpoint.clone().or_else(|| {
                self.account_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|acct| format!("https://{acct}.blob.core.windows.net"))
            }),
            ColdTierProvider::R2 | ColdTierProvider::RustFs => self.endpoint.clone(),
        }
    }

    /// Return `true` when GCS is configured with S3-interop HMAC credentials (as opposed to
    /// native Bearer / ADC / Workload Identity).
    pub fn is_gcs_hmac_mode(&self) -> bool {
        self.provider == ColdTierProvider::Gcs
            && self
                .access_key_id
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty())
            && self
                .secret_access_key
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty())
    }

    fn resolve_gcs_auth(&self) -> Result<GcsAuth> {
        if let Some(tok) = self
            .bearer_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok(GcsAuth::BearerToken(tok.to_string()));
        }
        if let Some(path) = self
            .credentials_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return GcsAuth::from_credentials_file(path);
        }
        if let Some(url) = self
            .auth_token_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let _ = parse_endpoint(url)?;
            return Ok(GcsAuth::WorkloadIdentity {
                token_url: url.to_string(),
            });
        }
        if self.use_managed_identity {
            return Ok(GcsAuth::WorkloadIdentity {
                token_url: DEFAULT_GCS_METADATA_TOKEN_URL.to_string(),
            });
        }
        Err(StorageError::ObjectStore {
            backend: "ColdTierConfig",
            detail: "provider `gcs` requires either S3-interop HMAC keys (NANO_COLD_TIER_ACCESS_KEY_ID + NANO_COLD_TIER_SECRET_ACCESS_KEY) OR native GCS auth (NANO_COLD_TIER_BEARER_TOKEN, NANO_COLD_TIER_CREDENTIALS_FILE / GOOGLE_APPLICATION_CREDENTIALS, or NANO_COLD_TIER_USE_MANAGED_IDENTITY=true)".into(),
        })
    }

    fn resolve_azure_auth(&self) -> Result<(String, AzureAuth)> {
        let account = self
            .account_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                self.endpoint
                    .as_deref()
                    .and_then(extract_azure_account_from_host_url)
                    .map(|(a, _)| a)
            })
            .or_else(|| {
                self.access_key_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .ok_or_else(|| StorageError::ObjectStore {
                backend: "ColdTierConfig",
                detail: "provider `azure` requires NANO_COLD_TIER_ACCOUNT (or AZURE_STORAGE_ACCOUNT / https://<account>.blob.core.windows.net endpoint)".into(),
            })?;

        if let Some(sas) = self
            .sas_token
            .as_deref()
            .map(|s| s.trim().trim_start_matches('?'))
            .filter(|s| !s.is_empty())
        {
            return Ok((account, AzureAuth::SasToken(sas.to_string())));
        }
        if let Some(tok) = self
            .bearer_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok((account, AzureAuth::BearerToken(tok.to_string())));
        }
        if let Some(key_b64) = self
            .secret_access_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let decoded = base64_decode(key_b64).map_err(|_| StorageError::ObjectStore {
                backend: "ColdTierConfig",
                detail: "invalid Azure SharedKey account key (expected valid Base64)".into(),
            })?;
            if decoded.is_empty() {
                return Err(StorageError::ObjectStore {
                    backend: "ColdTierConfig",
                    detail: "Azure SharedKey account key decoded to 0 bytes".into(),
                });
            }
            return Ok((
                account.clone(),
                AzureAuth::SharedKey {
                    account_name: account,
                    account_key_base64: key_b64.to_string(),
                },
            ));
        }
        if let Some(ref fed_file) = self
            .azure_federated_token_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let client_id = self
                .azure_client_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| StorageError::ObjectStore {
                    backend: "ColdTierConfig",
                    detail: "AZURE_FEDERATED_TOKEN_FILE requires AZURE_CLIENT_ID for AKS Workload Identity".into(),
                })?;
            let raw_tenant_id = self
                .azure_tenant_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| StorageError::ObjectStore {
                    backend: "ColdTierConfig",
                    detail: "AZURE_FEDERATED_TOKEN_FILE requires AZURE_TENANT_ID for AKS Workload Identity".into(),
                })?;
            let tenant_id = validate_azure_tenant_id("ColdTierConfig", raw_tenant_id)?;
            if fed_file.contains('\0') {
                return Err(StorageError::ObjectStore {
                    backend: "ColdTierConfig",
                    detail: "AZURE_FEDERATED_TOKEN_FILE contains NUL byte".into(),
                });
            }
            let _ = validate_http_header_value("ColdTierConfig", "AZURE_CLIENT_ID", client_id)?;
            let authority_host = self
                .azure_authority_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_AZURE_AUTHORITY_HOST)
                .trim_end_matches('/')
                .to_string();
            validate_azure_authority_host("ColdTierConfig", &authority_host)?;
            return Ok((
                account,
                AzureAuth::WorkloadIdentity {
                    tenant_id,
                    client_id: client_id.to_string(),
                    federated_token_file: (*fed_file).to_string(),
                    authority_host,
                },
            ));
        }
        if let Some(url) = self
            .auth_token_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let _ = parse_endpoint(url)?;
            return Ok((
                account,
                AzureAuth::ManagedIdentity {
                    token_url: url.to_string(),
                },
            ));
        }
        if self.use_managed_identity {
            let token_url = match self
                .azure_client_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(cid) => {
                    let _ = validate_http_header_value("ColdTierConfig", "AZURE_CLIENT_ID", cid)?;
                    format!(
                        "{DEFAULT_AZURE_IMDS_TOKEN_URL}&client_id={}",
                        sigv4_uri_encode(cid, true)
                    )
                }
                None => DEFAULT_AZURE_IMDS_TOKEN_URL.to_string(),
            };
            return Ok((account, AzureAuth::ManagedIdentity { token_url }));
        }
        Err(StorageError::ObjectStore {
            backend: "ColdTierConfig",
            detail: "provider `azure` requires SharedKey (AZURE_STORAGE_KEY / NANO_COLD_TIER_SECRET_ACCESS_KEY), SAS token (AZURE_STORAGE_SAS_TOKEN / NANO_COLD_TIER_SAS_TOKEN), Entra Bearer token (NANO_COLD_TIER_BEARER_TOKEN), AKS Workload Identity (AZURE_FEDERATED_TOKEN_FILE + AZURE_CLIENT_ID + AZURE_TENANT_ID), or VM Managed Identity (NANO_COLD_TIER_USE_MANAGED_IDENTITY=true)".into(),
        })
    }

    fn resolve_s3_credentials_provider(&self) -> Result<S3CredentialsProvider> {
        let has_static = self
            .access_key_id
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
            && self
                .secret_access_key
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
        if has_static {
            return Ok(S3CredentialsProvider::Static);
        }
        if self.provider != ColdTierProvider::S3 {
            return Err(StorageError::ObjectStore {
                backend: "ColdTierConfig",
                detail: format!(
                    "provider `{}` requires NANO_COLD_TIER_ACCESS_KEY_ID and NANO_COLD_TIER_SECRET_ACCESS_KEY (or AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY)",
                    self.provider
                ),
            });
        }
        // 1. EKS Pod Identity / ECS task metadata (`AWS_CONTAINER_CREDENTIALS_FULL_URI`).
        if let Some(uri) = self
            .aws_container_credentials_full_uri
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            validate_aws_container_credentials_url("ColdTierConfig", uri)?;
            if let Some(ref path) = self.aws_container_authorization_token_file {
                if path.contains('\0') {
                    return Err(StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE contains NUL byte".into(),
                    });
                }
            }
            let auth_token = match self
                .aws_container_authorization_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(tok) => Some(validate_http_header_value(
                    "ColdTierConfig",
                    "AWS_CONTAINER_AUTHORIZATION_TOKEN",
                    tok,
                )?),
                None => None,
            };
            return Ok(S3CredentialsProvider::ContainerCredentials {
                credentials_url: uri.to_string(),
                auth_token_file: self
                    .aws_container_authorization_token_file
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                auth_token,
            });
        }
        // 2. EKS IRSA (`AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN`).
        if let Some(token_file) = self
            .aws_web_identity_token_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let role_arn = self
                .aws_role_arn
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| StorageError::ObjectStore {
                    backend: "ColdTierConfig",
                    detail: "AWS_WEB_IDENTITY_TOKEN_FILE requires AWS_ROLE_ARN for EKS IRSA".into(),
                })?;
            if token_file.contains('\0') {
                return Err(StorageError::ObjectStore {
                    backend: "ColdTierConfig",
                    detail: "AWS_WEB_IDENTITY_TOKEN_FILE contains NUL byte".into(),
                });
            }
            let _ = validate_http_header_value("ColdTierConfig", "AWS_ROLE_ARN", role_arn)?;
            let sts_endpoint = match self
                .auth_token_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(override_url) => {
                    validate_sts_endpoint("ColdTierConfig", override_url)?;
                    override_url.to_string()
                }
                None => {
                    validate_aws_region_for_sts("ColdTierConfig", &self.region)?;
                    let r = self.region.trim();
                    let suffix = if r.starts_with("cn-") {
                        "amazonaws.com.cn"
                    } else {
                        "amazonaws.com"
                    };
                    format!("https://sts.{r}.{suffix}/")
                }
            };
            let role_session_name = sanitize_sts_session_name(
                self.aws_role_session_name
                    .as_deref()
                    .unwrap_or(DEFAULT_AWS_WEB_IDENTITY_SESSION_NAME),
            );
            return Ok(S3CredentialsProvider::WebIdentity {
                role_arn: role_arn.to_string(),
                token_file: token_file.to_string(),
                role_session_name,
                sts_endpoint,
            });
        }
        // 3. EC2 IMDSv2 (explicit opt-in via `NANO_COLD_TIER_USE_MANAGED_IDENTITY=true`).
        if self.use_managed_identity {
            let imds_base = self
                .auth_token_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_AWS_IMDS_BASE_URL)
                .trim_end_matches('/')
                .to_string();
            validate_imds_base_url("ColdTierConfig", &imds_base)?;
            return Ok(S3CredentialsProvider::ImdsV2 {
                imds_base_url: imds_base,
            });
        }
        Err(StorageError::ObjectStore {
            backend: "ColdTierConfig",
            detail: "provider `s3` requires static keys (NANO_COLD_TIER_ACCESS_KEY_ID + NANO_COLD_TIER_SECRET_ACCESS_KEY / AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY), EKS Pod Identity (AWS_CONTAINER_CREDENTIALS_FULL_URI), EKS IRSA (AWS_WEB_IDENTITY_TOKEN_FILE + AWS_ROLE_ARN), or EC2 IMDSv2 (NANO_COLD_TIER_USE_MANAGED_IDENTITY=true)".into(),
        })
    }

    /// Validate required fields for the selected provider.
    pub fn validate(&self) -> Result<()> {
        if !self.prefix.is_empty() {
            let _ = validate_prefix(self.prefix.trim_matches('/'))?;
        }
        match self.provider {
            ColdTierProvider::None => Ok(()),
            ColdTierProvider::Local => {
                let dir = self
                    .endpoint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: "local cold tier requires NANO_COLD_TIER_URI or NANO_COLD_TIER_ENDPOINT directory path".into(),
                    })?;
                if dir.contains('\0') {
                    return Err(StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: "local cold tier path contains NUL byte".into(),
                    });
                }
                if self.sse_algorithm.is_some()
                    || self.kms_key_id.is_some()
                    || self.gcs_kms_key_name.is_some()
                    || self.bucket_key_enabled.is_some()
                    || self.encryption_scope.is_some()
                    || self.sse_c_key.is_some()
                    || !self.tenant_kms_keys.is_empty()
                {
                    return Err(StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: "object-store SSE/KMS headers are not supported for provider `local`; encrypt the local filesystem with LUKS2/dm-crypt".into(),
                    });
                }
                Ok(())
            }
            ColdTierProvider::S3 | ColdTierProvider::R2 | ColdTierProvider::RustFs => {
                let ep = self.effective_endpoint().ok_or_else(|| StorageError::ObjectStore {
                    backend: "ColdTierConfig",
                    detail: format!(
                        "provider `{}` requires NANO_COLD_TIER_ENDPOINT or NANO_COLD_TIER_URI (e.g. http://127.0.0.1:9000 for RustFS or https://<account>.r2.cloudflarestorage.com for R2)",
                        self.provider
                    ),
                })?;
                let parsed_ep = parse_endpoint(&ep)?;
                let bucket = self
                    .bucket
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: format!(
                            "provider `{}` requires NANO_COLD_TIER_BUCKET",
                            self.provider
                        ),
                    })?;
                validate_container_or_bucket_name("ColdTierConfig", bucket)?;
                let _ = self.resolve_s3_credentials_provider()?;
                if self.gcs_kms_key_name.is_some() {
                    return Err(StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: "NANO_COLD_TIER_GCS_KMS_KEY_NAME is only supported for provider `gcs`".into(),
                    });
                }
                if self.encryption_scope.is_some() {
                    return Err(StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: "NANO_COLD_TIER_AZURE_ENCRYPTION_SCOPE is only supported for provider `azure`".into(),
                    });
                }
                if self.sse_c_key.is_some() {
                    validate_sse_c_transport("ColdTierConfig", &parsed_ep)?;
                    if self.sse_algorithm.is_some()
                        || self.kms_key_id.is_some()
                        || self.bucket_key_enabled.is_some()
                        || !self.tenant_kms_keys.is_empty()
                    {
                        return Err(StorageError::ObjectStore {
                            backend: "ColdTierConfig",
                            detail: "SSE-C cannot be combined with SSE-S3/SSE-KMS (NANO_COLD_TIER_SSE, KMS_KEY_ID, BUCKET_KEY_ENABLED, or TENANT_KMS_KEYS)".into(),
                        });
                    }
                }
                let _ = validate_s3_sse_settings(
                    "ColdTierConfig",
                    self.sse_algorithm,
                    self.kms_key_id.as_deref(),
                    self.bucket_key_enabled,
                    &self.tenant_kms_keys,
                )?;
                Ok(())
            }
            ColdTierProvider::Gcs => {
                let ep = self
                    .effective_endpoint()
                    .unwrap_or_else(|| DEFAULT_GCS_ENDPOINT.to_string());
                let _ = parse_endpoint(&ep)?;
                let bucket = self
                    .bucket
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: "provider `gcs` requires NANO_COLD_TIER_BUCKET (or gs://<bucket>/...)".into(),
                    })?;
                validate_container_or_bucket_name("ColdTierConfig", bucket)?;
                if !self.is_gcs_hmac_mode() {
                    let _ = self.resolve_gcs_auth()?;
                }
                if self.sse_c_key.is_some() {
                    return Err(StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: "SSE-C (NANO_COLD_TIER_SSE_C_KEY / NANO_COLD_TIER_SSE_C_MODE) is only supported for S3-compatible providers (s3, r2, rustfs)".into(),
                    });
                }
                if self.sse_algorithm.is_some() {
                    return Err(StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: "NANO_COLD_TIER_SSE is only supported for S3-compatible providers; for GCS CMEK set NANO_COLD_TIER_KMS_KEY_ID or NANO_COLD_TIER_GCS_KMS_KEY_NAME".into(),
                    });
                }
                if self.bucket_key_enabled.is_some() {
                    return Err(StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: "NANO_COLD_TIER_BUCKET_KEY_ENABLED is only supported for S3-compatible providers".into(),
                    });
                }
                if self.encryption_scope.is_some() {
                    return Err(StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: "NANO_COLD_TIER_AZURE_ENCRYPTION_SCOPE is only supported for provider `azure`".into(),
                    });
                }
                if let Some(ref kms) = self.gcs_kms_key_name {
                    let _ = validate_http_header_value("ColdTierConfig", "gcs_kms_key_name", kms)?;
                }
                if let Some(ref kms) = self.kms_key_id {
                    let _ = validate_http_header_value("ColdTierConfig", "kms_key_id", kms)?;
                }
                let _ = validate_and_normalize_tenant_kms_map(
                    "ColdTierConfig",
                    &self.tenant_kms_keys,
                )?;
                let effective_gcs_kms = self
                    .gcs_kms_key_name
                    .as_deref()
                    .or(self.kms_key_id.as_deref());
                if self.is_gcs_hmac_mode()
                    && (effective_gcs_kms.is_some() || !self.tenant_kms_keys.is_empty())
                {
                    return Err(StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: "GCS CMEK (kms_key_id / gcs_kms_key_name / tenant_kms_keys) is not supported with GCS S3-interop HMAC keys because storage.googleapis.com rejects mixing AWS SigV4 x-amz-* headers with x-goog-encryption-kms-key-name; use native GCS auth (Workload Identity, service-account JSON/ADC, or Bearer token) instead".into(),
                    });
                }
                if !self.tenant_kms_keys.is_empty() && effective_gcs_kms.is_none() {
                    return Err(StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: "NANO_COLD_TIER_TENANT_KMS_KEYS on provider `gcs` requires a default Cloud KMS key (NANO_COLD_TIER_GCS_KMS_KEY_NAME or NANO_COLD_TIER_KMS_KEY_ID) so shared and unmapped-tenant objects remain CMEK-encrypted".into(),
                    });
                }
                Ok(())
            }
            ColdTierProvider::Azure => {
                let container = self
                    .bucket
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: "provider `azure` requires NANO_COLD_TIER_BUCKET / NANO_COLD_TIER_CONTAINER (or az://<container>/...)".into(),
                    })?;
                validate_container_or_bucket_name("ColdTierConfig", container)?;
                let (account, _) = self.resolve_azure_auth()?;
                let ep = self
                    .endpoint
                    .clone()
                    .unwrap_or_else(|| format!("https://{account}.blob.core.windows.net"));
                let _ = parse_endpoint(&ep)?;
                if self.sse_c_key.is_some() {
                    return Err(StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: "SSE-C (NANO_COLD_TIER_SSE_C_KEY / NANO_COLD_TIER_SSE_C_MODE) is only supported for S3-compatible providers (s3, r2, rustfs)".into(),
                    });
                }
                if self.sse_algorithm.is_some() {
                    return Err(StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: "NANO_COLD_TIER_SSE is only supported for S3-compatible providers; for Azure Blob set NANO_COLD_TIER_AZURE_ENCRYPTION_SCOPE".into(),
                    });
                }
                if self.bucket_key_enabled.is_some() {
                    return Err(StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: "NANO_COLD_TIER_BUCKET_KEY_ENABLED is only supported for S3-compatible providers".into(),
                    });
                }
                if self.gcs_kms_key_name.is_some() {
                    return Err(StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: "NANO_COLD_TIER_GCS_KMS_KEY_NAME is only supported for provider `gcs`".into(),
                    });
                }
                if self.kms_key_id.is_some() {
                    return Err(StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: "NANO_COLD_TIER_KMS_KEY_ID is not supported for Azure Blob; use NANO_COLD_TIER_AZURE_ENCRYPTION_SCOPE (and NANO_COLD_TIER_TENANT_KMS_KEYS for per-tenant scopes)".into(),
                    });
                }
                if let Some(ref scope) = self.encryption_scope {
                    let _ =
                        validate_http_header_value("ColdTierConfig", "encryption_scope", scope)?;
                }
                let _ = validate_and_normalize_tenant_kms_map(
                    "ColdTierConfig",
                    &self.tenant_kms_keys,
                )?;
                if !self.tenant_kms_keys.is_empty() && self.encryption_scope.is_none() {
                    return Err(StorageError::ObjectStore {
                        backend: "ColdTierConfig",
                        detail: "NANO_COLD_TIER_TENANT_KMS_KEYS on provider `azure` requires a default encryption scope (NANO_COLD_TIER_AZURE_ENCRYPTION_SCOPE) so shared and unmapped-tenant objects remain encrypted under an explicit scope".into(),
                    });
                }
                Ok(())
            }
        }
    }

    /// Build a human-readable, credential-free canonical URI for a logical cold object key.
    pub fn object_uri(&self, logical_key: &str) -> String {
        let key_trimmed = logical_key.trim_start_matches('/');
        let pfx = self.prefix.trim_matches('/');
        let full = if pfx.is_empty() {
            key_trimmed.to_string()
        } else {
            format!("{pfx}/{key_trimmed}")
        };
        match self.provider {
            ColdTierProvider::None => key_trimmed.to_string(),
            ColdTierProvider::Local => {
                let root = self
                    .endpoint
                    .as_deref()
                    .unwrap_or("")
                    .trim_end_matches('/');
                format!("file://{root}/{full}")
            }
            ColdTierProvider::Azure => {
                let container = self.bucket.as_deref().unwrap_or("");
                if let Some(acct) = self
                    .account_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    format!("az://{acct}.blob.core.windows.net/{container}/{full}")
                } else {
                    format!("az://{container}/{full}")
                }
            }
            ColdTierProvider::S3
            | ColdTierProvider::Gcs
            | ColdTierProvider::R2
            | ColdTierProvider::RustFs => {
                let bucket = self.bucket.as_deref().unwrap_or("");
                format!("{}://{bucket}/{full}", self.provider.uri_scheme())
            }
        }
    }

    /// Construct the configured [`ObjectStore`] implementation (`Ok(None)` when disabled).
    pub fn build_object_store(&self) -> Result<Option<Arc<dyn ObjectStore>>> {
        if !self.is_enabled() {
            return Ok(None);
        }
        self.validate()?;
        match self.provider {
            ColdTierProvider::None => Ok(None),
            ColdTierProvider::Local => {
                let base = PathBuf::from(self.endpoint.as_deref().unwrap_or_default());
                let root = if self.prefix.trim_matches('/').is_empty() {
                    base
                } else {
                    base.join(self.prefix.trim_matches('/'))
                };
                let store = LocalFsObjectStore::new(root)?;
                Ok(Some(Arc::new(store)))
            }
            ColdTierProvider::S3 | ColdTierProvider::R2 | ColdTierProvider::RustFs => {
                let ep = self.effective_endpoint().unwrap_or_default();
                let creds_provider = self.resolve_s3_credentials_provider()?;
                let mut s3_cfg = S3Config::new(
                    ep,
                    self.bucket.clone().unwrap_or_default(),
                    self.region.clone(),
                    self.access_key_id.clone().unwrap_or_default(),
                    self.secret_access_key.clone().unwrap_or_default(),
                )
                .with_credentials_provider(creds_provider)
                .with_prefix(self.prefix.clone())
                .with_path_style(self.path_style)
                .with_timeout(self.timeout);
                if let Some(ref tok) = self.session_token {
                    s3_cfg = s3_cfg.with_session_token(tok.clone());
                }
                if let Some(alg) = self.sse_algorithm {
                    s3_cfg = s3_cfg.with_sse_algorithm(alg);
                }
                if let Some(ref kms) = self.kms_key_id {
                    s3_cfg = s3_cfg.with_kms_key_id(kms.clone());
                }
                if let Some(bk) = self.bucket_key_enabled {
                    s3_cfg = s3_cfg.with_bucket_key_enabled(bk);
                }
                if !self.tenant_kms_keys.is_empty() {
                    s3_cfg = s3_cfg.with_tenant_kms_keys(self.tenant_kms_keys.clone());
                }
                if let Some(ref sse_c_key) = self.sse_c_key {
                    s3_cfg = s3_cfg
                        .with_sse_c_key(sse_c_key.clone())
                        .with_sse_c_allow_legacy_unencrypted_reads(
                            self.sse_c_allow_legacy_unencrypted_reads,
                        );
                }
                if self.provider == ColdTierProvider::RustFs {
                    s3_cfg = s3_cfg.with_auto_create_bucket(true);
                }
                let store = S3CompatObjectStore::new(s3_cfg)?;
                Ok(Some(Arc::new(store)))
            }
            ColdTierProvider::Gcs => {
                let ep = self
                    .effective_endpoint()
                    .unwrap_or_else(|| DEFAULT_GCS_ENDPOINT.to_string());
                let bucket = self.bucket.clone().unwrap_or_default();
                if self.is_gcs_hmac_mode() {
                    let mut s3_cfg = S3Config::new(
                        ep,
                        bucket,
                        self.region.clone(),
                        self.access_key_id.clone().unwrap_or_default(),
                        self.secret_access_key.clone().unwrap_or_default(),
                    )
                    .with_prefix(self.prefix.clone())
                    .with_path_style(self.path_style)
                    .with_timeout(self.timeout);
                    s3_cfg.is_gcs_hmac_preset = true;
                    if let Some(ref tok) = self.session_token {
                        s3_cfg = s3_cfg.with_session_token(tok.clone());
                    }
                    let store = S3CompatObjectStore::new(s3_cfg)?;
                    Ok(Some(Arc::new(store)))
                } else {
                    let auth = self.resolve_gcs_auth()?;
                    let mut gcs_cfg = GcsConfig::new(bucket, auth)
                        .with_endpoint(ep)
                        .with_prefix(self.prefix.clone())
                        .with_timeout(self.timeout);
                    if let Some(kms) = self
                        .gcs_kms_key_name
                        .as_deref()
                        .or(self.kms_key_id.as_deref())
                    {
                        gcs_cfg = gcs_cfg.with_kms_key_name(kms.to_string());
                    }
                    if !self.tenant_kms_keys.is_empty() {
                        gcs_cfg = gcs_cfg.with_tenant_kms_keys(self.tenant_kms_keys.clone());
                    }
                    let store = GcsObjectStore::new(gcs_cfg)?;
                    Ok(Some(Arc::new(store)))
                }
            }
            ColdTierProvider::Azure => {
                let (account, auth) = self.resolve_azure_auth()?;
                let container = self.bucket.clone().unwrap_or_default();
                let ep = self
                    .endpoint
                    .clone()
                    .unwrap_or_else(|| format!("https://{account}.blob.core.windows.net"));
                let mut az_cfg = AzureBlobConfig::new(ep, account, container, auth)
                    .with_prefix(self.prefix.clone())
                    .with_timeout(self.timeout);
                if let Some(ref scope) = self.encryption_scope {
                    az_cfg = az_cfg.with_encryption_scope(scope.clone());
                }
                if !self.tenant_kms_keys.is_empty() {
                    az_cfg = az_cfg.with_tenant_encryption_scopes(self.tenant_kms_keys.clone());
                }
                let store = AzureBlobObjectStore::new(az_cfg)?;
                Ok(Some(Arc::new(store)))
            }
        }
    }

    /// Idempotently ensure the configured bucket exists when `provider == ColdTierProvider::RustFs`
    /// (Carbon-42/43 P0-4/P0-5: fresh self-hosted RustFS PVCs boot with zero buckets, causing every
    /// Multi-VM flush to fail with `404 NoSuchBucket`). No-op for external S3/R2/GCS/Azure/Local.
    pub fn ensure_rustfs_bucket(&self) -> Result<()> {
        if self.provider != ColdTierProvider::RustFs {
            return Ok(());
        }
        self.validate()?;
        let ep = self.effective_endpoint().unwrap_or_default();
        let mut s3_cfg = S3Config::new(
            ep,
            self.bucket.clone().unwrap_or_default(),
            self.region.clone(),
            self.access_key_id.clone().unwrap_or_default(),
            self.secret_access_key.clone().unwrap_or_default(),
        )
        .with_prefix(self.prefix.clone())
        .with_path_style(self.path_style)
        .with_timeout(self.timeout);
        if let Some(ref tok) = self.session_token {
            s3_cfg = s3_cfg.with_session_token(tok.clone());
        }
        let store = S3CompatObjectStore::new(s3_cfg)?;
        store.ensure_bucket()
    }

    /// Perform a read-only reachability probe against the configured cold store (ZERO writes!).
    pub fn probe(&self) -> ColdTierProbeResult {
        if !self.is_enabled() {
            return ColdTierProbeResult {
                enabled: false,
                reachable: true,
                provider: ColdTierProvider::None,
                latency_ms: 0,
                message: "Cold tier is unconfigured (100% local NVMe mode).".to_string(),
            };
        }
        let started = std::time::Instant::now();
        match self.build_object_store() {
            Ok(Some(store)) => match store.list_prefix("__nano_cold_probe__/") {
                Ok(_) => {
                    let latency_ms = started.elapsed().as_millis() as u64;
                    let target = match self.provider {
                        ColdTierProvider::Local => self.endpoint.as_deref().unwrap_or("local"),
                        _ => self.bucket.as_deref().unwrap_or("bucket"),
                    };
                    let op_name = match self.provider {
                        ColdTierProvider::Azure => "ListBlobs",
                        ColdTierProvider::Gcs if !self.is_gcs_hmac_mode() => "GCS list",
                        ColdTierProvider::Local => "directory list",
                        _ => "ListObjectsV2",
                    };
                    ColdTierProbeResult {
                        enabled: true,
                        reachable: true,
                        provider: self.provider,
                        latency_ms,
                        message: format!(
                            "{} cold tier ({target}) is reachable (read-only {op_name} probe succeeded).",
                            self.provider.display_name()
                        ),
                    }
                }
                Err(err) => ColdTierProbeResult {
                    enabled: true,
                    reachable: false,
                    provider: self.provider,
                    latency_ms: started.elapsed().as_millis() as u64,
                    message: format!(
                        "{} cold tier probe failed: {err}",
                        self.provider.display_name()
                    ),
                },
            },
            Ok(None) => ColdTierProbeResult {
                enabled: false,
                reachable: true,
                provider: ColdTierProvider::None,
                latency_ms: 0,
                message: "Cold tier is unconfigured (100% local NVMe mode).".to_string(),
            },
            Err(err) => ColdTierProbeResult {
                enabled: true,
                reachable: false,
                provider: self.provider,
                latency_ms: started.elapsed().as_millis() as u64,
                message: format!("Cold tier configuration invalid: {err}"),
            },
        }
    }
}

#[derive(Debug, Clone)]
struct ParsedEndpoint {
    scheme: String,
    host_authority: String,
    base_path: String,
}

fn parse_endpoint(raw: &str) -> Result<ParsedEndpoint> {
    let trimmed = raw.trim().trim_end_matches('/');
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| StorageError::ObjectStore {
            backend: "S3CompatObjectStore",
            detail: format!("endpoint {raw:?} missing scheme (expected http:// or https://)"),
        })?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower != "http" && scheme_lower != "https" {
        return Err(StorageError::ObjectStore {
            backend: "S3CompatObjectStore",
            detail: format!("unsupported endpoint scheme {scheme:?}"),
        });
    }
    let (authority_raw, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority_raw.is_empty() {
        return Err(StorageError::ObjectStore {
            backend: "S3CompatObjectStore",
            detail: format!("endpoint {raw:?} missing host"),
        });
    }
    // Strip redundant default ports per AWS SigV4 `host` canonicalization rules.
    let host_authority = if scheme_lower == "http" {
        authority_raw.strip_suffix(":80").unwrap_or(authority_raw)
    } else {
        authority_raw.strip_suffix(":443").unwrap_or(authority_raw)
    }
    .to_string();
    let base_path = path_part.trim_end_matches('/').to_string();
    Ok(ParsedEndpoint {
        scheme: scheme_lower,
        host_authority,
        base_path,
    })
}

fn parse_credential_url(
    backend: &'static str,
    raw: &str,
    label: &str,
    require_base_url: bool,
) -> Result<reqwest::Url> {
    if raw.bytes().any(|b| b.is_ascii_control()) || raw.chars().any(char::is_control) {
        return Err(StorageError::ObjectStore {
            backend,
            detail: format!("{label} contains forbidden control characters"),
        });
    }
    let url = reqwest::Url::parse(raw.trim()).map_err(|e| StorageError::ObjectStore {
        backend,
        detail: format!("invalid {label}: {e}"),
    })?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(StorageError::ObjectStore {
            backend,
            detail: format!("{label} has unsupported scheme {:?}", url.scheme()),
        });
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(StorageError::ObjectStore {
            backend,
            detail: format!("{label} must not contain userinfo credentials"),
        });
    }
    if url.fragment().is_some() {
        return Err(StorageError::ObjectStore {
            backend,
            detail: format!("{label} must not contain a URL fragment"),
        });
    }
    if url.host_str().is_none() {
        return Err(StorageError::ObjectStore {
            backend,
            detail: format!("{label} is missing a host"),
        });
    }
    if require_base_url {
        if url.query().is_some() {
            return Err(StorageError::ObjectStore {
                backend,
                detail: format!("{label} base URL must not contain a query string"),
            });
        }
        if url.path() != "/" {
            return Err(StorageError::ObjectStore {
                backend,
                detail: format!("{label} base URL must not contain a path component"),
            });
        }
    }
    Ok(url)
}

fn is_literal_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "[::1]")
}

fn is_link_local_or_loopback_cred_url(raw: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(raw.trim()) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    matches!(
        host,
        "169.254.170.23"
            | "169.254.170.2"
            | "169.254.169.254"
            | "[fd00:ec2::23]"
            | "[fd00:ec2::254]"
            | "127.0.0.1"
            | "[::1]"
    )
}

fn redact_credential_url_for_debug(raw: &str) -> String {
    match reqwest::Url::parse(raw.trim()) {
        Ok(url) => {
            let host = url.host_str().unwrap_or("unknown");
            match url.port() {
                Some(p) => format!("{}://{host}:{p}/[REDACTED]", url.scheme()),
                None => format!("{}://{host}/[REDACTED]", url.scheme()),
            }
        }
        Err(_) => "[REDACTED]".to_string(),
    }
}

fn sanitize_error_body_snippet(body: &[u8]) -> String {
    const MAX_BYTES: usize = 512;
    let slice = if body.len() > MAX_BYTES {
        &body[..MAX_BYTES]
    } else {
        body
    };
    let text = String::from_utf8_lossy(slice);
    let cleaned: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if body.len() > MAX_BYTES {
        format!("{}... [truncated {} bytes]", cleaned.trim(), body.len() - MAX_BYTES)
    } else {
        cleaned.trim().to_string()
    }
}

fn validate_aws_container_credentials_url(backend: &'static str, raw: &str) -> Result<()> {
    let url = parse_credential_url(backend, raw, "AWS_CONTAINER_CREDENTIALS_FULL_URI", false)?;
    if url.scheme() == "https" {
        return Ok(());
    }
    let host = url.host_str().unwrap_or("");
    if matches!(
        host,
        "169.254.170.23" | "169.254.170.2" | "[fd00:ec2::23]" | "127.0.0.1" | "[::1]"
    ) {
        return Ok(());
    }
    Err(StorageError::ObjectStore {
        backend,
        detail: format!(
            "AWS_CONTAINER_CREDENTIALS_FULL_URI host {host:?} must use https:// or an approved AWS container metadata/loopback IP"
        ),
    })
}

fn validate_sts_endpoint(backend: &'static str, raw: &str) -> Result<()> {
    let url = parse_credential_url(backend, raw, "AWS STS endpoint", false)?;
    let host = url.host_str().unwrap_or("");
    if url.scheme() == "https" || is_literal_loopback_host(host) {
        return Ok(());
    }
    Err(StorageError::ObjectStore {
        backend,
        detail: format!(
            "AWS STS endpoint {host:?} must use https:// (cleartext http:// is allowed only for literal loopback IP tests)"
        ),
    })
}

fn validate_imds_base_url(backend: &'static str, raw: &str) -> Result<()> {
    let url = parse_credential_url(backend, raw, "AWS IMDS base URL", true)?;
    if url.scheme() == "https" {
        return Ok(());
    }
    let host = url.host_str().unwrap_or("");
    if matches!(
        host,
        "169.254.169.254" | "[fd00:ec2::254]" | "127.0.0.1" | "[::1]"
    ) {
        return Ok(());
    }
    Err(StorageError::ObjectStore {
        backend,
        detail: format!(
            "AWS IMDS base URL host {host:?} must be 169.254.169.254, [fd00:ec2::254], literal loopback IP, or https://"
        ),
    })
}

fn validate_azure_authority_host(backend: &'static str, raw: &str) -> Result<()> {
    let url = parse_credential_url(backend, raw, "AZURE_AUTHORITY_HOST", true)?;
    let host = url.host_str().unwrap_or("");
    if url.scheme() == "https" || is_literal_loopback_host(host) {
        return Ok(());
    }
    Err(StorageError::ObjectStore {
        backend,
        detail: format!(
            "AZURE_AUTHORITY_HOST {host:?} must use https:// (cleartext http:// is allowed only for literal loopback IP tests)"
        ),
    })
}

fn validate_azure_tenant_id(backend: &'static str, raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed == "."
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(StorageError::ObjectStore {
            backend,
            detail: format!("invalid AZURE_TENANT_ID {trimmed:?}"),
        });
    }
    Ok(trimmed.to_string())
}

fn validate_aws_region_for_sts(backend: &'static str, region: &str) -> Result<()> {
    let trimmed = region.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(StorageError::ObjectStore {
            backend,
            detail: format!("invalid AWS region {trimmed:?} for STS regional endpoint"),
        });
    }
    Ok(())
}

fn sanitize_sts_session_name(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '=' | ',' | '.' | '@' | '_' | '-'))
        .take(64)
        .collect();
    if cleaned.len() >= 2 {
        cleaned
    } else {
        DEFAULT_AWS_WEB_IDENTITY_SESSION_NAME.to_string()
    }
}

fn read_bounded_token_file(backend: &'static str, path: &str, label: &str) -> Result<String> {
    if path.is_empty() || path.contains('\0') {
        return Err(StorageError::ObjectStore {
            backend,
            detail: format!("invalid {label} path"),
        });
    }
    let file = File::open(path).map_err(|e| StorageError::ObjectStore {
        backend,
        detail: format!("failed to open {label} {path:?}: {e}"),
    })?;
    let mut buf = Vec::new();
    file.take(MAX_CREDENTIAL_TOKEN_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| StorageError::ObjectStore {
            backend,
            detail: format!("failed to read {label} {path:?}: {e}"),
        })?;
    if (buf.len() as u64) > MAX_CREDENTIAL_TOKEN_FILE_BYTES {
        return Err(StorageError::ObjectStore {
            backend,
            detail: format!("{label} exceeds {MAX_CREDENTIAL_TOKEN_FILE_BYTES} byte safety cap"),
        });
    }
    let text = String::from_utf8(buf).map_err(|_| StorageError::ObjectStore {
        backend,
        detail: format!("{label} is not valid UTF-8"),
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(StorageError::ObjectStore {
            backend,
            detail: format!("{label} is empty"),
        });
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) || trimmed.chars().any(char::is_control) {
        return Err(StorageError::ObjectStore {
            backend,
            detail: format!("{label} contains forbidden control characters"),
        });
    }
    Ok(trimmed.to_string())
}

fn compute_aws_creds_ttl(expiration: Option<&str>) -> Duration {
    let Some(exp_str) = expiration.map(str::trim).filter(|s| !s.is_empty()) else {
        return Duration::from_secs(300);
    };
    let Ok(exp_dt) = chrono::DateTime::parse_from_rfc3339(exp_str) else {
        return Duration::from_secs(300);
    };
    let remaining_secs = (exp_dt.with_timezone(&chrono::Utc) - chrono::Utc::now()).num_seconds();
    if remaining_secs <= 10 {
        return Duration::from_secs(5);
    }
    let remaining = remaining_secs as u64;
    let buffered = remaining.saturating_sub(300).max(remaining / 2);
    Duration::from_secs(buffered.clamp(5, 21_600))
}

fn parse_aws_json_credentials(
    backend: &'static str,
    body: &[u8],
) -> Result<(String, String, Option<String>, Duration)> {
    let val: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| StorageError::ObjectStore {
            backend,
            detail: format!("invalid AWS credentials JSON response: {e}"),
        })?;
    let ak = val
        .get("AccessKeyId")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| StorageError::ObjectStore {
            backend,
            detail: "AWS credentials JSON missing AccessKeyId".into(),
        })?
        .to_string();
    let sk = val
        .get("SecretAccessKey")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| StorageError::ObjectStore {
            backend,
            detail: "AWS credentials JSON missing SecretAccessKey".into(),
        })?
        .to_string();
    let tok = val
        .get("Token")
        .or_else(|| val.get("SessionToken"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let ttl = compute_aws_creds_ttl(val.get("Expiration").and_then(|v| v.as_str()));
    Ok((ak, sk, tok, ttl))
}

fn parse_aws_sts_web_identity_xml(
    backend: &'static str,
    body: &[u8],
) -> Result<(String, String, Option<String>, Duration)> {
    let xml = std::str::from_utf8(body).map_err(|_| StorageError::ObjectStore {
        backend,
        detail: "AWS STS AssumeRoleWithWebIdentity response is not valid UTF-8".into(),
    })?;
    let creds_block = extract_xml_tag(xml, "Credentials").unwrap_or(xml);
    let ak = extract_xml_tag(creds_block, "AccessKeyId")
        .map(xml_unescape)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| StorageError::ObjectStore {
            backend,
            detail: "AWS STS response missing <AccessKeyId>".into(),
        })?;
    let sk = extract_xml_tag(creds_block, "SecretAccessKey")
        .map(xml_unescape)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| StorageError::ObjectStore {
            backend,
            detail: "AWS STS response missing <SecretAccessKey>".into(),
        })?;
    let tok = extract_xml_tag(creds_block, "SessionToken")
        .map(xml_unescape)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let exp = extract_xml_tag(creds_block, "Expiration").map(xml_unescape);
    let ttl = compute_aws_creds_ttl(exp.as_deref());
    Ok((ak, sk, tok, ttl))
}

fn is_s3_expired_token_response(is_head: bool, status: u16, body: &[u8]) -> bool {
    if status != 400 && status != 403 {
        return false;
    }
    if is_head {
        return true;
    }
    let text = String::from_utf8_lossy(body);
    text.contains("ExpiredToken")
        || text.contains("InvalidToken")
        || text.contains("TokenRefreshRequired")
        || text.contains("InvalidAccessKeyId")
        || text.contains("RequestExpired")
}

/// RFC 3986 percent-encoding required by AWS Signature Version 4.
/// When `encode_slash == false`, `/` characters are preserved (canonical URI path).
/// When `encode_slash == true`, `/` is encoded as `%2F` (query parameters & bucket segments).
pub(crate) fn sigv4_uri_encode(input: &str, encode_slash: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved || (!encode_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

fn collapse_header_whitespace(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    let mut prev_space = false;
    for ch in val.trim().chars() {
        if ch == ' ' || ch == '\t' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

/// Computed AWS Signature Version 4 signing outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SigV4Output {
    pub authorization: String,
    pub canonical_query: String,
    pub signed_headers: String,
    pub signature: String,
}

/// Pure-Rust AWS Signature Version 4 request signer (AWS4-HMAC-SHA256).
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_sigv4_request(
    method: &str,
    canonical_uri: &str,
    query_params: &[(&str, &str)],
    headers: &[(&str, &str)],
    payload_sha256_hex: &str,
    region: &str,
    service: &str,
    access_key: &str,
    secret_key: &str,
    amz_date: &str,
    date_stamp: &str,
) -> SigV4Output {
    // 1. Canonical query string (RFC 3986 encoded, sorted by (encoded_name, encoded_value)).
    let mut encoded_params: Vec<(String, String)> = query_params
        .iter()
        .map(|(k, v)| (sigv4_uri_encode(k, true), sigv4_uri_encode(v, true)))
        .collect();
    encoded_params.sort();
    let canonical_query = encoded_params
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    // 2. Canonical headers (lowercase names, trimmed/collapsed values, sorted).
    let mut header_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in headers {
        header_map
            .entry(name.to_ascii_lowercase())
            .or_default()
            .push(collapse_header_whitespace(value));
    }
    let mut canonical_headers = String::new();
    let mut signed_header_names = Vec::with_capacity(header_map.len());
    for (name, vals) in &header_map {
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(&vals.join(","));
        canonical_headers.push('\n');
        signed_header_names.push(name.as_str());
    }
    let signed_headers = signed_header_names.join(";");

    // 3. Canonical request + hash.
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256_hex}"
    );
    let canonical_request_hash = hex_encode(&sha256(canonical_request.as_bytes()));

    // 4. String to sign.
    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

    // 5. Signing key & signature.
    let k_secret = format!("AWS4{secret_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    SigV4Output {
        authorization,
        canonical_query,
        signed_headers,
        signature,
    }
}

#[derive(Clone)]
struct CachedAwsCredentials {
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
    expires_at: std::time::Instant,
}

/// Default consecutive transport/5xx outage failures before opening the cloud object-store
/// circuit breaker (WS3 P1-2).
pub const DEFAULT_OBJECT_STORE_CB_THRESHOLD: u32 = 5;
/// Default cooldown duration while the cloud object-store circuit breaker stays open before
/// admitting a single half-open health probe (WS3 P1-2).
pub const DEFAULT_OBJECT_STORE_CB_COOLDOWN_SECS: u64 = 10;
/// Default bounded connect timeout for cloud object-store HTTP clients.
const DEFAULT_OBJECT_STORE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct ObjectStoreBreakerState {
    consecutive_failures: u32,
    open_until: Option<std::time::Instant>,
    half_open_in_flight: bool,
}

/// Lightweight, thread-safe circuit breaker guarding remote cloud object-store HTTP clients
/// (`S3CompatObjectStore`, `GcsObjectStore`, `AzureBlobObjectStore`) so an S3/GCS/Azure outage
/// fails fast instead of pinning `REMOTE_OPEN_POOL` IO workers for 120s per segment (WS3 P1-2).
///
/// Only trips on transport failures and exhausted 5xx outage responses — never on 404/403/400.
#[derive(Debug)]
pub struct ObjectStoreCircuitBreaker {
    threshold: u32,
    cooldown: Duration,
    state: Mutex<ObjectStoreBreakerState>,
}

impl ObjectStoreCircuitBreaker {
    pub fn new(threshold: u32, cooldown: Duration) -> Self {
        Self {
            threshold: threshold.max(1),
            cooldown,
            state: Mutex::new(ObjectStoreBreakerState {
                consecutive_failures: 0,
                open_until: None,
                half_open_in_flight: false,
            }),
        }
    }

    pub fn from_env() -> Self {
        let threshold = std::env::var("NANO_OBJECT_STORE_CB_THRESHOLD")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .filter(|&v| v >= 1)
            .unwrap_or(DEFAULT_OBJECT_STORE_CB_THRESHOLD);
        let cooldown_secs = std::env::var("NANO_OBJECT_STORE_CB_COOLDOWN_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_OBJECT_STORE_CB_COOLDOWN_SECS);
        Self::new(threshold, Duration::from_secs(cooldown_secs))
    }

    /// Check whether a request may proceed; returns `Err(StorageError::ObjectStore)` immediately
    /// when the circuit is open and cooldown has not yet elapsed (or a half-open probe is active).
    pub fn allow_request(&self, backend: &'static str) -> Result<bool> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(until) = guard.open_until else {
            return Ok(false);
        };
        let now = std::time::Instant::now();
        if now < until {
            let remaining_ms = until.saturating_duration_since(now).as_millis();
            return Err(StorageError::ObjectStore {
                backend,
                detail: format!(
                    "object store circuit breaker open after {} consecutive outage failures (retry in {}ms)",
                    guard.consecutive_failures, remaining_ms
                ),
            });
        }
        if guard.half_open_in_flight {
            return Err(StorageError::ObjectStore {
                backend,
                detail: "object store circuit breaker half-open probe already in flight".to_string(),
            });
        }
        guard.half_open_in_flight = true;
        Ok(true)
    }

    /// Record a healthy response (any non-5xx HTTP status including 2xx/404/403).
    pub fn record_success(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.consecutive_failures = 0;
        guard.open_until = None;
        guard.half_open_in_flight = false;
    }

    /// Record an exhausted transport or 5xx outage failure.
    pub fn record_outage_failure(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let was_half_open = guard.half_open_in_flight;
        guard.half_open_in_flight = false;
        guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);
        if was_half_open || guard.consecutive_failures >= self.threshold {
            guard.open_until = Some(std::time::Instant::now() + self.cooldown);
        }
    }

    /// Release a half-open slot without tripping if the request aborted before reaching the server
    /// (e.g. local credential/config error).
    pub fn release_probe(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.half_open_in_flight = false;
    }

    pub fn is_open(&self) -> bool {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .open_until
            .is_some_and(|until| std::time::Instant::now() < until)
    }
}

/// Guard ensuring a half-open probe slot is always released if an error returns early.
struct BreakerProbeGuard<'a> {
    breaker: &'a ObjectStoreCircuitBreaker,
    armed: bool,
}

impl<'a> BreakerProbeGuard<'a> {
    fn new(breaker: &'a ObjectStoreCircuitBreaker, is_probe: bool) -> Self {
        Self {
            breaker,
            armed: is_probe,
        }
    }
    fn record_success(mut self) {
        self.armed = false;
        self.breaker.record_success();
    }
    fn record_outage_failure(mut self) {
        self.armed = false;
        self.breaker.record_outage_failure();
    }
}

impl Drop for BreakerProbeGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.breaker.release_probe();
        }
    }
}

fn operation_retry_deadline(
    per_attempt_timeout: Duration,
    timeout_override: Option<Duration>,
) -> std::time::Instant {
    let base = timeout_override.unwrap_or(per_attempt_timeout);
    // Bound total retry wall-clock duration so an outage cannot pin IO workers for 4 * 30s = 120s
    // (WS3 P1-2): allow at most `base.max(5s)` for normal requests (or `timeout_override` for
    // large uploads), while still allowing fast backoff retries when individual errors return quickly.
    let budget = base.max(Duration::from_secs(5));
    std::time::Instant::now() + budget
}

/// S3-compatible HTTP `ObjectStore` implementing pure-Rust AWS SigV4 over `reqwest` (`rustls-tls`).
/// Works identically with AWS S3 (static keys, EKS Pod Identity, EKS IRSA, EC2 IMDSv2),
/// Cloudflare R2, RustFS (latest), and GCS S3-interop.
pub struct S3CompatObjectStore {
    config: S3Config,
    endpoint: ParsedEndpoint,
    normalized_prefix: String,
    client: reqwest::Client,
    metadata_client: reqwest::Client,
    creds_cache: Mutex<Option<CachedAwsCredentials>>,
    refresh_lock: Mutex<()>,
    circuit_breaker: ObjectStoreCircuitBreaker,
}

impl std::fmt::Debug for S3CompatObjectStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3CompatObjectStore")
            .field("config", &self.config)
            .finish()
    }
}

impl S3CompatObjectStore {
    pub fn new(mut config: S3Config) -> Result<Self> {
        let bucket = config.bucket.trim();
        if bucket.is_empty()
            || bucket.contains("..")
            || !bucket
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(StorageError::ObjectStore {
                backend: "S3CompatObjectStore",
                detail: format!("invalid S3 bucket name {:?}", config.bucket),
            });
        }
        if config.region.trim().is_empty() {
            return Err(StorageError::ObjectStore {
                backend: "S3CompatObjectStore",
                detail: "region cannot be empty".into(),
            });
        }
        let endpoint = parse_endpoint(&config.endpoint)?;
        let normalized_prefix = config.prefix.trim_matches('/').to_string();
        if !normalized_prefix.is_empty() {
            let _ = validate_prefix(&normalized_prefix)?;
        }
        let host_only = endpoint
            .host_authority
            .split(':')
            .next()
            .unwrap_or(&endpoint.host_authority);
        let is_gcs_interop =
            config.is_gcs_hmac_preset || host_only.eq_ignore_ascii_case("storage.googleapis.com");
        if config.auto_create_bucket {
            let host_lc = host_only.to_ascii_lowercase();
            let is_managed_cloud_host = is_gcs_interop
                || host_lc == "amazonaws.com"
                || host_lc.ends_with(".amazonaws.com")
                || host_lc == "storage.googleapis.com"
                || host_lc.ends_with(".storage.googleapis.com")
                || host_lc == "r2.cloudflarestorage.com"
                || host_lc.ends_with(".r2.cloudflarestorage.com")
                || host_lc == "blob.core.windows.net"
                || host_lc.ends_with(".blob.core.windows.net");
            if is_managed_cloud_host {
                return Err(StorageError::ObjectStore {
                    backend: "S3CompatObjectStore",
                    detail: format!(
                        "auto_create_bucket is only permitted for self-hosted RustFS, not managed cloud endpoint host {host_only:?}"
                    ),
                });
            }
        }
        let has_any_sse = config.sse_algorithm.is_some()
            || config.kms_key_id.is_some()
            || config.bucket_key_enabled.is_some()
            || config.sse_c_key.is_some()
            || !config.tenant_kms_keys.is_empty();
        if is_gcs_interop && has_any_sse {
            return Err(StorageError::ObjectStore {
                backend: "S3CompatObjectStore",
                detail: "GCS CMEK / SSE headers are not supported with GCS S3-interop HMAC (storage.googleapis.com rejects mixing AWS SigV4 x-amz-* headers with x-goog-encryption-kms-key-name); use native GcsObjectStore (Workload Identity, service-account JSON/ADC, or Bearer token) instead".into(),
            });
        }
        if config.sse_c_key.is_some() {
            validate_sse_c_transport("S3CompatObjectStore", &endpoint)?;
            if config.sse_algorithm.is_some()
                || config.kms_key_id.is_some()
                || config.bucket_key_enabled.is_some()
                || !config.tenant_kms_keys.is_empty()
            {
                return Err(StorageError::ObjectStore {
                    backend: "S3CompatObjectStore",
                    detail: "SSE-C cannot be combined with SSE-S3/SSE-KMS headers".into(),
                });
            }
        }
        let (eff_alg, norm_kms, norm_tenants) = validate_s3_sse_settings(
            "S3CompatObjectStore",
            config.sse_algorithm,
            config.kms_key_id.as_deref(),
            config.bucket_key_enabled,
            &config.tenant_kms_keys,
        )?;
        config.sse_algorithm = eff_alg;
        config.kms_key_id = norm_kms;
        config.tenant_kms_keys = norm_tenants;

        match &config.credentials_provider {
            S3CredentialsProvider::Static => {}
            S3CredentialsProvider::ContainerCredentials {
                credentials_url,
                auth_token_file,
                auth_token,
            } => {
                validate_aws_container_credentials_url("S3CompatObjectStore", credentials_url)?;
                if let Some(ref p) = auth_token_file {
                    if p.trim().is_empty() || p.contains('\0') {
                        return Err(StorageError::ObjectStore {
                            backend: "S3CompatObjectStore",
                            detail: "invalid auth_token_file path".into(),
                        });
                    }
                }
                if let Some(ref tok) = auth_token {
                    let _ = validate_http_header_value(
                        "S3CompatObjectStore",
                        "AWS_CONTAINER_AUTHORIZATION_TOKEN",
                        tok,
                    )?;
                }
            }
            S3CredentialsProvider::WebIdentity {
                role_arn,
                token_file,
                sts_endpoint,
                ..
            } => {
                let _ = validate_http_header_value("S3CompatObjectStore", "role_arn", role_arn)?;
                if token_file.trim().is_empty() || token_file.contains('\0') {
                    return Err(StorageError::ObjectStore {
                        backend: "S3CompatObjectStore",
                        detail: "invalid web identity token_file path".into(),
                    });
                }
                validate_sts_endpoint("S3CompatObjectStore", sts_endpoint)?;
            }
            S3CredentialsProvider::ImdsV2 { imds_base_url } => {
                validate_imds_base_url("S3CompatObjectStore", imds_base_url)?;
            }
        }

        // Build `reqwest::Client` while entered into `S3_HTTP_RUNTIME` so hyper connection pools
        // stay bound to our dedicated runtime regardless of caller context. Disable automatic
        // redirects so SigV4 Authorization headers are never forwarded to another host.
        // Build a second `.no_proxy()` client for link-local metadata / EKS Pod Identity calls
        // so `HTTP_PROXY` can never intercept or leak node-local identity tokens.
        let _guard = s3_http_runtime().enter();
        let connect_timeout = config.timeout.min(DEFAULT_OBJECT_STORE_CONNECT_TIMEOUT);
        let client = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(config.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .tcp_nodelay(true)
            .tcp_keepalive(OBJECT_STORE_TCP_KEEPALIVE)
            .pool_max_idle_per_host(object_store_pool_max_idle_per_host(
                crate::sizing::effective_container_memory_mib(),
            ))
            .pool_idle_timeout(OBJECT_STORE_POOL_IDLE_TIMEOUT)
            .build()
            .map_err(|e| StorageError::ObjectStore {
                backend: "S3CompatObjectStore",
                detail: format!("failed to build HTTP client: {e}"),
            })?;
        let metadata_client = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(config.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .pool_max_idle_per_host(8)
            .build()
            .map_err(|e| StorageError::ObjectStore {
                backend: "S3CompatObjectStore",
                detail: format!("failed to build metadata HTTP client: {e}"),
            })?;

        Ok(Self {
            config,
            endpoint,
            normalized_prefix,
            client,
            metadata_client,
            creds_cache: Mutex::new(None),
            refresh_lock: Mutex::new(()),
            circuit_breaker: ObjectStoreCircuitBreaker::from_env(),
        })
    }

    fn resolve_credentials(&self) -> Result<(String, String, Option<String>)> {
        if matches!(self.config.credentials_provider, S3CredentialsProvider::Static) {
            return Ok((
                self.config.access_key.clone(),
                self.config.secret_key.clone(),
                self.config.session_token.clone(),
            ));
        }

        if let Ok(guard) = self.creds_cache.lock() {
            if let Some(ref cached) = *guard {
                if std::time::Instant::now() < cached.expires_at {
                    return Ok((
                        cached.access_key_id.clone(),
                        cached.secret_access_key.clone(),
                        cached.session_token.clone(),
                    ));
                }
            }
        }

        let _refresh_guard = self.refresh_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(guard) = self.creds_cache.lock() {
            if let Some(ref cached) = *guard {
                if std::time::Instant::now() < cached.expires_at {
                    return Ok((
                        cached.access_key_id.clone(),
                        cached.secret_access_key.clone(),
                        cached.session_token.clone(),
                    ));
                }
            }
        }

        let (ak, sk, tok, ttl) = match &self.config.credentials_provider {
            S3CredentialsProvider::Static => unreachable!("handled above"),
            S3CredentialsProvider::ContainerCredentials {
                credentials_url,
                auth_token_file,
                auth_token,
            } => {
                let auth_header = match auth_token_file.as_deref() {
                    Some(path) => Some(read_bounded_token_file(
                        "S3CompatObjectStore",
                        path,
                        "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
                    )?),
                    None => auth_token.clone(),
                };
                let auth_header_val = match auth_header {
                    Some(hdr) => Some(reqwest::header::HeaderValue::from_str(&hdr).map_err(
                        |_| StorageError::ObjectStore {
                            backend: "S3CompatObjectStore",
                            detail: "AWS container authorization token is not a valid HTTP header value".into(),
                        },
                    )?),
                    None => None,
                };
                let url = credentials_url.clone();
                let client = if is_link_local_or_loopback_cred_url(&url) {
                    self.metadata_client.clone()
                } else {
                    self.client.clone()
                };
                run_s3_async(async move {
                    let mut req = client.get(&url);
                    if let Some(hdr) = auth_header_val {
                        req = req.header("authorization", hdr);
                    }
                    let resp = req.send().await.map_err(|e| StorageError::ObjectStore {
                        backend: "S3CompatObjectStore",
                        detail: format!(
                            "AWS container credentials request failed: {}",
                            e.without_url()
                        ),
                    })?;
                    let status = resp.status().as_u16();
                    let body = resp.bytes().await.map_err(|e| StorageError::ObjectStore {
                        backend: "S3CompatObjectStore",
                        detail: format!(
                            "failed reading AWS container credentials response: {}",
                            e.without_url()
                        ),
                    })?;
                    if !(200..=299).contains(&status) {
                        return Err(StorageError::ObjectStore {
                            backend: "S3CompatObjectStore",
                            detail: format!(
                                "AWS container credentials endpoint returned HTTP {status}: {}",
                                sanitize_error_body_snippet(&body)
                            ),
                        });
                    }
                    parse_aws_json_credentials("S3CompatObjectStore", &body)
                })?
            }
            S3CredentialsProvider::WebIdentity {
                role_arn,
                token_file,
                role_session_name,
                sts_endpoint,
            } => {
                let web_identity_token = read_bounded_token_file(
                    "S3CompatObjectStore",
                    token_file,
                    "AWS_WEB_IDENTITY_TOKEN_FILE",
                )?;
                let form_body = build_query_string(&[
                    ("Action", "AssumeRoleWithWebIdentity"),
                    ("Version", "2011-06-15"),
                    ("RoleArn", role_arn.as_str()),
                    ("RoleSessionName", role_session_name.as_str()),
                    ("WebIdentityToken", web_identity_token.as_str()),
                ]);
                let url = sts_endpoint.clone();
                let client = self.client.clone();
                run_s3_async(async move {
                    let resp = client
                        .post(&url)
                        .header("content-type", "application/x-www-form-urlencoded")
                        .header("accept", "text/xml")
                        .body(form_body)
                        .send()
                        .await
                        .map_err(|e| StorageError::ObjectStore {
                            backend: "S3CompatObjectStore",
                            detail: format!(
                                "AWS STS AssumeRoleWithWebIdentity request failed: {}",
                                e.without_url()
                            ),
                        })?;
                    let status = resp.status().as_u16();
                    let body = resp.bytes().await.map_err(|e| StorageError::ObjectStore {
                        backend: "S3CompatObjectStore",
                        detail: format!(
                            "failed reading AWS STS response body: {}",
                            e.without_url()
                        ),
                    })?;
                    if !(200..=299).contains(&status) {
                        return Err(StorageError::ObjectStore {
                            backend: "S3CompatObjectStore",
                            detail: format!(
                                "AWS STS AssumeRoleWithWebIdentity returned HTTP {status}: {}",
                                sanitize_error_body_snippet(&body)
                            ),
                        });
                    }
                    parse_aws_sts_web_identity_xml("S3CompatObjectStore", &body)
                })?
            }
            S3CredentialsProvider::ImdsV2 { imds_base_url } => {
                let base = imds_base_url.trim_end_matches('/').to_string();
                let client = self.metadata_client.clone();
                run_s3_async(async move {
                    let token_resp = client
                        .put(format!("{base}/latest/api/token"))
                        .header("x-aws-ec2-metadata-token-ttl-seconds", "21600")
                        .send()
                        .await
                        .map_err(|e| StorageError::ObjectStore {
                            backend: "S3CompatObjectStore",
                            detail: format!("EC2 IMDSv2 token request failed: {}", e.without_url()),
                        })?;
                    let t_status = token_resp.status().as_u16();
                    let imds_tok = token_resp.text().await.map_err(|e| StorageError::ObjectStore {
                        backend: "S3CompatObjectStore",
                        detail: format!("failed reading EC2 IMDSv2 token: {}", e.without_url()),
                    })?;
                    if !(200..=299).contains(&t_status) || imds_tok.trim().is_empty() {
                        return Err(StorageError::ObjectStore {
                            backend: "S3CompatObjectStore",
                            detail: format!("EC2 IMDSv2 token endpoint returned HTTP {t_status}"),
                        });
                    }
                    let imds_tok_hdr = reqwest::header::HeaderValue::from_str(imds_tok.trim())
                        .map_err(|_| StorageError::ObjectStore {
                            backend: "S3CompatObjectStore",
                            detail: "EC2 IMDSv2 token is not a valid HTTP header value".into(),
                        })?;
                    let roles_resp = client
                        .get(format!("{base}/latest/meta-data/iam/security-credentials/"))
                        .header("x-aws-ec2-metadata-token", imds_tok_hdr.clone())
                        .send()
                        .await
                        .map_err(|e| StorageError::ObjectStore {
                            backend: "S3CompatObjectStore",
                            detail: format!(
                                "EC2 IMDSv2 IAM role list request failed: {}",
                                e.without_url()
                            ),
                        })?;
                    let r_status = roles_resp.status().as_u16();
                    let roles_body = roles_resp.text().await.map_err(|e| StorageError::ObjectStore {
                        backend: "S3CompatObjectStore",
                        detail: format!("failed reading EC2 IMDSv2 role list: {}", e.without_url()),
                    })?;
                    if !(200..=299).contains(&r_status) {
                        return Err(StorageError::ObjectStore {
                            backend: "S3CompatObjectStore",
                            detail: format!("EC2 IMDSv2 role list returned HTTP {r_status}"),
                        });
                    }
                    let role = roles_body
                        .lines()
                        .map(str::trim)
                        .find(|l| !l.is_empty())
                        .ok_or_else(|| StorageError::ObjectStore {
                            backend: "S3CompatObjectStore",
                            detail: "EC2 IMDSv2 returned no attached IAM instance role".into(),
                        })?;
                    let role_enc = sigv4_uri_encode(role, true);
                    let creds_resp = client
                        .get(format!(
                            "{base}/latest/meta-data/iam/security-credentials/{role_enc}"
                        ))
                        .header("x-aws-ec2-metadata-token", imds_tok_hdr)
                        .send()
                        .await
                        .map_err(|e| StorageError::ObjectStore {
                            backend: "S3CompatObjectStore",
                            detail: format!(
                                "EC2 IMDSv2 credentials request failed: {}",
                                e.without_url()
                            ),
                        })?;
                    let c_status = creds_resp.status().as_u16();
                    let creds_body = creds_resp.bytes().await.map_err(|e| StorageError::ObjectStore {
                        backend: "S3CompatObjectStore",
                        detail: format!(
                            "failed reading EC2 IMDSv2 credentials body: {}",
                            e.without_url()
                        ),
                    })?;
                    if !(200..=299).contains(&c_status) {
                        return Err(StorageError::ObjectStore {
                            backend: "S3CompatObjectStore",
                            detail: format!("EC2 IMDSv2 credentials returned HTTP {c_status}"),
                        });
                    }
                    parse_aws_json_credentials("S3CompatObjectStore", &creds_body)
                })?
            }
        };

        if let Ok(mut guard) = self.creds_cache.lock() {
            *guard = Some(CachedAwsCredentials {
                access_key_id: ak.clone(),
                secret_access_key: sk.clone(),
                session_token: tok.clone(),
                expires_at: std::time::Instant::now() + ttl,
            });
        }
        Ok((ak, sk, tok))
    }

    pub fn config(&self) -> &S3Config {
        &self.config
    }

    /// Resolve S3 / Cloudflare R2 SSE-C customer-key headers (required on PUT, CreateMultipartUpload,
    /// UploadPart, HEAD, and GET when `sse_c_key` is configured).
    fn resolve_sse_c_headers(&self) -> Vec<(&'static str, &str)> {
        match self.config.sse_c_key {
            Some(ref key) => key.headers().to_vec(),
            None => Vec::new(),
        }
    }

    /// Return `true` ONLY when a `GET` with SSE-C headers hit a pre-upgrade legacy object that was
    /// stored without SSE-C (never on `403 AccessDenied` wrong-key errors or on encrypted objects).
    fn should_retry_legacy_unencrypted_read(&self, status: u16, body: &[u8]) -> bool {
        if self.config.sse_c_key.is_none()
            || !self.config.sse_c_allow_legacy_unencrypted_reads
            || status != 400
        {
            return false;
        }
        let lower = String::from_utf8_lossy(body).to_ascii_lowercase();
        // Never fall back when the server reports the object IS encrypted and requires SSE params.
        if lower.contains("stored using a form of server side encryption") {
            return false;
        }
        // Cloudflare R2: "The encryption parameters are not applicable to this object."
        // AWS S3 / compatible stores: "was not encrypted" / "does not use" / "not sse-c".
        lower.contains("not applicable to this object")
            || lower.contains("was not encrypted")
            || lower.contains("does not use")
            || lower.contains("not sse-c")
    }

    /// Resolve Layer 1 Server-Side Encryption headers for an object write (`PUT`, `put_if_match`,
    /// or `CreateMultipartUpload`), including SSE-C or per-tenant BYOK KMS key lookup with
    /// fallback to default `kms_key_id` / `sse_algorithm`.
    fn resolve_sse_headers<'a>(&'a self, norm: &str) -> Vec<(&'static str, &'a str)> {
        if self.config.sse_c_key.is_some() {
            return self.resolve_sse_c_headers();
        }
        let mut out = Vec::new();
        let tenant_key = resolve_tenant_encryption_value(
            norm,
            &self.normalized_prefix,
            &self.config.tenant_kms_keys,
        );
        let effective_kms = tenant_key.or(self.config.kms_key_id.as_deref());
        let effective_alg = if effective_kms.is_some() {
            Some(S3SseAlgorithm::AwsKms)
        } else {
            self.config.sse_algorithm
        };

        match effective_alg {
            None => {}
            Some(S3SseAlgorithm::Aes256) => {
                out.push(("x-amz-server-side-encryption", "AES256"));
            }
            Some(S3SseAlgorithm::AwsKms) => {
                out.push(("x-amz-server-side-encryption", "aws:kms"));
                if let Some(kms) = effective_kms {
                    out.push(("x-amz-server-side-encryption-aws-kms-key-id", kms));
                }
                if let Some(bk) = self.config.bucket_key_enabled {
                    out.push((
                        "x-amz-server-side-encryption-bucket-key-enabled",
                        if bk { "true" } else { "false" },
                    ));
                }
            }
        }
        out
    }

    /// Idempotently create the configured bucket (`PUT /<bucket>`, treating `200..=299` and
    /// `409 BucketAlreadyOwnedByYou/BucketAlreadyExists` as success).
    pub fn ensure_bucket(&self) -> Result<()> {
        let (status, _headers, body) =
            self.execute_signed(reqwest::Method::PUT, None, &[], &[], Vec::new())?;
        match status {
            200..=299 | 409 => Ok(()),
            code => Err(StorageError::ObjectStore {
                backend: "S3CompatObjectStore",
                detail: format!(
                    "create bucket {:?} failed with HTTP {code}: {}",
                    self.config.bucket,
                    String::from_utf8_lossy(&body)
                ),
            }),
        }
    }

    fn should_auto_create_bucket(&self, status: u16, body: &[u8]) -> bool {
        if !self.config.auto_create_bucket || status != 404 {
            return false;
        }
        let xml = String::from_utf8_lossy(body);
        extract_xml_tag(&xml, "Code").is_some_and(|code| code.trim() == "NoSuchBucket")
    }

    fn execute_signed_with_auto_create_bucket(
        &self,
        method: reqwest::Method,
        object_full_key: Option<&str>,
        query_params: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
        body: &[u8],
        timeout_override: Option<Duration>,
        allow_auto_create: bool,
    ) -> Result<(u16, reqwest::header::HeaderMap, Vec<u8>)> {
        let resp = self.execute_signed_with_timeout(
            method.clone(),
            object_full_key,
            query_params,
            extra_headers,
            body.to_vec(),
            timeout_override,
        )?;
        if allow_auto_create && self.should_auto_create_bucket(resp.0, &resp.2) {
            self.ensure_bucket()?;
            return self.execute_signed_with_timeout(
                method,
                object_full_key,
                query_params,
                extra_headers,
                body.to_vec(),
                timeout_override,
            );
        }
        Ok(resp)
    }

    fn full_key(&self, logical_key: &str) -> String {
        if self.normalized_prefix.is_empty() {
            logical_key.to_string()
        } else if logical_key.is_empty() {
            format!("{}/", self.normalized_prefix)
        } else {
            format!("{}/{logical_key}", self.normalized_prefix)
        }
    }

    fn strip_prefix(&self, full_key: &str) -> Option<String> {
        if self.normalized_prefix.is_empty() {
            return Some(full_key.to_string());
        }
        let with_slash = format!("{}/", self.normalized_prefix);
        full_key.strip_prefix(&with_slash).map(|s| s.to_string())
    }

    /// Build `(host_header, canonical_uri, full_url)` for either an object operation (`Some(key)`)
    /// or a bucket-level listing (`None`), honoring `force_path_style`.
    pub(crate) fn build_request_target(
        &self,
        object_full_key: Option<&str>,
        canonical_query: &str,
    ) -> (String, String, String) {
        let (host_header, canonical_uri) = if self.config.force_path_style {
            let bucket_enc = sigv4_uri_encode(&self.config.bucket, true);
            let uri = match object_full_key {
                Some(k) => {
                    let key_enc = sigv4_uri_encode(k, false);
                    format!("{}/{bucket_enc}/{key_enc}", self.endpoint.base_path)
                }
                None => format!("{}/{bucket_enc}", self.endpoint.base_path),
            };
            (self.endpoint.host_authority.clone(), uri)
        } else {
            let host = format!("{}.{}", self.config.bucket, self.endpoint.host_authority);
            let uri = match object_full_key {
                Some(k) => {
                    let key_enc = sigv4_uri_encode(k, false);
                    format!("{}/{key_enc}", self.endpoint.base_path)
                }
                None => {
                    if self.endpoint.base_path.is_empty() {
                        "/".to_string()
                    } else {
                        format!("{}/", self.endpoint.base_path)
                    }
                }
            };
            (host, uri)
        };

        let url = if canonical_query.is_empty() {
            format!("{}://{host_header}{canonical_uri}", self.endpoint.scheme)
        } else {
            format!(
                "{}://{host_header}{canonical_uri}?{canonical_query}",
                self.endpoint.scheme
            )
        };
        (host_header, canonical_uri, url)
    }

    fn upload_timeout_for_len(&self, payload_len: usize) -> Option<Duration> {
        if payload_len >= LARGE_UPLOAD_TIMEOUT_THRESHOLD_BYTES {
            Some(self.config.timeout.max(LARGE_UPLOAD_MIN_TIMEOUT))
        } else {
            None
        }
    }

    fn execute_signed(
        &self,
        method: reqwest::Method,
        object_full_key: Option<&str>,
        query_params: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Result<(u16, reqwest::header::HeaderMap, Vec<u8>)> {
        let timeout_override = self.upload_timeout_for_len(body.len());
        self.execute_signed_with_timeout(
            method,
            object_full_key,
            query_params,
            extra_headers,
            body,
            timeout_override,
        )
    }

    fn execute_signed_with_timeout(
        &self,
        method: reqwest::Method,
        object_full_key: Option<&str>,
        query_params: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
        body: Vec<u8>,
        timeout_override: Option<Duration>,
    ) -> Result<(u16, reqwest::header::HeaderMap, Vec<u8>)> {
        let payload_hash = if body.is_empty() {
            EMPTY_SHA256_HEX.to_string()
        } else {
            hex_encode(&sha256(&body))
        };
        let (host_header, canonical_uri, _) = self.build_request_target(object_full_key, "");
        let max_attempts = self.config.max_attempts.max(1);
        let retry_seed = object_full_key.unwrap_or(&self.config.bucket);

        let is_probe = self.circuit_breaker.allow_request("S3CompatObjectStore")?;
        let cb_guard = BreakerProbeGuard::new(&self.circuit_breaker, is_probe);
        let op_deadline = operation_retry_deadline(self.config.timeout, timeout_override);

        let is_dynamic_creds =
            !matches!(self.config.credentials_provider, S3CredentialsProvider::Static);
        let mut auth_refreshed = false;
        let mut attempt = 0usize;

        while attempt < max_attempts {
            let (access_key, secret_key, session_token_opt) = self.resolve_credentials()?;
            // Re-sign on every attempt with a fresh SigV4 UTC timestamp so backoff never triggers RequestTimeTooSkewed.
            let now = chrono::Utc::now();
            let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
            let date_stamp = now.format("%Y%m%d").to_string();

            let mut sign_headers: Vec<(&str, &str)> = Vec::with_capacity(extra_headers.len() + 4);
            sign_headers.push(("host", host_header.as_str()));
            sign_headers.push(("x-amz-content-sha256", payload_hash.as_str()));
            sign_headers.push(("x-amz-date", amz_date.as_str()));
            if let Some(ref tok) = session_token_opt {
                sign_headers.push(("x-amz-security-token", tok.as_str()));
            }
            for &(k, v) in extra_headers {
                sign_headers.push((k, v));
            }

            let sig = sign_sigv4_request(
                method.as_str(),
                &canonical_uri,
                query_params,
                &sign_headers,
                &payload_hash,
                &self.config.region,
                "s3",
                &access_key,
                &secret_key,
                &amz_date,
                &date_stamp,
            );

            let (_, _, full_url) = self.build_request_target(object_full_key, &sig.canonical_query);
            let client = self.client.clone();
            let method_cl = method.clone();
            let payload_hash_cl = payload_hash.clone();
            let failed_ak = access_key;
            let failed_tok = session_token_opt.clone();
            let session_token = session_token_opt;
            let extra_owned: Vec<(String, String)> = extra_headers
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            let attempt_body = body.clone();

            let send_res = run_s3_async(async move {
                let mut req = client
                    .request(method_cl, &full_url)
                    .header("x-amz-content-sha256", payload_hash_cl)
                    .header("x-amz-date", amz_date)
                    .header("authorization", sig.authorization);
                if let Some(t) = timeout_override {
                    req = req.timeout(t);
                }
                if let Some(tok) = session_token {
                    req = req.header("x-amz-security-token", tok);
                }
                for (k, v) in extra_owned {
                    req = req.header(k, v);
                }
                if !attempt_body.is_empty() {
                    req = req.body(attempt_body);
                }
                let resp = match req.send().await {
                    Ok(r) => r,
                    Err(e) => {
                        let retryable = is_retryable_reqwest_error(&e);
                        return Err((
                            retryable,
                            StorageError::ObjectStore {
                                backend: "S3CompatObjectStore",
                                detail: format!("HTTP request failed: {}", e.without_url()),
                            },
                        ));
                    }
                };
                let status = resp.status().as_u16();
                let headers = resp.headers().clone();
                let bytes = match resp.bytes().await {
                    Ok(b) => b.to_vec(),
                    Err(e) => {
                        let retryable = is_retryable_reqwest_error(&e);
                        return Err((
                            retryable,
                            StorageError::ObjectStore {
                                backend: "S3CompatObjectStore",
                                detail: format!(
                                    "failed reading HTTP response body: {}",
                                    e.without_url()
                                ),
                            },
                        ));
                    }
                };
                Ok((status, headers, bytes))
            });

            match send_res {
                Ok((status, headers, resp_body)) => {
                    if is_dynamic_creds
                        && is_s3_expired_token_response(
                            method == reqwest::Method::HEAD,
                            status,
                            &resp_body,
                        )
                    {
                        if let Ok(mut guard) = self.creds_cache.lock() {
                            if guard.as_ref().is_some_and(|c| {
                                c.access_key_id == failed_ak && c.session_token == failed_tok
                            }) {
                                *guard = None;
                            }
                        }
                        if !auth_refreshed {
                            auth_refreshed = true;
                            tracing::warn!(
                                backend = "S3CompatObjectStore",
                                method = %method,
                                target = retry_seed,
                                status,
                                "refreshing expired AWS dynamic credentials and retrying once"
                            );
                            continue;
                        }
                    }
                    if attempt + 1 < max_attempts
                        && is_retryable_http_status(status)
                        && std::time::Instant::now() < op_deadline
                    {
                        let ra = parse_retry_after_secs(&headers);
                        let delay = compute_retry_backoff(
                            attempt,
                            self.config.retry_base_delay,
                            retry_seed,
                            ra,
                        );
                        let remaining = op_deadline.saturating_duration_since(std::time::Instant::now());
                        if !remaining.is_zero() {
                            let sleep_for = delay.min(remaining);
                            tracing::warn!(
                                backend = "S3CompatObjectStore",
                                method = %method,
                                target = retry_seed,
                                status,
                                attempt = attempt + 1,
                                max_attempts,
                                delay_ms = sleep_for.as_millis() as u64,
                                "retrying transient S3 HTTP error"
                            );
                            sleep_retry_backoff(sleep_for);
                            attempt += 1;
                            continue;
                        }
                    }
                    if status >= 500 {
                        cb_guard.record_outage_failure();
                    } else {
                        cb_guard.record_success();
                    }
                    return Ok((status, headers, resp_body));
                }
                Err((retryable, err)) => {
                    if attempt + 1 < max_attempts
                        && retryable
                        && std::time::Instant::now() < op_deadline
                    {
                        let delay = compute_retry_backoff(
                            attempt,
                            self.config.retry_base_delay,
                            retry_seed,
                            None,
                        );
                        let remaining = op_deadline.saturating_duration_since(std::time::Instant::now());
                        if !remaining.is_zero() {
                            let sleep_for = delay.min(remaining);
                            tracing::warn!(
                                backend = "S3CompatObjectStore",
                                method = %method,
                                target = retry_seed,
                                attempt = attempt + 1,
                                max_attempts,
                                delay_ms = sleep_for.as_millis() as u64,
                                error = %err,
                                "retrying transient S3 transport error"
                            );
                            sleep_retry_backoff(sleep_for);
                            attempt += 1;
                            continue;
                        }
                    }
                    cb_guard.record_outage_failure();
                    return Err(err);
                }
            }
        }
        unreachable!("max_attempts >= 1 guarantees loop returns")
    }

    fn execute_signed_get_to_path(
        &self,
        object_full_key: &str,
        extra_headers: &[(&str, &str)],
        dest: &Path,
    ) -> Result<(u16, reqwest::header::HeaderMap, StreamDownloadOutcome)> {
        let payload_hash = EMPTY_SHA256_HEX.to_string();
        let (host_header, canonical_uri, _) = self.build_request_target(Some(object_full_key), "");
        let max_attempts = self.config.max_attempts.max(1);
        let retry_seed = object_full_key;
        let timeout_override = Some(self.config.timeout.max(LARGE_UPLOAD_MIN_TIMEOUT));

        let is_probe = self.circuit_breaker.allow_request("S3CompatObjectStore")?;
        let cb_guard = BreakerProbeGuard::new(&self.circuit_breaker, is_probe);
        let op_deadline = operation_retry_deadline(self.config.timeout, timeout_override);

        let is_dynamic_creds =
            !matches!(self.config.credentials_provider, S3CredentialsProvider::Static);
        let mut auth_refreshed = false;
        let mut attempt = 0usize;

        while attempt < max_attempts {
            let (access_key, secret_key, session_token_opt) = self.resolve_credentials()?;
            let now = chrono::Utc::now();
            let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
            let date_stamp = now.format("%Y%m%d").to_string();

            let mut sign_headers: Vec<(&str, &str)> = Vec::with_capacity(extra_headers.len() + 4);
            sign_headers.push(("host", host_header.as_str()));
            sign_headers.push(("x-amz-content-sha256", payload_hash.as_str()));
            sign_headers.push(("x-amz-date", amz_date.as_str()));
            if let Some(ref tok) = session_token_opt {
                sign_headers.push(("x-amz-security-token", tok.as_str()));
            }
            for &(k, v) in extra_headers {
                sign_headers.push((k, v));
            }

            let sig = sign_sigv4_request(
                reqwest::Method::GET.as_str(),
                &canonical_uri,
                &[],
                &sign_headers,
                &payload_hash,
                &self.config.region,
                "s3",
                &access_key,
                &secret_key,
                &amz_date,
                &date_stamp,
            );

            let (_, _, full_url) =
                self.build_request_target(Some(object_full_key), &sig.canonical_query);
            let client = self.client.clone();
            let payload_hash_cl = payload_hash.clone();
            let failed_ak = access_key;
            let failed_tok = session_token_opt.clone();
            let session_token = session_token_opt;
            let extra_owned: Vec<(String, String)> = extra_headers
                .iter()
                .map(|&(k, v)| (k.to_string(), v.to_string()))
                .collect();
            let dest_owned = dest.to_path_buf();

            let send_res = run_s3_async(async move {
                let mut req = client
                    .request(reqwest::Method::GET, &full_url)
                    .header("x-amz-content-sha256", payload_hash_cl)
                    .header("x-amz-date", amz_date)
                    .header("authorization", sig.authorization);
                if let Some(t) = timeout_override {
                    req = req.timeout(t);
                }
                if let Some(tok) = session_token {
                    req = req.header("x-amz-security-token", tok);
                }
                for (k, v) in extra_owned {
                    req = req.header(k, v);
                }
                let resp = match req.send().await {
                    Ok(r) => r,
                    Err(e) => {
                        let retryable = is_retryable_reqwest_error(&e);
                        return Err((
                            retryable,
                            StorageError::ObjectStore {
                                backend: "S3CompatObjectStore",
                                detail: format!("HTTP request failed: {}", e.without_url()),
                            },
                        ));
                    }
                };
                stream_reqwest_response_to_path(resp, &dest_owned, "S3CompatObjectStore", "").await
            });

            match send_res {
                Ok((status, headers, outcome)) => {
                    let err_body_slice: &[u8] = match &outcome {
                        StreamDownloadOutcome::ErrorBody(b) => b.as_slice(),
                        StreamDownloadOutcome::Downloaded { .. } => &[],
                    };
                    if is_dynamic_creds && is_s3_expired_token_response(false, status, err_body_slice)
                    {
                        if let Ok(mut guard) = self.creds_cache.lock() {
                            if guard.as_ref().is_some_and(|c| {
                                c.access_key_id == failed_ak && c.session_token == failed_tok
                            }) {
                                *guard = None;
                            }
                        }
                        if !auth_refreshed {
                            auth_refreshed = true;
                            tracing::warn!(
                                backend = "S3CompatObjectStore",
                                method = "GET",
                                target = retry_seed,
                                status,
                                "refreshing expired AWS dynamic credentials and retrying streaming GET once"
                            );
                            continue;
                        }
                    }
                    if attempt + 1 < max_attempts
                        && is_retryable_http_status(status)
                        && std::time::Instant::now() < op_deadline
                    {
                        let ra = parse_retry_after_secs(&headers);
                        let delay = compute_retry_backoff(
                            attempt,
                            self.config.retry_base_delay,
                            retry_seed,
                            ra,
                        );
                        let remaining =
                            op_deadline.saturating_duration_since(std::time::Instant::now());
                        if !remaining.is_zero() {
                            let sleep_for = delay.min(remaining);
                            tracing::warn!(
                                backend = "S3CompatObjectStore",
                                method = "GET",
                                target = retry_seed,
                                status,
                                attempt = attempt + 1,
                                max_attempts,
                                delay_ms = sleep_for.as_millis() as u64,
                                "retrying transient S3 streaming GET error"
                            );
                            sleep_retry_backoff(sleep_for);
                            attempt += 1;
                            continue;
                        }
                    }
                    if status >= 500 {
                        cb_guard.record_outage_failure();
                    } else {
                        cb_guard.record_success();
                    }
                    return Ok((status, headers, outcome));
                }
                Err((retryable, err)) => {
                    if attempt + 1 < max_attempts
                        && retryable
                        && std::time::Instant::now() < op_deadline
                    {
                        let delay = compute_retry_backoff(
                            attempt,
                            self.config.retry_base_delay,
                            retry_seed,
                            None,
                        );
                        let remaining =
                            op_deadline.saturating_duration_since(std::time::Instant::now());
                        if !remaining.is_zero() {
                            let sleep_for = delay.min(remaining);
                            tracing::warn!(
                                backend = "S3CompatObjectStore",
                                method = "GET",
                                target = retry_seed,
                                attempt = attempt + 1,
                                max_attempts,
                                delay_ms = sleep_for.as_millis() as u64,
                                error = %err,
                                "retrying transient S3 streaming GET transport error"
                            );
                            sleep_retry_backoff(sleep_for);
                            attempt += 1;
                            continue;
                        }
                    }
                    cb_guard.record_outage_failure();
                    return Err(err);
                }
            }
        }
        unreachable!("max_attempts >= 1 guarantees loop returns")
    }

    fn abort_multipart_upload(&self, full_key: &str, upload_id: &str) {
        match self.execute_signed(
            reqwest::Method::DELETE,
            Some(full_key),
            &[("uploadId", upload_id)],
            &[],
            Vec::new(),
        ) {
            Ok((status, _, body)) if !(200..=299).contains(&status) && status != 404 => {
                tracing::warn!(
                    key = %full_key,
                    upload_id = %upload_id,
                    status,
                    body = %String::from_utf8_lossy(&body),
                    "AbortMultipartUpload returned non-success status"
                );
            }
            Err(err) => {
                tracing::warn!(
                    key = %full_key,
                    upload_id = %upload_id,
                    error = %err,
                    "AbortMultipartUpload failed"
                );
            }
            Ok(_) => {}
        }
    }

    fn put_multipart(&self, norm: &str, full: &str, data: &[u8]) -> Result<ObjectMeta> {
        let upload_timeout = Some(self.config.timeout.max(LARGE_UPLOAD_MIN_TIMEOUT));

        // 1. CreateMultipartUpload (`POST /<key>?uploads=`)
        // Per AWS S3 API specification, SSE-S3/SSE-KMS headers MUST be sent & signed ONLY on
        // `CreateMultipartUpload` (NOT on `UploadPart` or `CompleteMultipartUpload`).
        let mut init_headers: Vec<(&str, &str)> = vec![("content-type", "application/octet-stream")];
        init_headers.extend(self.resolve_sse_headers(norm));
        let (init_status, _init_headers, init_body) = self.execute_signed_with_auto_create_bucket(
            reqwest::Method::POST,
            Some(full),
            &[("uploads", "")],
            &init_headers,
            &[],
            upload_timeout,
            true,
        )?;
        if !(200..=299).contains(&init_status) {
            return Err(StorageError::ObjectStore {
                backend: "S3CompatObjectStore",
                detail: format!(
                    "CreateMultipartUpload {norm} failed with HTTP {init_status}: {}",
                    String::from_utf8_lossy(&init_body)
                ),
            });
        }
        let init_xml = String::from_utf8_lossy(&init_body);
        let upload_id = extract_xml_tag(&init_xml, "UploadId")
            .map(|s| xml_unescape(s.trim()))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| StorageError::ObjectStore {
                backend: "S3CompatObjectStore",
                detail: format!("CreateMultipartUpload {norm} response missing <UploadId>"),
            })?;

        // 2. UploadPart (`PUT /<key>?partNumber=N&uploadId=ID`), respecting S3's 10,000-part limit.
        let min_part_for_limit = data.len().div_ceil(10_000).max(1);
        let part_size = self.config.multipart_part_size_bytes.max(min_part_for_limit);
        let mut completed_parts: Vec<(usize, String)> = Vec::new();

        for (idx, chunk) in data.chunks(part_size).enumerate() {
            let part_number = idx + 1;
            let pn_str = part_number.to_string();
            // Per AWS S3 & Cloudflare R2 SSE-C specification, UploadPart MUST carry SSE-C headers
            // (unlike SSE-S3/SSE-KMS, which are sent only on CreateMultipartUpload).
            let mut part_headers: Vec<(&str, &str)> =
                vec![("content-type", "application/octet-stream")];
            part_headers.extend(self.resolve_sse_c_headers());
            let part_res = self.execute_signed_with_timeout(
                reqwest::Method::PUT,
                Some(full),
                &[("partNumber", pn_str.as_str()), ("uploadId", upload_id.as_str())],
                &part_headers,
                chunk.to_vec(),
                upload_timeout,
            );
            let (status, headers, body) = match part_res {
                Ok(v) => v,
                Err(err) => {
                    self.abort_multipart_upload(full, &upload_id);
                    return Err(err);
                }
            };
            if !(200..=299).contains(&status) {
                self.abort_multipart_upload(full, &upload_id);
                return Err(StorageError::ObjectStore {
                    backend: "S3CompatObjectStore",
                    detail: format!(
                        "UploadPart {norm} (part {part_number}) failed with HTTP {status}: {}",
                        String::from_utf8_lossy(&body)
                    ),
                });
            }
            let etag =
                parse_header_etag(&headers).unwrap_or_else(|| hex_encode(&sha256(chunk)));
            completed_parts.push((part_number, etag));
        }

        // 3. CompleteMultipartUpload (`POST /<key>?uploadId=ID`)
        let mut complete_xml = String::from("<CompleteMultipartUpload>");
        for (part_number, etag) in &completed_parts {
            let escaped_etag = etag
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;")
                .replace('\'', "&apos;");
            complete_xml.push_str(&format!(
                "<Part><PartNumber>{part_number}</PartNumber><ETag>\"{escaped_etag}\"</ETag></Part>"
            ));
        }
        complete_xml.push_str("</CompleteMultipartUpload>");

        let comp_res = self.execute_signed_with_timeout(
            reqwest::Method::POST,
            Some(full),
            &[("uploadId", upload_id.as_str())],
            &[("content-type", "application/xml")],
            complete_xml.into_bytes(),
            upload_timeout,
        );
        let (comp_status, comp_headers, comp_body) = match comp_res {
            Ok(v) => v,
            Err(err) => {
                self.abort_multipart_upload(full, &upload_id);
                return Err(err);
            }
        };
        let comp_body_str = String::from_utf8_lossy(&comp_body);
        if !(200..=299).contains(&comp_status) || comp_body_str.contains("<Error>") {
            self.abort_multipart_upload(full, &upload_id);
            return Err(StorageError::ObjectStore {
                backend: "S3CompatObjectStore",
                detail: format!(
                    "CompleteMultipartUpload {norm} failed with HTTP {comp_status}: {comp_body_str}"
                ),
            });
        }
        let etag = extract_xml_tag(&comp_body_str, "ETag")
            .map(|s| normalize_etag(&xml_unescape(s)))
            .filter(|s| !s.is_empty())
            .or_else(|| parse_header_etag(&comp_headers))
            .unwrap_or_else(|| hex_encode(&sha256(data)));

        Ok(ObjectMeta {
            key: norm.to_string(),
            size: data.len() as u64,
            etag,
            last_modified_ms: Some(now_unix_ms()),
        })
    }
}

fn parse_http_last_modified(headers: &reqwest::header::HeaderMap) -> Option<i64> {
    let raw = headers.get("last-modified")?.to_str().ok()?;
    chrono::DateTime::parse_from_rfc2822(raw)
        .ok()
        .map(|dt| dt.timestamp_millis())
}

fn parse_header_etag(headers: &reqwest::header::HeaderMap) -> Option<String> {
    headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(normalize_etag)
        .filter(|s| !s.is_empty())
}

/// Single-pass XML entity unescaper (prevents `&amp;lt;` double-unescaping bugs).
fn xml_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp..];
        if let Some(semi) = after.find(';') {
            let entity = &after[1..semi];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => {
                    entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                }
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = &after[1..];
    }
    out.push_str(rest);
    out
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(&xml[start..end])
}

#[derive(Debug, Default)]
struct ParsedListV2 {
    objects: Vec<ObjectMeta>,
    is_truncated: bool,
    next_continuation_token: Option<String>,
}

fn parse_list_objects_v2_xml(xml: &str) -> Result<ParsedListV2> {
    let mut out = ParsedListV2::default();
    if let Some(trunc) = extract_xml_tag(xml, "IsTruncated") {
        out.is_truncated = trunc.trim().eq_ignore_ascii_case("true");
    }
    if let Some(tok) = extract_xml_tag(xml, "NextContinuationToken") {
        let decoded = xml_unescape(tok.trim());
        if !decoded.is_empty() {
            out.next_continuation_token = Some(decoded);
        }
    }

    let mut rest = xml;
    while let Some(c_start) = rest.find("<Contents>") {
        let after_open = &rest[c_start + "<Contents>".len()..];
        let Some(c_end) = after_open.find("</Contents>") else {
            break;
        };
        let block = &after_open[..c_end];
        if let Some(raw_key) = extract_xml_tag(block, "Key") {
            let key = xml_unescape(raw_key);
            let size = extract_xml_tag(block, "Size")
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let etag = extract_xml_tag(block, "ETag")
                .map(|s| normalize_etag(&xml_unescape(s)))
                .unwrap_or_default();
            let last_modified_ms = extract_xml_tag(block, "LastModified")
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s.trim()).ok())
                .map(|dt| dt.timestamp_millis());
            out.objects.push(ObjectMeta {
                key,
                size,
                etag,
                last_modified_ms,
            });
        }
        rest = &after_open[c_end + "</Contents>".len()..];
    }

    Ok(out)
}

impl ObjectStore for S3CompatObjectStore {
    fn head(&self, key: &str) -> Result<ObjectMeta> {
        let norm = validate_object_key(key)?;
        let full = self.full_key(&norm);
        let sse_c_headers = self.resolve_sse_c_headers();
        let (mut status, mut headers, mut body) = self.execute_signed(
            reqwest::Method::HEAD,
            Some(&full),
            &[],
            &sse_c_headers,
            Vec::new(),
        )?;
        // HTTP HEAD has no body: a wrong SSE-C key returns 403, missing returns 404, while a
        // pre-upgrade unencrypted legacy object returns 400 when SSE-C headers are sent.
        // An SSE-C-encrypted object also returns 400 when retried without SSE-C headers.
        if status == 400
            && self.config.sse_c_key.is_some()
            && self.config.sse_c_allow_legacy_unencrypted_reads
        {
            (status, headers, body) =
                self.execute_signed(reqwest::Method::HEAD, Some(&full), &[], &[], Vec::new())?;
        }
        match status {
            200..=299 => {
                let size = headers
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .ok_or_else(|| StorageError::ObjectStore {
                        backend: "S3CompatObjectStore",
                        detail: format!("HEAD {norm} missing valid Content-Length header"),
                    })?;
                let etag = parse_header_etag(&headers).unwrap_or_default();
                let last_modified_ms = parse_http_last_modified(&headers);
                Ok(ObjectMeta {
                    key: norm,
                    size,
                    etag,
                    last_modified_ms,
                })
            }
            404 => Err(StorageError::NotFound { key: norm }),
            code => Err(StorageError::ObjectStore {
                backend: "S3CompatObjectStore",
                detail: format!(
                    "HEAD {norm} failed with HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            }),
        }
    }

    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        let norm = validate_object_key(key)?;
        if len == 0 {
            return Ok(Vec::new());
        }
        let end_inclusive = offset
            .checked_add((len as u64) - 1)
            .ok_or_else(|| StorageError::Corrupt {
                kind: "S3CompatObjectStore",
                detail: format!("range overflow for {norm}: offset={offset} len={len}"),
            })?;
        let full = self.full_key(&norm);
        let range_val = format!("bytes={offset}-{end_inclusive}");
        let mut req_headers: Vec<(&str, &str)> = vec![("range", &range_val)];
        req_headers.extend(self.resolve_sse_c_headers());
        let (mut status, mut _headers, mut body) = self.execute_signed(
            reqwest::Method::GET,
            Some(&full),
            &[],
            &req_headers,
            Vec::new(),
        )?;
        if self.should_retry_legacy_unencrypted_read(status, &body) {
            (status, _headers, body) = self.execute_signed(
                reqwest::Method::GET,
                Some(&full),
                &[],
                &[("range", &range_val)],
                Vec::new(),
            )?;
        }
        match status {
            206 => {
                if body.len() != len {
                    // P0-07: An HTTP short range response is an uncertain transport/storage
                    // failure, NEVER definitive evidence that the stored object is corrupt.
                    return Err(StorageError::ObjectStore {
                        backend: "S3CompatObjectStore",
                        detail: format!(
                            "short HTTP 206 GET range {range_val} for {norm} returned {} bytes, expected {len}",
                            body.len()
                        ),
                    });
                }
                Ok(body)
            }
            200 => {
                // Some proxies/servers may reply 200 with full body; validate & slice safely.
                let start = usize::try_from(offset).map_err(|_| StorageError::ObjectStore {
                    backend: "S3CompatObjectStore",
                    detail: format!("offset {offset} exceeds usize"),
                })?;
                let end = start.checked_add(len).ok_or_else(|| StorageError::ObjectStore {
                    backend: "S3CompatObjectStore",
                    detail: "range overflow".into(),
                })?;
                if end > body.len() {
                    return Err(StorageError::ObjectStore {
                        backend: "S3CompatObjectStore",
                        detail: format!(
                            "short HTTP 200 GET body len {} shorter than requested {start}..{end}",
                            body.len()
                        ),
                    });
                }
                Ok(body[start..end].to_vec())
            }
            404 => Err(StorageError::NotFound { key: norm }),
            416 => Err(StorageError::ObjectStore {
                backend: "S3CompatObjectStore",
                detail: format!("HTTP 416 Range Not Satisfiable for {norm} ({range_val})"),
            }),
            code => Err(StorageError::ObjectStore {
                backend: "S3CompatObjectStore",
                detail: format!(
                    "GET range {norm} ({range_val}) failed with HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            }),
        }
    }

    fn get_all(&self, key: &str) -> Result<Vec<u8>> {
        let norm = validate_object_key(key)?;
        let full = self.full_key(&norm);
        let sse_c_headers = self.resolve_sse_c_headers();
        let (mut status, mut _headers, mut body) = self.execute_signed(
            reqwest::Method::GET,
            Some(&full),
            &[],
            &sse_c_headers,
            Vec::new(),
        )?;
        if self.should_retry_legacy_unencrypted_read(status, &body) {
            (status, _headers, body) =
                self.execute_signed(reqwest::Method::GET, Some(&full), &[], &[], Vec::new())?;
        }
        match status {
            200..=299 => Ok(body),
            404 => Err(StorageError::NotFound { key: norm }),
            code => Err(StorageError::ObjectStore {
                backend: "S3CompatObjectStore",
                detail: format!(
                    "GET {norm} failed with HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            }),
        }
    }

    fn download_to_path(&self, key: &str, dest: &Path) -> Result<(u64, String)> {
        let norm = validate_object_key(key)?;
        let full = self.full_key(&norm);
        let sse_c_headers = self.resolve_sse_c_headers();
        let (mut status, mut _headers, mut outcome) =
            self.execute_signed_get_to_path(&full, &sse_c_headers, dest)?;
        if let StreamDownloadOutcome::ErrorBody(ref err_body) = outcome {
            if self.should_retry_legacy_unencrypted_read(status, err_body) {
                (status, _headers, outcome) =
                    self.execute_signed_get_to_path(&full, &[], dest)?;
            }
        }
        match (status, outcome) {
            (200..=299, StreamDownloadOutcome::Downloaded { bytes, sha256 }) => Ok((bytes, sha256)),
            (404, _) => Err(StorageError::NotFound { key: norm }),
            (code, StreamDownloadOutcome::ErrorBody(body)) => Err(StorageError::ObjectStore {
                backend: "S3CompatObjectStore",
                detail: format!(
                    "GET {norm} failed with HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            }),
            (code, _) => Err(StorageError::ObjectStore {
                backend: "S3CompatObjectStore",
                detail: format!("GET {norm} failed with unexpected HTTP {code}"),
            }),
        }
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<ObjectMeta> {
        let norm = validate_object_key(key)?;
        let full = self.full_key(&norm);
        if self.config.multipart_threshold_bytes > 0
            && data.len() > self.config.multipart_threshold_bytes
        {
            return self.put_multipart(&norm, &full, data);
        }
        let mut extra_headers: Vec<(&str, &str)> =
            vec![("content-type", "application/octet-stream")];
        extra_headers.extend(self.resolve_sse_headers(&norm));
        let (status, headers, body) = self.execute_signed_with_auto_create_bucket(
            reqwest::Method::PUT,
            Some(&full),
            &[],
            &extra_headers,
            data,
            self.upload_timeout_for_len(data.len()),
            true,
        )?;
        match status {
            200..=299 => {
                let etag =
                    parse_header_etag(&headers).unwrap_or_else(|| hex_encode(&sha256(data)));
                Ok(ObjectMeta {
                    key: norm,
                    size: data.len() as u64,
                    etag,
                    last_modified_ms: Some(now_unix_ms()),
                })
            }
            code => Err(StorageError::ObjectStore {
                backend: "S3CompatObjectStore",
                detail: format!(
                    "PUT {norm} failed with HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            }),
        }
    }

    fn put_if_match(
        &self,
        key: &str,
        data: &[u8],
        expected_etag: Option<&str>,
    ) -> Result<ObjectMeta> {
        let norm = validate_object_key(key)?;
        let full = self.full_key(&norm);
        let expected_norm = expected_etag.map(normalize_etag);
        let quoted_etag;
        let cond_header: (&str, &str) = match &expected_norm {
            None => ("if-none-match", "*"),
            Some(etag) => {
                quoted_etag = format!("\"{etag}\"");
                ("if-match", quoted_etag.as_str())
            }
        };

        let mut extra_headers: Vec<(&str, &str)> = vec![
            ("content-type", "application/octet-stream"),
            cond_header,
        ];
        extra_headers.extend(self.resolve_sse_headers(&norm));
        // Only auto-create a missing RustFS bucket on initial create (`If-None-Match: *`). When
        // `expected_etag.is_some()`, the caller read an existing revision so `404 NoSuchBucket`
        // indicates catastrophic bucket deletion and MUST fail loudly rather than turn into a
        // silent `CasConflict`.
        let (status, headers, body) = self.execute_signed_with_auto_create_bucket(
            reqwest::Method::PUT,
            Some(&full),
            &[],
            &extra_headers,
            data,
            self.upload_timeout_for_len(data.len()),
            expected_etag.is_none(),
        )?;
        match status {
            200..=299 => {
                let etag =
                    parse_header_etag(&headers).unwrap_or_else(|| hex_encode(&sha256(data)));
                Ok(ObjectMeta {
                    key: norm,
                    size: data.len() as u64,
                    etag,
                    last_modified_ms: Some(now_unix_ms()),
                })
            }
            409 | 412 => Err(StorageError::CasConflict {
                key: norm,
                expected: expected_norm,
                actual: parse_header_etag(&headers),
            }),
            code => Err(StorageError::ObjectStore {
                backend: "S3CompatObjectStore",
                detail: format!(
                    "conditional PUT {norm} failed with HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            }),
        }
    }

    fn delete(&self, key: &str) -> Result<()> {
        let norm = validate_object_key(key)?;
        let full = self.full_key(&norm);
        let (status, _headers, body) =
            self.execute_signed(reqwest::Method::DELETE, Some(&full), &[], &[], Vec::new())?;
        match status {
            200..=299 | 404 => Ok(()),
            code => Err(StorageError::ObjectStore {
                backend: "S3CompatObjectStore",
                detail: format!(
                    "DELETE {norm} failed with HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            }),
        }
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        let prefix = validate_prefix(prefix)?;
        let full_prefix = self.full_key(prefix);
        let mut results = Vec::new();
        let mut continuation: Option<String> = None;
        let max_pages = self.config.max_list_pages.max(1);
        let mut completed = false;

        for _ in 0..max_pages {
            let mut params: Vec<(&str, &str)> = vec![("list-type", "2")];
            if !full_prefix.is_empty() {
                params.push(("prefix", full_prefix.as_str()));
            }
            if let Some(tok) = &continuation {
                params.push(("continuation-token", tok.as_str()));
            }

            let (status, _headers, body) =
                self.execute_signed(reqwest::Method::GET, None, &params, &[], Vec::new())?;
            if !(200..=299).contains(&status) {
                return Err(StorageError::ObjectStore {
                    backend: "S3CompatObjectStore",
                    detail: format!(
                        "ListObjectsV2 (prefix={prefix:?}) failed with HTTP {status}: {}",
                        String::from_utf8_lossy(&body)
                    ),
                });
            }
            let xml = String::from_utf8_lossy(&body);
            let parsed = parse_list_objects_v2_xml(&xml)?;
            for mut obj in parsed.objects {
                if let Some(logical_key) = self.strip_prefix(&obj.key) {
                    if !logical_key.is_empty() && logical_key.starts_with(prefix) {
                        obj.key = logical_key;
                        results.push(obj);
                    }
                }
            }
            if !parsed.is_truncated {
                completed = true;
                break;
            }
            match parsed.next_continuation_token {
                Some(next) if Some(&next) != continuation.as_ref() => continuation = Some(next),
                _ => {
                    tracing::error!(
                        backend = "S3CompatObjectStore",
                        prefix,
                        fetched = results.len(),
                        "ListObjectsV2 reported IsTruncated=true without advancing NextContinuationToken"
                    );
                    return Err(StorageError::ObjectStore {
                        backend: "S3CompatObjectStore",
                        detail: format!(
                            "ListObjectsV2 (prefix={prefix:?}) reported IsTruncated=true with missing or repeating NextContinuationToken after {} objects",
                            results.len()
                        ),
                    });
                }
            }
        }

        if !completed {
            tracing::error!(
                backend = "S3CompatObjectStore",
                prefix,
                max_pages,
                fetched = results.len(),
                "ListObjectsV2 exceeded max pagination limit; refusing silently truncated listing"
            );
            return Err(StorageError::ObjectStore {
                backend: "S3CompatObjectStore",
                detail: format!(
                    "ListObjectsV2 (prefix={prefix:?}) exceeded max pagination limit ({max_pages} pages, {} objects fetched); listing truncated",
                    results.len()
                ),
            });
        }

        results.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(results)
    }
}

// -----------------------------------------------------------------------------
// Pure-Rust RS256 (RSASSA-PKCS1-v1_5 + SHA-256) Signer for GCP Service Accounts
// (zero external crates, zero `unsafe`, RFC 8017 + RFC 5208 + RFC 7515/7519)
// -----------------------------------------------------------------------------

const GCS_OAUTH_SCOPE: &str = "https://www.googleapis.com/auth/devstorage.read_write";
const GCS_JWT_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
/// OID `1.2.840.113549.1.1.1` (`rsaEncryption`)
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// RFC 8017 Section 9.2 EMSA-PKCS1-v1_5 DigestInfo DER prefix for SHA-256.
const SHA256_DIGEST_INFO_PREFIX: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    0x05, 0x00, 0x04, 0x20,
];

fn base64url_encode_nopad(input: &[u8]) -> String {
    let std_b64 = base64_encode(input);
    let mut out = String::with_capacity(std_b64.len());
    for b in std_b64.bytes() {
        match b {
            b'+' => out.push('-'),
            b'/' => out.push('_'),
            b'=' => {}
            other => out.push(other as char),
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RsaBigUint {
    /// Little-endian base-`2^32` limbs, canonicalized with no trailing zero limbs (`0` = empty).
    limbs: Vec<u32>,
}

impl Ord for RsaBigUint {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.limbs.len().cmp(&other.limbs.len()).then_with(|| {
            for (a, b) in self.limbs.iter().rev().zip(other.limbs.iter().rev()) {
                match a.cmp(b) {
                    std::cmp::Ordering::Equal => continue,
                    ord => return ord,
                }
            }
            std::cmp::Ordering::Equal
        })
    }
}

impl PartialOrd for RsaBigUint {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl RsaBigUint {
    fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    fn one() -> Self {
        Self { limbs: vec![1] }
    }

    fn from_limbs(mut limbs: Vec<u32>) -> Self {
        while limbs.last() == Some(&0) {
            limbs.pop();
        }
        Self { limbs }
    }

    fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut start = 0usize;
        while start < bytes.len() && bytes[start] == 0 {
            start += 1;
        }
        let trimmed = &bytes[start..];
        if trimmed.is_empty() {
            return Self::zero();
        }
        let mut limbs = Vec::with_capacity(trimmed.len().div_ceil(4));
        let mut idx = trimmed.len();
        while idx > 0 {
            let lo = idx.saturating_sub(4);
            let mut word = 0u32;
            for &b in &trimmed[lo..idx] {
                word = (word << 8) | (b as u32);
            }
            limbs.push(word);
            idx = lo;
        }
        Self::from_limbs(limbs)
    }

    fn to_be_bytes_padded(&self, target_len: usize) -> Result<Vec<u8>> {
        let mut raw = Vec::with_capacity(self.limbs.len() * 4);
        for &limb in self.limbs.iter().rev() {
            raw.extend_from_slice(&limb.to_be_bytes());
        }
        let first_nz = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
        let significant = &raw[first_nz..];
        if significant.len() > target_len {
            return Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: format!(
                    "RSA integer ({} bytes) exceeds target modulus width ({target_len} bytes)",
                    significant.len()
                ),
            });
        }
        let mut out = vec![0u8; target_len];
        out[target_len - significant.len()..].copy_from_slice(significant);
        Ok(out)
    }

    #[inline]
    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    #[inline]
    fn is_odd(&self) -> bool {
        self.limbs.first().is_some_and(|w| (w & 1) == 1)
    }

    fn bit_len(&self) -> usize {
        let Some(&top) = self.limbs.last() else {
            return 0;
        };
        (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize)
    }

    #[inline]
    fn get_bit(&self, bit_idx: usize) -> bool {
        let limb_idx = bit_idx / 32;
        if limb_idx >= self.limbs.len() {
            return false;
        }
        ((self.limbs[limb_idx] >> (bit_idx % 32)) & 1) == 1
    }

    fn shl1_in_place(&mut self) {
        let mut carry = 0u32;
        for limb in &mut self.limbs {
            let next_carry = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 {
            self.limbs.push(carry);
        }
    }

    fn add(&self, other: &Self) -> Self {
        let max_len = self.limbs.len().max(other.limbs.len());
        let mut out = Vec::with_capacity(max_len + 1);
        let mut carry = 0u64;
        for i in 0..max_len {
            let a = *self.limbs.get(i).unwrap_or(&0) as u64;
            let b = *other.limbs.get(i).unwrap_or(&0) as u64;
            let sum = a + b + carry;
            out.push(sum as u32);
            carry = sum >> 32;
        }
        if carry != 0 {
            out.push(carry as u32);
        }
        Self::from_limbs(out)
    }

    fn sub(&self, other: &Self) -> Self {
        debug_assert!(self >= other);
        let mut out = Vec::with_capacity(self.limbs.len());
        let mut borrow = 0i64;
        for (i, &limb) in self.limbs.iter().enumerate() {
            let a = limb as i64;
            let b = *other.limbs.get(i).unwrap_or(&0) as i64;
            let mut diff = a - b - borrow;
            if diff < 0 {
                diff += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out.push(diff as u32);
        }
        Self::from_limbs(out)
    }

    fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut out = vec![0u32; self.limbs.len() + other.limbs.len()];
        for (i, &ai) in self.limbs.iter().enumerate() {
            let ai64 = ai as u64;
            let mut carry = 0u64;
            for (j, &bj) in other.limbs.iter().enumerate() {
                let acc = (out[i + j] as u64) + ai64 * (bj as u64) + carry;
                out[i + j] = acc as u32;
                carry = acc >> 32;
            }
            let mut k = i + other.limbs.len();
            while carry > 0 {
                let acc = (out[k] as u64) + carry;
                out[k] = acc as u32;
                carry = acc >> 32;
                k += 1;
            }
        }
        Self::from_limbs(out)
    }

    /// Exact unsigned remainder (`self % m`) using simple binary shift-subtract.
    fn rem(&self, m: &Self) -> Self {
        debug_assert!(!m.is_zero());
        if self < m {
            return self.clone();
        }
        let mut r = Self::zero();
        for bit_idx in (0..self.bit_len()).rev() {
            r.shl1_in_place();
            if self.get_bit(bit_idx) {
                if r.limbs.is_empty() {
                    r.limbs.push(1);
                } else {
                    r.limbs[0] |= 1;
                }
            }
            if r >= *m {
                r = r.sub(m);
            }
        }
        r
    }

    fn to_fixed_limbs(&self, k: usize) -> Vec<u32> {
        let mut out = vec![0u32; k];
        let copy_len = self.limbs.len().min(k);
        out[..copy_len].copy_from_slice(&self.limbs[..copy_len]);
        out
    }

    /// Compute `base^exp mod m` for odd modulus `m > 1` using CIOS Montgomery multiplication.
    fn mod_pow_odd(base: &Self, exp: &Self, m: &Self) -> Self {
        debug_assert!(m.is_odd() && !m.is_zero());
        let k = m.limbs.len();
        let m0 = m.limbs[0];
        // Hensel lifting: m0 * inv ≡ 1 (mod 2^32) -> n_prime = -m0^-1 (mod 2^32)
        let mut inv: u32 = 1;
        for _ in 0..5 {
            inv = inv.wrapping_mul(2u32.wrapping_sub(m0.wrapping_mul(inv)));
        }
        let n_prime = inv.wrapping_neg();

        // Precompute R^2 mod m = 2^(64*k) mod m
        let mut r2 = Self::one();
        for _ in 0..(64 * k) {
            r2.shl1_in_place();
            if r2 >= *m {
                r2 = r2.sub(m);
            }
        }

        fn cmp_slices(a: &[u32], b: &[u32]) -> std::cmp::Ordering {
            for (&x, &y) in a.iter().rev().zip(b.iter().rev()) {
                match x.cmp(&y) {
                    std::cmp::Ordering::Equal => continue,
                    ord => return ord,
                }
            }
            std::cmp::Ordering::Equal
        }

        fn mont_mul(a: &[u32], b: &[u32], m: &[u32], n_prime: u32) -> Vec<u32> {
            let k = m.len();
            let mut t = vec![0u32; k + 2];
            for &ai_raw in a.iter().take(k) {
                let ai = ai_raw as u64;
                let mut carry = 0u64;
                for j in 0..k {
                    let prod = (t[j] as u64) + ai * (b[j] as u64) + carry;
                    t[j] = prod as u32;
                    carry = prod >> 32;
                }
                let sum = (t[k] as u64) + carry;
                t[k] = sum as u32;
                t[k + 1] = (sum >> 32) as u32;

                let u = t[0].wrapping_mul(n_prime) as u64;
                let mut r_carry = ((t[0] as u64) + u * (m[0] as u64)) >> 32;
                for j in 1..k {
                    let prod = (t[j] as u64) + u * (m[j] as u64) + r_carry;
                    t[j - 1] = prod as u32;
                    r_carry = prod >> 32;
                }
                let r_sum = (t[k] as u64) + r_carry;
                t[k - 1] = r_sum as u32;
                t[k] = ((t[k + 1] as u64) + (r_sum >> 32)) as u32;
                t[k + 1] = 0;
            }
            if t[k] > 0 || cmp_slices(&t[..k], m) != std::cmp::Ordering::Less {
                let mut borrow = 0i64;
                for j in 0..k {
                    let mut diff = (t[j] as i64) - (m[j] as i64) - borrow;
                    if diff < 0 {
                        diff += 1i64 << 32;
                        borrow = 1;
                    } else {
                        borrow = 0;
                    }
                    t[j] = diff as u32;
                }
            }
            t[..k].to_vec()
        }

        let r2_limbs = r2.to_fixed_limbs(k);
        let base_mod = base.rem(m).to_fixed_limbs(k);
        let mut base_mont = mont_mul(&base_mod, &r2_limbs, &m.limbs, n_prime);
        let mut one_fixed = vec![0u32; k];
        one_fixed[0] = 1;
        let mut acc_mont = mont_mul(&one_fixed, &r2_limbs, &m.limbs, n_prime);

        for bit_idx in 0..exp.bit_len() {
            if exp.get_bit(bit_idx) {
                acc_mont = mont_mul(&acc_mont, &base_mont, &m.limbs, n_prime);
            }
            base_mont = mont_mul(&base_mont, &base_mont, &m.limbs, n_prime);
        }

        let out_limbs = mont_mul(&acc_mont, &one_fixed, &m.limbs, n_prime);
        Self::from_limbs(out_limbs)
    }
}

struct DerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn read_tlv(&mut self) -> Result<(u8, &'a [u8])> {
        if self.pos + 2 > self.data.len() {
            return Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: "truncated ASN.1 DER structure in RSA private key".into(),
            });
        }
        let tag = self.data[self.pos];
        let l0 = self.data[self.pos + 1];
        self.pos += 2;
        let len: usize = if l0 < 0x80 {
            l0 as usize
        } else {
            let n_octets = (l0 & 0x7f) as usize;
            if n_octets == 0 || n_octets > 4 || self.pos + n_octets > self.data.len() {
                return Err(StorageError::ObjectStore {
                    backend: "GcsObjectStore",
                    detail: "invalid ASN.1 DER length encoding in RSA private key".into(),
                });
            }
            let mut acc = 0usize;
            for &b in &self.data[self.pos..self.pos + n_octets] {
                acc = (acc << 8) | (b as usize);
            }
            self.pos += n_octets;
            acc
        };
        if self.pos + len > self.data.len() {
            return Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: "ASN.1 DER element length exceeds buffer in RSA private key".into(),
            });
        }
        let val = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok((tag, val))
    }

    fn expect_seq(&mut self) -> Result<DerReader<'a>> {
        let (tag, val) = self.read_tlv()?;
        if tag != 0x30 {
            return Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: format!("expected ASN.1 SEQUENCE (0x30), got 0x{tag:02x}"),
            });
        }
        Ok(DerReader::new(val))
    }

    fn expect_octet_string(&mut self) -> Result<&'a [u8]> {
        let (tag, val) = self.read_tlv()?;
        if tag != 0x04 {
            return Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: format!("expected ASN.1 OCTET STRING (0x04), got 0x{tag:02x}"),
            });
        }
        Ok(val)
    }

    fn expect_oid(&mut self) -> Result<&'a [u8]> {
        let (tag, val) = self.read_tlv()?;
        if tag != 0x06 {
            return Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: format!("expected ASN.1 OBJECT IDENTIFIER (0x06), got 0x{tag:02x}"),
            });
        }
        Ok(val)
    }

    fn expect_uint(&mut self) -> Result<RsaBigUint> {
        let (tag, val) = self.read_tlv()?;
        if tag != 0x02 || val.is_empty() {
            return Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: format!("expected ASN.1 INTEGER (0x02), got 0x{tag:02x}"),
            });
        }
        if (val[0] & 0x80) != 0 {
            return Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: "RSA private key contains negative ASN.1 integer".into(),
            });
        }
        Ok(RsaBigUint::from_be_bytes(val))
    }
}

struct RsaCrtParams {
    p: RsaBigUint,
    q: RsaBigUint,
    dp: RsaBigUint,
    dq: RsaBigUint,
    qinv: RsaBigUint,
}

struct ParsedRsaPrivateKey {
    n: RsaBigUint,
    e: RsaBigUint,
    d: RsaBigUint,
    crt: Option<RsaCrtParams>,
}

impl ParsedRsaPrivateKey {
    fn from_pem(pem: &str) -> Result<Self> {
        let mut is_pkcs8 = false;
        let mut is_pkcs1 = false;
        let mut b64_body = String::new();
        let mut in_block = false;
        for raw_line in pem.lines() {
            let line = raw_line.trim();
            if line == "-----BEGIN PRIVATE KEY-----" {
                is_pkcs8 = true;
                in_block = true;
                continue;
            }
            if line == "-----BEGIN RSA PRIVATE KEY-----" {
                is_pkcs1 = true;
                in_block = true;
                continue;
            }
            if line == "-----END PRIVATE KEY-----" || line == "-----END RSA PRIVATE KEY-----" {
                break;
            }
            if in_block && !line.is_empty() {
                b64_body.push_str(line);
            }
        }
        if (!is_pkcs8 && !is_pkcs1) || b64_body.is_empty() {
            return Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: "service_account `private_key` must be a valid PKCS#8 or PKCS#1 RSA PEM key".into(),
            });
        }
        let der = base64_decode(&b64_body).map_err(|e| StorageError::ObjectStore {
            backend: "GcsObjectStore",
            detail: format!("failed base64-decoding RSA private key PEM: {e}"),
        })?;
        if is_pkcs8 {
            Self::from_pkcs8_der(&der)
        } else {
            Self::from_pkcs1_der(&der)
        }
    }

    fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        let mut root = DerReader::new(der);
        let mut seq = root.expect_seq()?;
        let _version = seq.expect_uint()?;
        let mut alg_id = seq.expect_seq()?;
        let oid = alg_id.expect_oid()?;
        if oid != OID_RSA_ENCRYPTION {
            return Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: "PKCS#8 private key algorithm OID is not rsaEncryption (1.2.840.113549.1.1.1)".into(),
            });
        }
        let pkcs1_bytes = seq.expect_octet_string()?;
        Self::from_pkcs1_der(pkcs1_bytes)
    }

    fn from_pkcs1_der(der: &[u8]) -> Result<Self> {
        let mut root = DerReader::new(der);
        let mut seq = root.expect_seq()?;
        let _version = seq.expect_uint()?;
        let n = seq.expect_uint()?;
        let e = seq.expect_uint()?;
        let d = seq.expect_uint()?;

        let bits = n.bit_len();
        if !n.is_odd() || !(1024..=8192).contains(&bits) {
            return Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: format!("unsupported RSA modulus bit length {bits} (expected odd 1024..=8192 bits)"),
            });
        }
        if !e.is_odd() || e.bit_len() < 2 || d.is_zero() || d >= n {
            return Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: "invalid RSA exponent parameters in private key".into(),
            });
        }

        let crt = if !seq.is_empty() {
            let p = seq.expect_uint()?;
            let q = seq.expect_uint()?;
            let dp = seq.expect_uint()?;
            let dq = seq.expect_uint()?;
            let qinv = seq.expect_uint()?;
            if p.is_odd()
                && q.is_odd()
                && p.bit_len() >= 256
                && q.bit_len() >= 256
                && !dp.is_zero()
                && !dq.is_zero()
                && !qinv.is_zero()
                && p.mul(&q) == n
            {
                Some(RsaCrtParams { p, q, dp, dq, qinv })
            } else {
                None
            }
        } else {
            None
        };

        Ok(Self { n, e, d, crt })
    }

    /// Compute RFC 8017 Section 8.2.1 RSASSA-PKCS1-v1_5 SHA-256 signature and self-verify
    /// `s^e mod n == EM` before returning.
    fn sign_rs256(&self, message: &[u8]) -> Result<Vec<u8>> {
        let em_len = self.n.bit_len().div_ceil(8);
        let t_len = SHA256_DIGEST_INFO_PREFIX.len() + 32;
        if em_len < t_len + 11 {
            return Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: "RSA key modulus too small for RS256 PKCS#1 v1.5 padding".into(),
            });
        }
        let digest = sha256(message);
        let mut em = Vec::with_capacity(em_len);
        em.push(0x00);
        em.push(0x01);
        em.resize(em_len - t_len - 1, 0xff);
        em.push(0x00);
        em.extend_from_slice(SHA256_DIGEST_INFO_PREFIX);
        em.extend_from_slice(&digest);

        let em_int = RsaBigUint::from_be_bytes(&em);
        let sig_int = if let Some(ref crt) = self.crt {
            let m1 = RsaBigUint::mod_pow_odd(&em_int.rem(&crt.p), &crt.dp, &crt.p);
            let m2 = RsaBigUint::mod_pow_odd(&em_int.rem(&crt.q), &crt.dq, &crt.q);
            let m2_mod_p = m2.rem(&crt.p);
            let diff = if m1 >= m2_mod_p {
                m1.sub(&m2_mod_p)
            } else {
                m1.add(&crt.p).sub(&m2_mod_p)
            };
            let h = crt.qinv.mul(&diff).rem(&crt.p);
            m2.add(&h.mul(&crt.q))
        } else {
            RsaBigUint::mod_pow_odd(&em_int, &self.d, &self.n)
        };

        // Bellcore fault-check & mathematical self-verification: s^e mod n MUST equal EM!
        if RsaBigUint::mod_pow_odd(&sig_int, &self.e, &self.n) != em_int {
            return Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: "RS256 signature self-verification failed (corrupt RSA private key)".into(),
            });
        }

        sig_int.to_be_bytes_padded(em_len)
    }
}

fn mint_gcs_service_account_jwt(
    client_email: &str,
    private_key_pem: &str,
    private_key_id: Option<&str>,
    token_uri: &str,
    now_unix_secs: i64,
) -> Result<String> {
    let key = ParsedRsaPrivateKey::from_pem(private_key_pem)?;
    let header = match private_key_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(kid) => serde_json::json!({
            "alg": "RS256",
            "typ": "JWT",
            "kid": kid,
        }),
        None => serde_json::json!({
            "alg": "RS256",
            "typ": "JWT",
        }),
    };
    let claims = serde_json::json!({
        "iss": client_email,
        "scope": GCS_OAUTH_SCOPE,
        "aud": token_uri,
        "iat": now_unix_secs,
        "exp": now_unix_secs.saturating_add(3600),
    });
    let header_bytes = serde_json::to_vec(&header)?;
    let claims_bytes = serde_json::to_vec(&claims)?;
    let signing_input = format!(
        "{}.{}",
        base64url_encode_nopad(&header_bytes),
        base64url_encode_nopad(&claims_bytes)
    );
    let sig = key.sign_rs256(signing_input.as_bytes())?;
    Ok(format!("{signing_input}.{}", base64url_encode_nopad(&sig)))
}

// -----------------------------------------------------------------------------
// 2e. `GcsObjectStore` (Pure-Rust Native GCS HTTP: Bearer / ADC / SA JWT / WI)
// -----------------------------------------------------------------------------

/// Authentication mode for native Google Cloud Storage HTTP ([`GcsObjectStore`]).
/// All credentials and tokens are redacted in `Debug`.
#[derive(Clone)]
pub enum GcsAuth {
    /// Static OAuth2 Bearer access token (`Authorization: Bearer <token>`).
    BearerToken(String),
    /// GCP Compute / GKE / Cloud Run Workload Identity metadata server token endpoint
    /// (fetches with `Metadata-Flavor: Google` and caches until near expiry).
    WorkloadIdentity { token_url: String },
    /// GCP ADC `authorized_user` OAuth2 refresh-token flow (`grant_type=refresh_token`).
    AuthorizedUserRefresh {
        token_uri: String,
        client_id: String,
        client_secret: String,
        refresh_token: String,
    },
    /// GCP `service_account` JSON key file (pure-Rust RS256 JWT assertion exchanged via
    /// `urn:ietf:params:oauth:grant-type:jwt-bearer` and cached until near expiry).
    ServiceAccountJwt {
        client_email: String,
        private_key_pem: String,
        private_key_id: Option<String>,
        token_uri: String,
    },
    /// Local bearer-token file (re-read dynamically to support rotating projected tokens;
    /// accepts raw token text or JSON `{"access_token":"..."}`).
    TokenFile(PathBuf),
}

impl std::fmt::Debug for GcsAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BearerToken(_) => f.write_str("GcsAuth::BearerToken([REDACTED])"),
            Self::WorkloadIdentity { token_url } => f
                .debug_struct("GcsAuth::WorkloadIdentity")
                .field("token_url", token_url)
                .finish(),
            Self::AuthorizedUserRefresh {
                token_uri,
                client_id,
                ..
            } => f
                .debug_struct("GcsAuth::AuthorizedUserRefresh")
                .field("token_uri", token_uri)
                .field("client_id", client_id)
                .field("client_secret", &"[REDACTED]")
                .field("refresh_token", &"[REDACTED]")
                .finish(),
            Self::ServiceAccountJwt {
                client_email,
                private_key_id,
                token_uri,
                ..
            } => f
                .debug_struct("GcsAuth::ServiceAccountJwt")
                .field("client_email", client_email)
                .field("private_key_id", private_key_id)
                .field("token_uri", token_uri)
                .field("private_key_pem", &"[REDACTED]")
                .finish(),
            Self::TokenFile(path) => f.debug_tuple("GcsAuth::TokenFile").field(path).finish(),
        }
    }
}

impl GcsAuth {
    /// Load native GCS auth from a credentials/token file (`GOOGLE_APPLICATION_CREDENTIALS`
    /// `service_account` JSON, `authorized_user` JSON, JSON `{"access_token":"..."}`, or a raw
    /// bearer token file).
    pub fn from_credentials_file(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref().to_path_buf();
        let raw = fs::read_to_string(&p).map_err(|e| StorageError::ObjectStore {
            backend: "GcsObjectStore",
            detail: format!("failed to read GCS credentials file {}: {e}", p.display()),
        })?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: format!("GCS credentials file {} is empty", p.display()),
            });
        }
        if trimmed.starts_with('{') {
            let val: serde_json::Value =
                serde_json::from_str(trimmed).map_err(|e| StorageError::ObjectStore {
                    backend: "GcsObjectStore",
                    detail: format!("invalid JSON in GCS credentials file {}: {e}", p.display()),
                })?;
            if val
                .get("access_token")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .is_some_and(|s| !s.is_empty())
            {
                return Ok(Self::TokenFile(p));
            }
            let cred_type = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if cred_type == "authorized_user" {
                let client_id = val
                    .get("client_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| StorageError::ObjectStore {
                        backend: "GcsObjectStore",
                        detail: "ADC authorized_user JSON missing `client_id`".into(),
                    })?;
                let client_secret = val
                    .get("client_secret")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| StorageError::ObjectStore {
                        backend: "GcsObjectStore",
                        detail: "ADC authorized_user JSON missing `client_secret`".into(),
                    })?;
                let refresh_token = val
                    .get("refresh_token")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| StorageError::ObjectStore {
                        backend: "GcsObjectStore",
                        detail: "ADC authorized_user JSON missing `refresh_token`".into(),
                    })?;
                let token_uri = val
                    .get("token_uri")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(DEFAULT_GCS_OAUTH_TOKEN_URL)
                    .to_string();
                let _ = parse_endpoint(&token_uri)?;
                return Ok(Self::AuthorizedUserRefresh {
                    token_uri,
                    client_id: client_id.to_string(),
                    client_secret: client_secret.to_string(),
                    refresh_token: refresh_token.to_string(),
                });
            }
            if cred_type == "service_account" {
                let client_email = val
                    .get("client_email")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| StorageError::ObjectStore {
                        backend: "GcsObjectStore",
                        detail: "GCS service_account JSON missing `client_email`".into(),
                    })?;
                let private_key_pem = val
                    .get("private_key")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| StorageError::ObjectStore {
                        backend: "GcsObjectStore",
                        detail: "GCS service_account JSON missing `private_key`".into(),
                    })?;
                // Eagerly parse & validate the RSA PKCS#8/PKCS#1 PEM key so malformed files fail fast!
                let _ = ParsedRsaPrivateKey::from_pem(private_key_pem)?;
                let private_key_id = val
                    .get("private_key_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let token_uri = val
                    .get("token_uri")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(DEFAULT_GCS_OAUTH_TOKEN_URL)
                    .to_string();
                let _ = parse_endpoint(&token_uri)?;
                return Ok(Self::ServiceAccountJwt {
                    client_email: client_email.to_string(),
                    private_key_pem: private_key_pem.to_string(),
                    private_key_id,
                    token_uri,
                });
            }
            return Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: format!(
                    "unsupported GCS credentials JSON type {cred_type:?} in {}",
                    p.display()
                ),
            });
        }
        Ok(Self::TokenFile(p))
    }
}

/// Configuration for native Google Cloud Storage HTTP client ([`GcsObjectStore`]).
#[derive(Clone)]
pub struct GcsConfig {
    /// Base GCS endpoint (default `https://storage.googleapis.com`).
    pub endpoint: String,
    /// Bucket name.
    pub bucket: String,
    /// Optional logical key prefix inside the bucket.
    pub prefix: String,
    /// Authentication mode (Bearer, Workload Identity metadata server, ADC refresh, or token file).
    pub auth: GcsAuth,
    /// When `true`, `list_prefix` targets the GCS JSON API (`/storage/v1/b/<bucket>/o` with
    /// `pageToken`). When `false` (default), targets the GCS XML/REST bucket endpoint with
    /// automatic JSON/XML response parsing.
    pub use_json_list: bool,
    /// Per-request HTTP timeout (default 30s; large uploads automatically bump to >= 300s).
    pub timeout: Duration,
    /// Maximum HTTP attempts on transient errors (`429`/`503`/`500`/`502`/`504`/connection reset, default `4`).
    pub max_attempts: usize,
    /// Exponential backoff base delay between transient HTTP retries (default `100ms`).
    pub retry_base_delay: Duration,
    /// Hard upper bound on list pages before failing loudly with `StorageError::ObjectStore` (default `10_000`).
    pub max_list_pages: usize,
    /// Optional default Cloud KMS CryptoKey resource name for GCS CMEK
    /// (`x-goog-encryption-kms-key-name: projects/.../locations/.../keyRings/.../cryptoKeys/...`).
    pub kms_key_name: Option<String>,
    /// Optional per-tenant BYOK Cloud KMS CryptoKey resource name map (`tenant-id -> CryptoKey`).
    pub tenant_kms_keys: BTreeMap<String, String>,
}

impl std::fmt::Debug for GcsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GcsConfig")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("auth", &self.auth)
            .field("use_json_list", &self.use_json_list)
            .field("timeout", &self.timeout)
            .field("max_attempts", &self.max_attempts)
            .field("retry_base_delay", &self.retry_base_delay)
            .field("max_list_pages", &self.max_list_pages)
            .field("kms_key_name", &self.kms_key_name)
            .field("tenant_kms_keys_count", &self.tenant_kms_keys.len())
            .finish()
    }
}

impl GcsConfig {
    pub fn new(bucket: impl Into<String>, auth: GcsAuth) -> Self {
        Self {
            endpoint: DEFAULT_GCS_ENDPOINT.to_string(),
            bucket: bucket.into(),
            prefix: String::new(),
            auth,
            use_json_list: false,
            timeout: Duration::from_secs(30),
            max_attempts: DEFAULT_OBJECT_STORE_MAX_ATTEMPTS,
            retry_base_delay: Duration::from_millis(DEFAULT_OBJECT_STORE_RETRY_BASE_MS),
            max_list_pages: MAX_S3_LIST_PAGES,
            kms_key_name: None,
            tenant_kms_keys: BTreeMap::new(),
        }
    }

    pub fn with_bearer(bucket: impl Into<String>, token: impl Into<String>) -> Self {
        Self::new(bucket, GcsAuth::BearerToken(token.into()))
    }

    pub fn with_workload_identity(bucket: impl Into<String>) -> Self {
        Self::new(
            bucket,
            GcsAuth::WorkloadIdentity {
                token_url: DEFAULT_GCS_METADATA_TOKEN_URL.to_string(),
            },
        )
    }

    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }

    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    pub fn with_json_list(mut self, use_json_list: bool) -> Self {
        self.use_json_list = use_json_list;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_retry_config(mut self, max_attempts: usize, base_delay: Duration) -> Self {
        self.max_attempts = max_attempts.max(1);
        self.retry_base_delay = base_delay;
        self
    }

    pub fn with_max_list_pages(mut self, max_list_pages: usize) -> Self {
        self.max_list_pages = max_list_pages.max(1);
        self
    }

    pub fn with_kms_key_name(mut self, kms_key_name: impl Into<String>) -> Self {
        self.kms_key_name = Some(kms_key_name.into());
        self
    }

    pub fn with_tenant_kms_keys(mut self, tenant_kms_keys: BTreeMap<String, String>) -> Self {
        self.tenant_kms_keys = tenant_kms_keys;
        self
    }
}

#[derive(Debug, Clone)]
struct CachedBearerToken {
    token: String,
    expires_at: std::time::Instant,
}

/// Pure-Rust native Google Cloud Storage HTTP `ObjectStore` (`Authorization: Bearer`, `Range`,
/// `x-goog-if-generation-match` / `If-Match` CAS, JSON & XML list pagination, `DELETE`).
pub struct GcsObjectStore {
    config: GcsConfig,
    endpoint: ParsedEndpoint,
    normalized_prefix: String,
    client: reqwest::Client,
    token_cache: Mutex<Option<CachedBearerToken>>,
    circuit_breaker: ObjectStoreCircuitBreaker,
}

impl std::fmt::Debug for GcsObjectStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GcsObjectStore")
            .field("config", &self.config)
            .finish()
    }
}

fn parse_oauth_token_response(
    backend: &'static str,
    body: &[u8],
) -> Result<(String, Duration)> {
    let val: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| StorageError::ObjectStore {
            backend,
            detail: format!("invalid token JSON response: {e}"),
        })?;
    let token = val
        .get("access_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| StorageError::ObjectStore {
            backend,
            detail: "token response JSON missing `access_token`".into(),
        })?
        .to_string();
    let expires_in_secs = val
        .get("expires_in")
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
        })
        .unwrap_or(300);
    // Refresh 60s before expiry (clamped to 5s..=6h so short tokens don't thrash and
    // huge/adversarial `expires_in` values can never overflow `Instant::now() + ttl`).
    let ttl = Duration::from_secs(expires_in_secs.saturating_sub(60).clamp(5, 21_600));
    Ok((token, ttl))
}

/// Prefer GCS's monotonic `x-goog-generation` (`"gen:<n>"`) over MD5 `ETag` so conditional
/// XML `PUT` requests always use `x-goog-if-generation-match` instead of unsupported `If-Match`.
fn parse_gcs_header_etag_or_gen(headers: &reqwest::header::HeaderMap) -> Option<String> {
    headers
        .get("x-goog-generation")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .map(|g| format!("gen:{g}"))
        .or_else(|| parse_header_etag(headers))
}

#[derive(Debug, Default)]
struct ParsedGcsList {
    objects: Vec<ObjectMeta>,
    is_truncated: bool,
    next_token: Option<String>,
    is_json: bool,
}

fn parse_gcs_list_json(body: &[u8]) -> Result<ParsedGcsList> {
    let val: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| StorageError::ObjectStore {
            backend: "GcsObjectStore",
            detail: format!("failed parsing GCS JSON list response: {e}"),
        })?;
    let next_token = val
        .get("nextPageToken")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut out = ParsedGcsList {
        objects: Vec::new(),
        is_truncated: next_token.is_some(),
        next_token,
        is_json: true,
    };
    if let Some(items) = val.get("items").and_then(|v| v.as_array()) {
        for item in items {
            let Some(name) = item.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            let size = item
                .get("size")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
                })
                .unwrap_or(0);
            // Prefer GCS `generation` (`gen:<n>`) over `etag` so CAS uses `x-goog-if-generation-match`!
            let etag = item
                .get("generation")
                .and_then(|v| {
                    v.as_str()
                        .map(|s| s.trim().to_string())
                        .or_else(|| v.as_u64().map(|n| n.to_string()))
                })
                .filter(|g| !g.is_empty() && g.bytes().all(|b| b.is_ascii_digit()))
                .map(|g| format!("gen:{g}"))
                .or_else(|| {
                    item.get("etag")
                        .and_then(|v| v.as_str())
                        .map(normalize_etag)
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or_default();
            let last_modified_ms = item
                .get("updated")
                .or_else(|| item.get("timeCreated"))
                .and_then(|v| v.as_str())
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s.trim()).ok())
                .map(|dt| dt.timestamp_millis());
            out.objects.push(ObjectMeta {
                key: name.to_string(),
                size,
                etag,
                last_modified_ms,
            });
        }
    }
    Ok(out)
}

fn parse_gcs_list_xml(xml: &str) -> Result<ParsedGcsList> {
    let mut is_truncated = false;
    if let Some(trunc) = extract_xml_tag(xml, "IsTruncated") {
        is_truncated = trunc.trim().eq_ignore_ascii_case("true");
    }
    let next_token = if is_truncated {
        extract_xml_tag(xml, "NextContinuationToken")
            .or_else(|| extract_xml_tag(xml, "NextMarker"))
            .map(|m| xml_unescape(m.trim()))
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    let mut objects = Vec::new();
    let mut rest = xml;
    while let Some(c_start) = rest.find("<Contents>") {
        let after_open = &rest[c_start + "<Contents>".len()..];
        let Some(c_end) = after_open.find("</Contents>") else {
            break;
        };
        let block = &after_open[..c_end];
        if let Some(raw_key) = extract_xml_tag(block, "Key") {
            let key = xml_unescape(raw_key);
            let size = extract_xml_tag(block, "Size")
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            // Prefer GCS `<Generation>` (`gen:<n>`) over `<ETag>` so CAS uses `x-goog-if-generation-match`!
            let etag = extract_xml_tag(block, "Generation")
                .map(|s| s.trim())
                .filter(|g| !g.is_empty() && g.bytes().all(|b| b.is_ascii_digit()))
                .map(|g| format!("gen:{g}"))
                .or_else(|| {
                    extract_xml_tag(block, "ETag")
                        .map(|s| normalize_etag(&xml_unescape(s)))
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or_default();
            let last_modified_ms = extract_xml_tag(block, "LastModified")
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s.trim()).ok())
                .map(|dt| dt.timestamp_millis());
            objects.push(ObjectMeta {
                key,
                size,
                etag,
                last_modified_ms,
            });
        }
        rest = &after_open[c_end + "</Contents>".len()..];
    }

    Ok(ParsedGcsList {
        objects,
        is_truncated,
        next_token,
        is_json: false,
    })
}

fn build_query_string(params: &[(&str, &str)]) -> String {
    params
        .iter()
        .map(|(k, v)| format!("{}={}", sigv4_uri_encode(k, true), sigv4_uri_encode(v, true)))
        .collect::<Vec<_>>()
        .join("&")
}

impl GcsObjectStore {
    pub fn new(mut config: GcsConfig) -> Result<Self> {
        validate_container_or_bucket_name("GcsObjectStore", &config.bucket)?;
        let endpoint = parse_endpoint(&config.endpoint)?;
        let normalized_prefix = config.prefix.trim_matches('/').to_string();
        if !normalized_prefix.is_empty() {
            let _ = validate_prefix(&normalized_prefix)?;
        }
        if let Some(ref kms) = config.kms_key_name {
            config.kms_key_name =
                Some(validate_http_header_value("GcsObjectStore", "kms_key_name", kms)?);
        }
        config.tenant_kms_keys =
            validate_and_normalize_tenant_kms_map("GcsObjectStore", &config.tenant_kms_keys)?;
        if !config.tenant_kms_keys.is_empty() && config.kms_key_name.is_none() {
            return Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: "tenant_kms_keys on GcsConfig requires a default kms_key_name so shared and unmapped-tenant objects remain CMEK-encrypted".into(),
            });
        }
        match &config.auth {
            GcsAuth::BearerToken(t) if t.trim().is_empty() => {
                return Err(StorageError::ObjectStore {
                    backend: "GcsObjectStore",
                    detail: "GCS Bearer token cannot be empty".into(),
                });
            }
            GcsAuth::WorkloadIdentity { token_url } => {
                let _ = parse_endpoint(token_url)?;
            }
            GcsAuth::AuthorizedUserRefresh { token_uri, .. } => {
                let _ = parse_endpoint(token_uri)?;
            }
            GcsAuth::ServiceAccountJwt {
                client_email,
                private_key_pem,
                token_uri,
                ..
            } => {
                if client_email.trim().is_empty() {
                    return Err(StorageError::ObjectStore {
                        backend: "GcsObjectStore",
                        detail: "GCS service_account `client_email` cannot be empty".into(),
                    });
                }
                let _ = parse_endpoint(token_uri)?;
                let _ = ParsedRsaPrivateKey::from_pem(private_key_pem)?;
            }
            _ => {}
        }

        let _guard = s3_http_runtime().enter();
        let connect_timeout = config.timeout.min(DEFAULT_OBJECT_STORE_CONNECT_TIMEOUT);
        let client = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(config.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .tcp_nodelay(true)
            .tcp_keepalive(OBJECT_STORE_TCP_KEEPALIVE)
            .pool_max_idle_per_host(object_store_pool_max_idle_per_host(
                crate::sizing::effective_container_memory_mib(),
            ))
            .pool_idle_timeout(OBJECT_STORE_POOL_IDLE_TIMEOUT)
            .build()
            .map_err(|e| StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: format!("failed to build HTTP client: {e}"),
            })?;

        Ok(Self {
            config,
            endpoint,
            normalized_prefix,
            client,
            token_cache: Mutex::new(None),
            circuit_breaker: ObjectStoreCircuitBreaker::from_env(),
        })
    }

    pub fn config(&self) -> &GcsConfig {
        &self.config
    }

    fn resolve_kms_key_name<'a>(&'a self, norm: &str) -> Option<&'a str> {
        resolve_tenant_encryption_value(norm, &self.normalized_prefix, &self.config.tenant_kms_keys)
            .or(self.config.kms_key_name.as_deref())
    }

    fn full_key(&self, logical_key: &str) -> String {
        if self.normalized_prefix.is_empty() {
            logical_key.to_string()
        } else if logical_key.is_empty() {
            format!("{}/", self.normalized_prefix)
        } else {
            format!("{}/{logical_key}", self.normalized_prefix)
        }
    }

    fn strip_prefix(&self, full_key: &str) -> Option<String> {
        if self.normalized_prefix.is_empty() {
            return Some(full_key.to_string());
        }
        let with_slash = format!("{}/", self.normalized_prefix);
        full_key.strip_prefix(&with_slash).map(|s| s.to_string())
    }

    fn base_url(&self) -> String {
        format!(
            "{}://{}{}",
            self.endpoint.scheme, self.endpoint.host_authority, self.endpoint.base_path
        )
    }

    fn object_url(&self, full_key: &str) -> String {
        let bucket_enc = sigv4_uri_encode(&self.config.bucket, true);
        let key_enc = sigv4_uri_encode(full_key, false);
        format!("{}/{bucket_enc}/{key_enc}", self.base_url())
    }

    fn list_url(&self, json_api: bool, query: &str) -> String {
        let bucket_enc = sigv4_uri_encode(&self.config.bucket, true);
        let path = if json_api {
            format!("{}/storage/v1/b/{bucket_enc}/o", self.base_url())
        } else {
            format!("{}/{bucket_enc}", self.base_url())
        };
        if query.is_empty() {
            path
        } else {
            format!("{path}?{query}")
        }
    }

    fn resolve_bearer_token(&self) -> Result<String> {
        match &self.config.auth {
            GcsAuth::BearerToken(tok) => Ok(tok.trim().to_string()),
            GcsAuth::TokenFile(path) => {
                let raw = fs::read_to_string(path).map_err(|e| StorageError::ObjectStore {
                    backend: "GcsObjectStore",
                    detail: format!("failed to read GCS token file {}: {e}", path.display()),
                })?;
                let trimmed = raw.trim();
                if trimmed.starts_with('{') {
                    let val: serde_json::Value =
                        serde_json::from_str(trimmed).map_err(|e| StorageError::ObjectStore {
                            backend: "GcsObjectStore",
                            detail: format!("invalid JSON token file: {e}"),
                        })?;
                    val.get("access_token")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| StorageError::ObjectStore {
                            backend: "GcsObjectStore",
                            detail: "token file JSON missing `access_token`".into(),
                        })
                } else if !trimmed.is_empty() {
                    Ok(trimmed.to_string())
                } else {
                    Err(StorageError::ObjectStore {
                        backend: "GcsObjectStore",
                        detail: "GCS token file is empty".into(),
                    })
                }
            }
            GcsAuth::WorkloadIdentity { token_url } => {
                if let Ok(guard) = self.token_cache.lock() {
                    if let Some(ref cached) = *guard {
                        if std::time::Instant::now() < cached.expires_at {
                            return Ok(cached.token.clone());
                        }
                    }
                }
                let url = token_url.clone();
                let client = self.client.clone();
                let (token, ttl) = run_s3_async(async move {
                    let resp = client
                        .get(&url)
                        .header("Metadata-Flavor", "Google")
                        .send()
                        .await
                        .map_err(|e| StorageError::ObjectStore {
                            backend: "GcsObjectStore",
                            detail: format!("GCP Workload Identity metadata request failed: {e}"),
                        })?;
                    let status = resp.status().as_u16();
                    let body = resp.bytes().await.map_err(|e| StorageError::ObjectStore {
                        backend: "GcsObjectStore",
                        detail: format!("failed reading metadata token body: {e}"),
                    })?;
                    if !(200..=299).contains(&status) {
                        return Err(StorageError::ObjectStore {
                            backend: "GcsObjectStore",
                            detail: format!(
                                "GCP Workload Identity metadata server returned HTTP {status}: {}",
                                String::from_utf8_lossy(&body)
                            ),
                        });
                    }
                    parse_oauth_token_response("GcsObjectStore", &body)
                })?;
                if let Ok(mut guard) = self.token_cache.lock() {
                    *guard = Some(CachedBearerToken {
                        token: token.clone(),
                        expires_at: std::time::Instant::now() + ttl,
                    });
                }
                Ok(token)
            }
            GcsAuth::AuthorizedUserRefresh {
                token_uri,
                client_id,
                client_secret,
                refresh_token,
            } => {
                if let Ok(guard) = self.token_cache.lock() {
                    if let Some(ref cached) = *guard {
                        if std::time::Instant::now() < cached.expires_at {
                            return Ok(cached.token.clone());
                        }
                    }
                }
                let url = token_uri.clone();
                let form_body = build_query_string(&[
                    ("grant_type", "refresh_token"),
                    ("client_id", client_id.as_str()),
                    ("client_secret", client_secret.as_str()),
                    ("refresh_token", refresh_token.as_str()),
                ]);
                let client = self.client.clone();
                let (token, ttl) = run_s3_async(async move {
                    let resp = client
                        .post(&url)
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(form_body)
                        .send()
                        .await
                        .map_err(|e| StorageError::ObjectStore {
                            backend: "GcsObjectStore",
                            detail: format!("GCP ADC token refresh request failed: {e}"),
                        })?;
                    let status = resp.status().as_u16();
                    let body = resp.bytes().await.map_err(|e| StorageError::ObjectStore {
                        backend: "GcsObjectStore",
                        detail: format!("failed reading ADC refresh response: {e}"),
                    })?;
                    if !(200..=299).contains(&status) {
                        return Err(StorageError::ObjectStore {
                            backend: "GcsObjectStore",
                            detail: format!(
                                "GCP ADC token refresh failed with HTTP {status}: {}",
                                String::from_utf8_lossy(&body)
                            ),
                        });
                    }
                    parse_oauth_token_response("GcsObjectStore", &body)
                })?;
                if let Ok(mut guard) = self.token_cache.lock() {
                    *guard = Some(CachedBearerToken {
                        token: token.clone(),
                        expires_at: std::time::Instant::now() + ttl,
                    });
                }
                Ok(token)
            }
            GcsAuth::ServiceAccountJwt {
                client_email,
                private_key_pem,
                private_key_id,
                token_uri,
            } => {
                if let Ok(guard) = self.token_cache.lock() {
                    if let Some(ref cached) = *guard {
                        if std::time::Instant::now() < cached.expires_at {
                            return Ok(cached.token.clone());
                        }
                    }
                }
                let now_secs = chrono::Utc::now().timestamp();
                let assertion = mint_gcs_service_account_jwt(
                    client_email,
                    private_key_pem,
                    private_key_id.as_deref(),
                    token_uri,
                    now_secs,
                )?;
                let url = token_uri.clone();
                let form_body = build_query_string(&[
                    ("grant_type", GCS_JWT_GRANT_TYPE),
                    ("assertion", assertion.as_str()),
                ]);
                let client = self.client.clone();
                let (token, ttl) = run_s3_async(async move {
                    let resp = client
                        .post(&url)
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(form_body)
                        .send()
                        .await
                        .map_err(|e| StorageError::ObjectStore {
                            backend: "GcsObjectStore",
                            detail: format!(
                                "GCP service_account JWT token exchange failed: {}",
                                e.without_url()
                            ),
                        })?;
                    let status = resp.status().as_u16();
                    let body = resp.bytes().await.map_err(|e| StorageError::ObjectStore {
                        backend: "GcsObjectStore",
                        detail: format!(
                            "failed reading service_account JWT token response: {}",
                            e.without_url()
                        ),
                    })?;
                    if !(200..=299).contains(&status) {
                        return Err(StorageError::ObjectStore {
                            backend: "GcsObjectStore",
                            detail: format!(
                                "GCP service_account JWT token exchange failed with HTTP {status}: {}",
                                String::from_utf8_lossy(&body)
                            ),
                        });
                    }
                    parse_oauth_token_response("GcsObjectStore", &body)
                })?;
                if let Ok(mut guard) = self.token_cache.lock() {
                    *guard = Some(CachedBearerToken {
                        token: token.clone(),
                        expires_at: std::time::Instant::now() + ttl,
                    });
                }
                Ok(token)
            }
        }
    }

    fn execute_bearer(
        &self,
        method: reqwest::Method,
        url: String,
        extra_headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Result<(u16, reqwest::header::HeaderMap, Vec<u8>)> {
        let max_attempts = self.config.max_attempts.max(1);
        let timeout_override = if body.len() >= LARGE_UPLOAD_TIMEOUT_THRESHOLD_BYTES {
            Some(self.config.timeout.max(LARGE_UPLOAD_MIN_TIMEOUT))
        } else {
            None
        };

        let is_probe = self.circuit_breaker.allow_request("GcsObjectStore")?;
        let cb_guard = BreakerProbeGuard::new(&self.circuit_breaker, is_probe);
        let op_deadline = operation_retry_deadline(self.config.timeout, timeout_override);

        let is_refreshable = !matches!(self.config.auth, GcsAuth::BearerToken(_));
        let mut auth_refreshed = false;
        let mut attempt = 0usize;

        while attempt < max_attempts {
            let token = self.resolve_bearer_token()?;
            let auth_hdr = format!("Bearer {token}");
            let client = self.client.clone();
            let method_cl = method.clone();
            let url_cl = url.clone();
            let extra_owned: Vec<(String, String)> = extra_headers
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            let attempt_body = body.clone();

            let send_res = run_s3_async(async move {
                let mut req = client
                    .request(method_cl, &url_cl)
                    .header("authorization", auth_hdr);
                if let Some(t) = timeout_override {
                    req = req.timeout(t);
                }
                for (k, v) in extra_owned {
                    req = req.header(k, v);
                }
                if !attempt_body.is_empty() {
                    req = req.body(attempt_body);
                }
                let resp = match req.send().await {
                    Ok(r) => r,
                    Err(e) => {
                        let retryable = is_retryable_reqwest_error(&e);
                        return Err((
                            retryable,
                            StorageError::ObjectStore {
                                backend: "GcsObjectStore",
                                detail: format!("GCS HTTP request failed: {}", e.without_url()),
                            },
                        ));
                    }
                };
                let status = resp.status().as_u16();
                let headers = resp.headers().clone();
                let bytes = match resp.bytes().await {
                    Ok(b) => b.to_vec(),
                    Err(e) => {
                        let retryable = is_retryable_reqwest_error(&e);
                        return Err((
                            retryable,
                            StorageError::ObjectStore {
                                backend: "GcsObjectStore",
                                detail: format!(
                                    "failed reading GCS HTTP response body: {}",
                                    e.without_url()
                                ),
                            },
                        ));
                    }
                };
                Ok((status, headers, bytes))
            });

            match send_res {
                Ok((status, headers, resp_body)) => {
                    if status == 401 {
                        if let Ok(mut guard) = self.token_cache.lock() {
                            if guard.as_ref().is_some_and(|c| c.token == token) {
                                *guard = None;
                            }
                        }
                        if is_refreshable && !auth_refreshed {
                            auth_refreshed = true;
                            tracing::warn!(
                                backend = "GcsObjectStore",
                                method = %method,
                                "refreshing expired GCS bearer token on 401 and retrying once"
                            );
                            continue;
                        }
                    }
                    if attempt + 1 < max_attempts
                        && is_retryable_http_status(status)
                        && std::time::Instant::now() < op_deadline
                    {
                        let ra = parse_retry_after_secs(&headers);
                        let delay = compute_retry_backoff(
                            attempt,
                            self.config.retry_base_delay,
                            &url,
                            ra,
                        );
                        let remaining = op_deadline.saturating_duration_since(std::time::Instant::now());
                        if !remaining.is_zero() {
                            let sleep_for = delay.min(remaining);
                            tracing::warn!(
                                backend = "GcsObjectStore",
                                method = %method,
                                status,
                                attempt = attempt + 1,
                                max_attempts,
                                delay_ms = sleep_for.as_millis() as u64,
                                "retrying transient GCS HTTP error"
                            );
                            sleep_retry_backoff(sleep_for);
                            attempt += 1;
                            continue;
                        }
                    }
                    if status >= 500 {
                        cb_guard.record_outage_failure();
                    } else {
                        cb_guard.record_success();
                    }
                    return Ok((status, headers, resp_body));
                }
                Err((retryable, err)) => {
                    if attempt + 1 < max_attempts
                        && retryable
                        && std::time::Instant::now() < op_deadline
                    {
                        let delay = compute_retry_backoff(
                            attempt,
                            self.config.retry_base_delay,
                            &url,
                            None,
                        );
                        let remaining = op_deadline.saturating_duration_since(std::time::Instant::now());
                        if !remaining.is_zero() {
                            let sleep_for = delay.min(remaining);
                            tracing::warn!(
                                backend = "GcsObjectStore",
                                method = %method,
                                attempt = attempt + 1,
                                max_attempts,
                                delay_ms = sleep_for.as_millis() as u64,
                                error = %err,
                                "retrying transient GCS transport error"
                            );
                            sleep_retry_backoff(sleep_for);
                            attempt += 1;
                            continue;
                        }
                    }
                    cb_guard.record_outage_failure();
                    return Err(err);
                }
            }
        }
        unreachable!("max_attempts >= 1 guarantees loop returns")
    }

    fn execute_bearer_get_to_path(
        &self,
        url: String,
        dest: &Path,
    ) -> Result<(u16, reqwest::header::HeaderMap, StreamDownloadOutcome)> {
        let max_attempts = self.config.max_attempts.max(1);
        let timeout_override = Some(self.config.timeout.max(LARGE_UPLOAD_MIN_TIMEOUT));

        let is_probe = self.circuit_breaker.allow_request("GcsObjectStore")?;
        let cb_guard = BreakerProbeGuard::new(&self.circuit_breaker, is_probe);
        let op_deadline = operation_retry_deadline(self.config.timeout, timeout_override);

        let is_refreshable = !matches!(self.config.auth, GcsAuth::BearerToken(_));
        let mut auth_refreshed = false;
        let mut attempt = 0usize;

        while attempt < max_attempts {
            let token = self.resolve_bearer_token()?;
            let auth_hdr = format!("Bearer {token}");
            let client = self.client.clone();
            let url_cl = url.clone();
            let dest_owned = dest.to_path_buf();

            let send_res = run_s3_async(async move {
                let mut req = client
                    .request(reqwest::Method::GET, &url_cl)
                    .header("authorization", auth_hdr);
                if let Some(t) = timeout_override {
                    req = req.timeout(t);
                }
                let resp = match req.send().await {
                    Ok(r) => r,
                    Err(e) => {
                        let retryable = is_retryable_reqwest_error(&e);
                        return Err((
                            retryable,
                            StorageError::ObjectStore {
                                backend: "GcsObjectStore",
                                detail: format!("GCS HTTP request failed: {}", e.without_url()),
                            },
                        ));
                    }
                };
                stream_reqwest_response_to_path(resp, &dest_owned, "GcsObjectStore", "").await
            });

            match send_res {
                Ok((status, headers, outcome)) => {
                    if status == 401 {
                        if let Ok(mut guard) = self.token_cache.lock() {
                            if guard.as_ref().is_some_and(|c| c.token == token) {
                                *guard = None;
                            }
                        }
                        if is_refreshable && !auth_refreshed {
                            auth_refreshed = true;
                            tracing::warn!(
                                backend = "GcsObjectStore",
                                method = "GET",
                                "refreshing expired GCS bearer token on 401 and retrying streaming GET once"
                            );
                            continue;
                        }
                    }
                    if attempt + 1 < max_attempts
                        && is_retryable_http_status(status)
                        && std::time::Instant::now() < op_deadline
                    {
                        let ra = parse_retry_after_secs(&headers);
                        let delay = compute_retry_backoff(
                            attempt,
                            self.config.retry_base_delay,
                            &url,
                            ra,
                        );
                        let remaining =
                            op_deadline.saturating_duration_since(std::time::Instant::now());
                        if !remaining.is_zero() {
                            let sleep_for = delay.min(remaining);
                            tracing::warn!(
                                backend = "GcsObjectStore",
                                method = "GET",
                                status,
                                attempt = attempt + 1,
                                max_attempts,
                                delay_ms = sleep_for.as_millis() as u64,
                                "retrying transient GCS streaming GET error"
                            );
                            sleep_retry_backoff(sleep_for);
                            attempt += 1;
                            continue;
                        }
                    }
                    if status >= 500 {
                        cb_guard.record_outage_failure();
                    } else {
                        cb_guard.record_success();
                    }
                    return Ok((status, headers, outcome));
                }
                Err((retryable, err)) => {
                    if attempt + 1 < max_attempts
                        && retryable
                        && std::time::Instant::now() < op_deadline
                    {
                        let delay = compute_retry_backoff(
                            attempt,
                            self.config.retry_base_delay,
                            &url,
                            None,
                        );
                        let remaining =
                            op_deadline.saturating_duration_since(std::time::Instant::now());
                        if !remaining.is_zero() {
                            let sleep_for = delay.min(remaining);
                            tracing::warn!(
                                backend = "GcsObjectStore",
                                method = "GET",
                                attempt = attempt + 1,
                                max_attempts,
                                delay_ms = sleep_for.as_millis() as u64,
                                error = %err,
                                "retrying transient GCS streaming GET transport error"
                            );
                            sleep_retry_backoff(sleep_for);
                            attempt += 1;
                            continue;
                        }
                    }
                    cb_guard.record_outage_failure();
                    return Err(err);
                }
            }
        }
        unreachable!("max_attempts >= 1 guarantees loop returns")
    }
}

impl ObjectStore for GcsObjectStore {
    fn head(&self, key: &str) -> Result<ObjectMeta> {
        let norm = validate_object_key(key)?;
        let full = self.full_key(&norm);
        let url = self.object_url(&full);
        let (status, headers, body) =
            self.execute_bearer(reqwest::Method::HEAD, url, &[], Vec::new())?;
        match status {
            200..=299 => {
                let size = headers
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .ok_or_else(|| StorageError::ObjectStore {
                        backend: "GcsObjectStore",
                        detail: format!("HEAD {norm} missing valid Content-Length header"),
                    })?;
                let etag = parse_gcs_header_etag_or_gen(&headers).unwrap_or_default();
                let last_modified_ms = parse_http_last_modified(&headers);
                Ok(ObjectMeta {
                    key: norm,
                    size,
                    etag,
                    last_modified_ms,
                })
            }
            404 => Err(StorageError::NotFound { key: norm }),
            code => Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: format!(
                    "HEAD {norm} failed with HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            }),
        }
    }

    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        let norm = validate_object_key(key)?;
        if len == 0 {
            return Ok(Vec::new());
        }
        let end_inclusive = offset
            .checked_add((len as u64) - 1)
            .ok_or_else(|| StorageError::Corrupt {
                kind: "GcsObjectStore",
                detail: format!("range overflow for {norm}: offset={offset} len={len}"),
            })?;
        let full = self.full_key(&norm);
        let url = self.object_url(&full);
        let range_val = format!("bytes={offset}-{end_inclusive}");
        let (status, _headers, body) = self.execute_bearer(
            reqwest::Method::GET,
            url,
            &[("range", &range_val)],
            Vec::new(),
        )?;
        match status {
            206 => {
                if body.len() != len {
                    // P0-07: An HTTP short range response is an uncertain transport/storage
                    // failure, NEVER definitive evidence that the stored object is corrupt.
                    return Err(StorageError::ObjectStore {
                        backend: "GcsObjectStore",
                        detail: format!(
                            "short HTTP 206 GET range {range_val} for {norm} returned {} bytes, expected {len}",
                            body.len()
                        ),
                    });
                }
                Ok(body)
            }
            200 => {
                let start = usize::try_from(offset).map_err(|_| StorageError::ObjectStore {
                    backend: "GcsObjectStore",
                    detail: format!("offset {offset} exceeds usize"),
                })?;
                let end = start.checked_add(len).ok_or_else(|| StorageError::ObjectStore {
                    backend: "GcsObjectStore",
                    detail: "range overflow".into(),
                })?;
                if end > body.len() {
                    return Err(StorageError::ObjectStore {
                        backend: "GcsObjectStore",
                        detail: format!(
                            "short HTTP 200 GET body len {} shorter than requested {start}..{end}",
                            body.len()
                        ),
                    });
                }
                Ok(body[start..end].to_vec())
            }
            404 => Err(StorageError::NotFound { key: norm }),
            416 => Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: format!("HTTP 416 Range Not Satisfiable for {norm} ({range_val})"),
            }),
            code => Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: format!(
                    "GET range {norm} ({range_val}) failed with HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            }),
        }
    }

    fn get_all(&self, key: &str) -> Result<Vec<u8>> {
        let norm = validate_object_key(key)?;
        let full = self.full_key(&norm);
        let url = self.object_url(&full);
        let (status, _headers, body) =
            self.execute_bearer(reqwest::Method::GET, url, &[], Vec::new())?;
        match status {
            200..=299 => Ok(body),
            404 => Err(StorageError::NotFound { key: norm }),
            code => Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: format!(
                    "GET {norm} failed with HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            }),
        }
    }

    fn download_to_path(&self, key: &str, dest: &Path) -> Result<(u64, String)> {
        let norm = validate_object_key(key)?;
        let full = self.full_key(&norm);
        let url = self.object_url(&full);
        let (status, _headers, outcome) = self.execute_bearer_get_to_path(url, dest)?;
        match (status, outcome) {
            (200..=299, StreamDownloadOutcome::Downloaded { bytes, sha256 }) => Ok((bytes, sha256)),
            (404, _) => Err(StorageError::NotFound { key: norm }),
            (code, StreamDownloadOutcome::ErrorBody(body)) => Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: format!(
                    "GET {norm} failed with HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            }),
            (code, _) => Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: format!("GET {norm} failed with unexpected HTTP {code}"),
            }),
        }
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<ObjectMeta> {
        let norm = validate_object_key(key)?;
        let full = self.full_key(&norm);
        let url = self.object_url(&full);
        let mut extra_headers: Vec<(&str, &str)> =
            vec![("content-type", "application/octet-stream")];
        if let Some(kms) = self.resolve_kms_key_name(&norm) {
            extra_headers.push(("x-goog-encryption-kms-key-name", kms));
        }
        let (status, headers, body) =
            self.execute_bearer(reqwest::Method::PUT, url, &extra_headers, data.to_vec())?;
        match status {
            200..=299 => {
                let etag = parse_gcs_header_etag_or_gen(&headers)
                    .unwrap_or_else(|| hex_encode(&sha256(data)));
                Ok(ObjectMeta {
                    key: norm,
                    size: data.len() as u64,
                    etag,
                    last_modified_ms: Some(now_unix_ms()),
                })
            }
            code => Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: format!(
                    "PUT {norm} failed with HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            }),
        }
    }

    fn put_if_match(
        &self,
        key: &str,
        data: &[u8],
        expected_etag: Option<&str>,
    ) -> Result<ObjectMeta> {
        let norm = validate_object_key(key)?;
        let full = self.full_key(&norm);
        let url = self.object_url(&full);
        let expected_norm = expected_etag.map(normalize_etag);

        // GCS XML API `PUT` supports `x-goog-if-generation-match` and does NOT support `If-Match`.
        let gen_val: String = match &expected_norm {
            None => "0".to_string(),
            Some(etag) => {
                let candidate = etag.strip_prefix("gen:").unwrap_or(etag.as_str()).trim();
                if !candidate.is_empty() && candidate.bytes().all(|b| b.is_ascii_digit()) {
                    candidate.to_string()
                } else {
                    // Fail closed with CasConflict rather than sending unsupported `If-Match`!
                    let actual = self.head(&norm).ok().map(|m| m.etag);
                    return Err(StorageError::CasConflict {
                        key: norm,
                        expected: expected_norm,
                        actual,
                    });
                }
            }
        };

        let mut extra_headers: Vec<(&str, &str)> = vec![
            ("content-type", "application/octet-stream"),
            ("x-goog-if-generation-match", gen_val.as_str()),
        ];
        if let Some(kms) = self.resolve_kms_key_name(&norm) {
            extra_headers.push(("x-goog-encryption-kms-key-name", kms));
        }
        let (status, headers, body) =
            self.execute_bearer(reqwest::Method::PUT, url, &extra_headers, data.to_vec())?;
        match status {
            200..=299 => {
                let etag = parse_gcs_header_etag_or_gen(&headers)
                    .unwrap_or_else(|| hex_encode(&sha256(data)));
                Ok(ObjectMeta {
                    key: norm,
                    size: data.len() as u64,
                    etag,
                    last_modified_ms: Some(now_unix_ms()),
                })
            }
            409 | 412 => Err(StorageError::CasConflict {
                key: norm,
                expected: expected_norm,
                actual: parse_gcs_header_etag_or_gen(&headers),
            }),
            code => Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: format!(
                    "conditional PUT {norm} failed with HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            }),
        }
    }

    fn delete(&self, key: &str) -> Result<()> {
        let norm = validate_object_key(key)?;
        let full = self.full_key(&norm);
        let url = self.object_url(&full);
        let (status, _headers, body) =
            self.execute_bearer(reqwest::Method::DELETE, url, &[], Vec::new())?;
        match status {
            200..=299 | 404 => Ok(()),
            code => Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: format!(
                    "DELETE {norm} failed with HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            }),
        }
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        let prefix = validate_prefix(prefix)?;
        let full_prefix = self.full_key(prefix);
        let mut results = Vec::new();
        let mut next_token: Option<String> = None;
        let mut use_json_pagination = self.config.use_json_list;
        let max_pages = self.config.max_list_pages.max(1);
        let mut completed = false;

        for _ in 0..max_pages {
            let mut params: Vec<(&str, &str)> = Vec::new();
            if !self.config.use_json_list {
                params.push(("list-type", "2"));
            }
            if !full_prefix.is_empty() {
                params.push(("prefix", full_prefix.as_str()));
            }
            if let Some(ref tok) = next_token {
                let param_name = if use_json_pagination {
                    "pageToken"
                } else {
                    "continuation-token"
                };
                params.push((param_name, tok.as_str()));
            }
            let query = build_query_string(&params);
            let url = self.list_url(self.config.use_json_list, &query);
            let (status, headers, body) =
                self.execute_bearer(reqwest::Method::GET, url, &[], Vec::new())?;
            if !(200..=299).contains(&status) {
                return Err(StorageError::ObjectStore {
                    backend: "GcsObjectStore",
                    detail: format!(
                        "GCS list (prefix={prefix:?}) failed with HTTP {status}: {}",
                        String::from_utf8_lossy(&body)
                    ),
                });
            }

            let ct_is_json = headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.to_ascii_lowercase().contains("json"));
            let body_starts_json = body
                .iter()
                .copied()
                .find(|b| !b.is_ascii_whitespace())
                == Some(b'{');
            let parsed = if self.config.use_json_list || ct_is_json || body_starts_json {
                parse_gcs_list_json(&body)?
            } else {
                let xml = String::from_utf8_lossy(&body);
                parse_gcs_list_xml(&xml)?
            };
            use_json_pagination = parsed.is_json;

            for mut obj in parsed.objects {
                if let Some(logical_key) = self.strip_prefix(&obj.key) {
                    if !logical_key.is_empty() && logical_key.starts_with(prefix) {
                        obj.key = logical_key;
                        results.push(obj);
                    }
                }
            }

            if !parsed.is_truncated && parsed.next_token.is_none() {
                completed = true;
                break;
            }
            match parsed.next_token {
                Some(next) if Some(&next) != next_token.as_ref() => next_token = Some(next),
                _ => {
                    tracing::error!(
                        backend = "GcsObjectStore",
                        prefix,
                        fetched = results.len(),
                        "GCS list reported truncated response without advancing pagination token"
                    );
                    return Err(StorageError::ObjectStore {
                        backend: "GcsObjectStore",
                        detail: format!(
                            "GCS list (prefix={prefix:?}) reported truncated listing with missing or repeating pagination token after {} objects",
                            results.len()
                        ),
                    });
                }
            }
        }

        if !completed {
            tracing::error!(
                backend = "GcsObjectStore",
                prefix,
                max_pages,
                fetched = results.len(),
                "GCS list exceeded max pagination limit; refusing silently truncated listing"
            );
            return Err(StorageError::ObjectStore {
                backend: "GcsObjectStore",
                detail: format!(
                    "GCS list (prefix={prefix:?}) exceeded max pagination limit ({max_pages} pages, {} objects fetched); listing truncated",
                    results.len()
                ),
            });
        }

        results.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(results)
    }
}

// -----------------------------------------------------------------------------
// 2f. `AzureBlobObjectStore` (Pure-Rust SharedKey HMAC-SHA256 / SAS / Entra Bearer)
// -----------------------------------------------------------------------------

/// Authentication mode for pure-Rust Azure Blob Storage ([`AzureBlobObjectStore`]).
/// All account keys, SAS tokens, and bearer tokens are redacted in `Debug`.
#[derive(Clone)]
pub enum AzureAuth {
    /// Storage Account SharedKey (`Authorization: SharedKey <account>:<base64_hmac_sha256>`).
    SharedKey {
        account_name: String,
        account_key_base64: String,
    },
    /// Shared Access Signature query string (without leading `?`).
    SasToken(String),
    /// Static Entra ID / OAuth2 Bearer access token (`Authorization: Bearer <token>`).
    BearerToken(String),
    /// Azure Instance Metadata Service (IMDS) Managed Identity token endpoint
    /// (fetches with `Metadata: true` and caches until near expiry).
    ManagedIdentity { token_url: String },
    /// Azure AKS Workload Identity (reads projected OIDC JWT from `federated_token_file` and
    /// exchanges it at `{authority_host}/{tenant_id}/oauth2/v2.0/token` for an Entra ID
    /// `https://storage.azure.com/.default` Bearer token).
    WorkloadIdentity {
        tenant_id: String,
        client_id: String,
        federated_token_file: String,
        authority_host: String,
    },
}

impl std::fmt::Debug for AzureAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SharedKey { account_name, .. } => f
                .debug_struct("AzureAuth::SharedKey")
                .field("account_name", account_name)
                .field("account_key_base64", &"[REDACTED]")
                .finish(),
            Self::SasToken(_) => f.write_str("AzureAuth::SasToken([REDACTED])"),
            Self::BearerToken(_) => f.write_str("AzureAuth::BearerToken([REDACTED])"),
            Self::ManagedIdentity { token_url } => f
                .debug_struct("AzureAuth::ManagedIdentity")
                .field("token_url", token_url)
                .finish(),
            Self::WorkloadIdentity {
                tenant_id,
                client_id,
                federated_token_file,
                authority_host,
            } => f
                .debug_struct("AzureAuth::WorkloadIdentity")
                .field("tenant_id", tenant_id)
                .field("client_id", client_id)
                .field("federated_token_file", federated_token_file)
                .field("authority_host", authority_host)
                .finish(),
        }
    }
}

/// Configuration for pure-Rust [`AzureBlobObjectStore`].
#[derive(Clone)]
pub struct AzureBlobConfig {
    /// Blob endpoint URL, e.g. `https://<account>.blob.core.windows.net` or
    /// `http://127.0.0.1:10000/<account>` (Azurite emulator).
    pub endpoint: String,
    /// Storage account name (used for SharedKey canonicalization & default endpoint).
    pub account_name: String,
    /// Blob container name.
    pub container: String,
    /// Optional logical key prefix inside the container.
    pub prefix: String,
    /// Authentication mode (SharedKey, SAS token, Entra Bearer, or Managed Identity).
    pub auth: AzureAuth,
    /// Azure Storage REST API version (`x-ms-version`, default `"2023-11-03"`).
    pub api_version: String,
    /// Per-request HTTP timeout (default 30s; large uploads automatically bump to >= 300s).
    pub timeout: Duration,
    /// Maximum HTTP attempts on transient errors (`429`/`503`/`500`/`502`/`504`/connection reset, default `4`).
    pub max_attempts: usize,
    /// Exponential backoff base delay between transient HTTP retries (default `100ms`).
    pub retry_base_delay: Duration,
    /// Hard upper bound on `ListBlobs` pages before failing loudly with `StorageError::ObjectStore` (default `10_000`).
    pub max_list_pages: usize,
    /// Optional default Azure Blob Storage encryption scope (`x-ms-encryption-scope`).
    pub encryption_scope: Option<String>,
    /// Optional per-tenant encryption scope map (`tenant-id -> scope-name`).
    pub tenant_encryption_scopes: BTreeMap<String, String>,
}

impl std::fmt::Debug for AzureBlobConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AzureBlobConfig")
            .field("endpoint", &self.endpoint)
            .field("account_name", &self.account_name)
            .field("container", &self.container)
            .field("prefix", &self.prefix)
            .field("auth", &self.auth)
            .field("api_version", &self.api_version)
            .field("timeout", &self.timeout)
            .field("max_attempts", &self.max_attempts)
            .field("retry_base_delay", &self.retry_base_delay)
            .field("max_list_pages", &self.max_list_pages)
            .field("encryption_scope", &self.encryption_scope)
            .field(
                "tenant_encryption_scopes_count",
                &self.tenant_encryption_scopes.len(),
            )
            .finish()
    }
}

impl AzureBlobConfig {
    pub fn new(
        endpoint: impl Into<String>,
        account_name: impl Into<String>,
        container: impl Into<String>,
        auth: AzureAuth,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            account_name: account_name.into(),
            container: container.into(),
            prefix: String::new(),
            auth,
            api_version: AZURE_STORAGE_API_VERSION.to_string(),
            timeout: Duration::from_secs(30),
            max_attempts: DEFAULT_OBJECT_STORE_MAX_ATTEMPTS,
            retry_base_delay: Duration::from_millis(DEFAULT_OBJECT_STORE_RETRY_BASE_MS),
            max_list_pages: MAX_S3_LIST_PAGES,
            encryption_scope: None,
            tenant_encryption_scopes: BTreeMap::new(),
        }
    }

    pub fn shared_key(
        account_name: impl Into<String>,
        container: impl Into<String>,
        account_key_base64: impl Into<String>,
    ) -> Self {
        let acct = account_name.into();
        let ep = format!("https://{acct}.blob.core.windows.net");
        Self::new(
            ep,
            acct.clone(),
            container,
            AzureAuth::SharedKey {
                account_name: acct,
                account_key_base64: account_key_base64.into(),
            },
        )
    }

    pub fn sas(
        account_name: impl Into<String>,
        container: impl Into<String>,
        sas_token: impl Into<String>,
    ) -> Self {
        let acct = account_name.into();
        let ep = format!("https://{acct}.blob.core.windows.net");
        Self::new(
            ep,
            acct,
            container,
            AzureAuth::SasToken(sas_token.into().trim_start_matches('?').to_string()),
        )
    }

    pub fn bearer(
        account_name: impl Into<String>,
        container: impl Into<String>,
        bearer_token: impl Into<String>,
    ) -> Self {
        let acct = account_name.into();
        let ep = format!("https://{acct}.blob.core.windows.net");
        Self::new(
            ep,
            acct,
            container,
            AzureAuth::BearerToken(bearer_token.into()),
        )
    }

    pub fn managed_identity(
        account_name: impl Into<String>,
        container: impl Into<String>,
    ) -> Self {
        let acct = account_name.into();
        let ep = format!("https://{acct}.blob.core.windows.net");
        Self::new(
            ep,
            acct,
            container,
            AzureAuth::ManagedIdentity {
                token_url: DEFAULT_AZURE_IMDS_TOKEN_URL.to_string(),
            },
        )
    }

    pub fn workload_identity(
        account_name: impl Into<String>,
        container: impl Into<String>,
        tenant_id: impl Into<String>,
        client_id: impl Into<String>,
        federated_token_file: impl Into<String>,
    ) -> Self {
        let acct = account_name.into();
        let ep = format!("https://{acct}.blob.core.windows.net");
        Self::new(
            ep,
            acct,
            container,
            AzureAuth::WorkloadIdentity {
                tenant_id: tenant_id.into(),
                client_id: client_id.into(),
                federated_token_file: federated_token_file.into(),
                authority_host: DEFAULT_AZURE_AUTHORITY_HOST.to_string(),
            },
        )
    }

    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }

    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_retry_config(mut self, max_attempts: usize, base_delay: Duration) -> Self {
        self.max_attempts = max_attempts.max(1);
        self.retry_base_delay = base_delay;
        self
    }

    pub fn with_max_list_pages(mut self, max_list_pages: usize) -> Self {
        self.max_list_pages = max_list_pages.max(1);
        self
    }

    pub fn with_encryption_scope(mut self, scope: impl Into<String>) -> Self {
        self.encryption_scope = Some(scope.into());
        self
    }

    pub fn with_tenant_encryption_scopes(
        mut self,
        tenant_scopes: BTreeMap<String, String>,
    ) -> Self {
        self.tenant_encryption_scopes = tenant_scopes;
        self
    }
}

/// Pure-Rust Azure Blob Storage SharedKey (`HMAC-SHA256`) request signer per Microsoft REST API
/// specification (`x-ms-version >= 2015-02-21`: zero `Content-Length` is signed as empty string).
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_azure_shared_key(
    method: &str,
    account_name: &str,
    account_key: &[u8],
    canonical_path: &str,
    query_params: &[(&str, &str)],
    content_length: Option<u64>,
    content_type: &str,
    if_match: &str,
    if_none_match: &str,
    x_ms_headers: &[(&str, &str)],
) -> (String, String) {
    // Content-Length MUST be empty for 0-byte requests in x-ms-version >= 2015-02-21.
    let content_len_str = match content_length {
        Some(n) if n > 0 => n.to_string(),
        _ => String::new(),
    };

    // CanonicalizedHeaders: lowercase `x-ms-*` headers sorted lexicographically, trimmed values.
    let mut xms_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in x_ms_headers {
        let lower = name.to_ascii_lowercase();
        if lower.starts_with("x-ms-") {
            xms_map
                .entry(lower)
                .or_default()
                .push(collapse_header_whitespace(value));
        }
    }
    let mut canonicalized_headers = String::new();
    for (name, vals) in &xms_map {
        canonicalized_headers.push_str(name);
        canonicalized_headers.push(':');
        canonicalized_headers.push_str(&vals.join(","));
        canonicalized_headers.push('\n');
    }

    // CanonicalizedResource: `/{account}{path}` + sorted `\n{param_lower}:{sorted_comma_values}`.
    let mut canonicalized_resource = format!("/{account_name}{canonical_path}");
    if !query_params.is_empty() {
        let mut qmap: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (k, v) in query_params {
            qmap.entry(k.to_ascii_lowercase())
                .or_default()
                .push((*v).to_string());
        }
        for (k, mut vals) in qmap {
            vals.sort();
            canonicalized_resource.push('\n');
            canonicalized_resource.push_str(&k);
            canonicalized_resource.push(':');
            canonicalized_resource.push_str(&vals.join(","));
        }
    }

    // Exact 12 standard lines + CanonicalizedHeaders + CanonicalizedResource.
    // Date is empty because `x-ms-date` is present in CanonicalizedHeaders.
    // Range is empty because `x-ms-range` is present in CanonicalizedHeaders.
    let string_to_sign = format!(
        "{method}\n\n\n{content_len_str}\n\n{content_type}\n\n\n{if_match}\n{if_none_match}\n\n\n{canonicalized_headers}{canonicalized_resource}"
    );
    let sig_b64 = base64_encode(&hmac_sha256(account_key, string_to_sign.as_bytes()));
    let authorization = format!("SharedKey {account_name}:{sig_b64}");
    (authorization, string_to_sign)
}

#[derive(Debug, Default)]
struct ParsedAzureBlobList {
    objects: Vec<ObjectMeta>,
    next_marker: Option<String>,
}

fn parse_azure_list_blobs_xml(xml: &str) -> Result<ParsedAzureBlobList> {
    let mut out = ParsedAzureBlobList::default();
    if let Some(marker) = extract_xml_tag(xml, "NextMarker") {
        let decoded = xml_unescape(marker.trim());
        if !decoded.is_empty() {
            out.next_marker = Some(decoded);
        }
    }

    let mut rest = xml;
    while let Some(b_start) = rest.find("<Blob>") {
        let after_open = &rest[b_start + "<Blob>".len()..];
        let Some(b_end) = after_open.find("</Blob>") else {
            break;
        };
        let block = &after_open[..b_end];
        if let Some(raw_name) = extract_xml_tag(block, "Name") {
            let key = xml_unescape(raw_name);
            let props = extract_xml_tag(block, "Properties").unwrap_or(block);
            let size = extract_xml_tag(props, "Content-Length")
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let etag = extract_xml_tag(props, "Etag")
                .or_else(|| extract_xml_tag(props, "ETag"))
                .map(|s| normalize_etag(&xml_unescape(s)))
                .unwrap_or_default();
            let last_modified_ms = extract_xml_tag(props, "Last-Modified").and_then(|s| {
                let trimmed = s.trim();
                chrono::DateTime::parse_from_rfc2822(trimmed)
                    .or_else(|_| chrono::DateTime::parse_from_rfc3339(trimmed))
                    .ok()
                    .map(|dt| dt.timestamp_millis())
            });
            out.objects.push(ObjectMeta {
                key,
                size,
                etag,
                last_modified_ms,
            });
        }
        rest = &after_open[b_end + "</Blob>".len()..];
    }

    Ok(out)
}

/// Pure-Rust Azure Blob Storage `ObjectStore` over `reqwest` (`rustls-tls`, zero heavy Azure SDK,
/// zero `unsafe`), supporting SharedKey (`HMAC-SHA256`), SAS token, and Entra / Managed Identity
/// Bearer auth.
pub struct AzureBlobObjectStore {
    config: AzureBlobConfig,
    endpoint: ParsedEndpoint,
    normalized_prefix: String,
    decoded_shared_key: Option<Vec<u8>>,
    client: reqwest::Client,
    metadata_client: reqwest::Client,
    token_cache: Mutex<Option<CachedBearerToken>>,
    refresh_lock: Mutex<()>,
    circuit_breaker: ObjectStoreCircuitBreaker,
}

impl std::fmt::Debug for AzureBlobObjectStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AzureBlobObjectStore")
            .field("config", &self.config)
            .finish()
    }
}

impl AzureBlobObjectStore {
    pub fn new(mut config: AzureBlobConfig) -> Result<Self> {
        validate_container_or_bucket_name("AzureBlobObjectStore", &config.container)?;
        if config.account_name.trim().is_empty() {
            return Err(StorageError::ObjectStore {
                backend: "AzureBlobObjectStore",
                detail: "Azure storage account_name cannot be empty".into(),
            });
        }
        let endpoint = parse_endpoint(&config.endpoint)?;
        let normalized_prefix = config.prefix.trim_matches('/').to_string();
        if !normalized_prefix.is_empty() {
            let _ = validate_prefix(&normalized_prefix)?;
        }
        if let Some(ref scope) = config.encryption_scope {
            config.encryption_scope = Some(validate_http_header_value(
                "AzureBlobObjectStore",
                "encryption_scope",
                scope,
            )?);
        }
        config.tenant_encryption_scopes = validate_and_normalize_tenant_kms_map(
            "AzureBlobObjectStore",
            &config.tenant_encryption_scopes,
        )?;
        if !config.tenant_encryption_scopes.is_empty() && config.encryption_scope.is_none() {
            return Err(StorageError::ObjectStore {
                backend: "AzureBlobObjectStore",
                detail: "tenant_encryption_scopes on AzureBlobConfig requires a default encryption_scope so shared and unmapped-tenant objects remain encrypted under an explicit scope".into(),
            });
        }

        let decoded_shared_key = match &config.auth {
            AzureAuth::SharedKey {
                account_name,
                account_key_base64,
            } => {
                if account_name.trim().is_empty() {
                    return Err(StorageError::ObjectStore {
                        backend: "AzureBlobObjectStore",
                        detail: "SharedKey account_name cannot be empty".into(),
                    });
                }
                let decoded =
                    base64_decode(account_key_base64).map_err(|_| StorageError::ObjectStore {
                        backend: "AzureBlobObjectStore",
                        detail: "invalid Base64 Azure SharedKey account key".into(),
                    })?;
                if decoded.is_empty() {
                    return Err(StorageError::ObjectStore {
                        backend: "AzureBlobObjectStore",
                        detail: "Azure SharedKey account key cannot be empty".into(),
                    });
                }
                Some(decoded)
            }
            AzureAuth::SasToken(sas) if sas.trim().trim_start_matches('?').is_empty() => {
                return Err(StorageError::ObjectStore {
                    backend: "AzureBlobObjectStore",
                    detail: "Azure SAS token cannot be empty".into(),
                });
            }
            AzureAuth::BearerToken(tok) if tok.trim().is_empty() => {
                return Err(StorageError::ObjectStore {
                    backend: "AzureBlobObjectStore",
                    detail: "Azure Bearer token cannot be empty".into(),
                });
            }
            AzureAuth::ManagedIdentity { token_url } => {
                let _ = parse_endpoint(token_url)?;
                None
            }
            AzureAuth::WorkloadIdentity {
                tenant_id,
                client_id,
                federated_token_file,
                authority_host,
            } => {
                let _ = validate_azure_tenant_id("AzureBlobObjectStore", tenant_id)?;
                let _ = validate_http_header_value("AzureBlobObjectStore", "client_id", client_id)?;
                if federated_token_file.trim().is_empty() || federated_token_file.contains('\0') {
                    return Err(StorageError::ObjectStore {
                        backend: "AzureBlobObjectStore",
                        detail: "Azure Workload Identity federated_token_file is invalid".into(),
                    });
                }
                validate_azure_authority_host("AzureBlobObjectStore", authority_host)?;
                None
            }
            _ => None,
        };

        let _guard = s3_http_runtime().enter();
        let connect_timeout = config.timeout.min(DEFAULT_OBJECT_STORE_CONNECT_TIMEOUT);
        let client = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(config.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .tcp_nodelay(true)
            .tcp_keepalive(OBJECT_STORE_TCP_KEEPALIVE)
            .pool_max_idle_per_host(object_store_pool_max_idle_per_host(
                crate::sizing::effective_container_memory_mib(),
            ))
            .pool_idle_timeout(OBJECT_STORE_POOL_IDLE_TIMEOUT)
            .build()
            .map_err(|e| StorageError::ObjectStore {
                backend: "AzureBlobObjectStore",
                detail: format!("failed to build HTTP client: {e}"),
            })?;
        let metadata_client = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(config.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .pool_max_idle_per_host(8)
            .build()
            .map_err(|e| StorageError::ObjectStore {
                backend: "AzureBlobObjectStore",
                detail: format!("failed to build metadata HTTP client: {e}"),
            })?;

        Ok(Self {
            config,
            endpoint,
            normalized_prefix,
            decoded_shared_key,
            client,
            metadata_client,
            token_cache: Mutex::new(None),
            refresh_lock: Mutex::new(()),
            circuit_breaker: ObjectStoreCircuitBreaker::from_env(),
        })
    }

    pub fn config(&self) -> &AzureBlobConfig {
        &self.config
    }

    fn resolve_encryption_scope<'a>(&'a self, norm: &str) -> Option<&'a str> {
        resolve_tenant_encryption_value(
            norm,
            &self.normalized_prefix,
            &self.config.tenant_encryption_scopes,
        )
        .or(self.config.encryption_scope.as_deref())
    }

    fn full_key(&self, logical_key: &str) -> String {
        if self.normalized_prefix.is_empty() {
            logical_key.to_string()
        } else if logical_key.is_empty() {
            format!("{}/", self.normalized_prefix)
        } else {
            format!("{}/{logical_key}", self.normalized_prefix)
        }
    }

    fn strip_prefix(&self, full_key: &str) -> Option<String> {
        if self.normalized_prefix.is_empty() {
            return Some(full_key.to_string());
        }
        let with_slash = format!("{}/", self.normalized_prefix);
        full_key.strip_prefix(&with_slash).map(|s| s.to_string())
    }

    fn build_target(&self, blob_full_key: Option<&str>, query_params: &[(&str, &str)]) -> (String, String) {
        let container_enc = sigv4_uri_encode(&self.config.container, true);
        let canonical_path = match blob_full_key {
            Some(k) => {
                let key_enc = sigv4_uri_encode(k, false);
                format!("{}/{container_enc}/{key_enc}", self.endpoint.base_path)
            }
            None => format!("{}/{container_enc}", self.endpoint.base_path),
        };
        let encoded_q = build_query_string(query_params);
        let combined_q = match (&self.config.auth, encoded_q.is_empty()) {
            (AzureAuth::SasToken(sas), true) => sas.trim_start_matches('?').to_string(),
            (AzureAuth::SasToken(sas), false) => {
                format!("{encoded_q}&{}", sas.trim_start_matches('?'))
            }
            (_, true) => String::new(),
            (_, false) => encoded_q,
        };
        let url = if combined_q.is_empty() {
            format!(
                "{}://{}{canonical_path}",
                self.endpoint.scheme, self.endpoint.host_authority
            )
        } else {
            format!(
                "{}://{}{canonical_path}?{combined_q}",
                self.endpoint.scheme, self.endpoint.host_authority
            )
        };
        (canonical_path, url)
    }

    fn resolve_imds_token(&self, token_url: &str) -> Result<String> {
        if let Ok(guard) = self.token_cache.lock() {
            if let Some(ref cached) = *guard {
                if std::time::Instant::now() < cached.expires_at {
                    return Ok(cached.token.clone());
                }
            }
        }
        let _refresh_guard = self.refresh_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(guard) = self.token_cache.lock() {
            if let Some(ref cached) = *guard {
                if std::time::Instant::now() < cached.expires_at {
                    return Ok(cached.token.clone());
                }
            }
        }
        let url = token_url.to_string();
        let client = if is_link_local_or_loopback_cred_url(&url) {
            self.metadata_client.clone()
        } else {
            self.client.clone()
        };
        let (token, ttl) = run_s3_async(async move {
            let resp = client
                .get(&url)
                .header("Metadata", "true")
                .send()
                .await
                .map_err(|e| StorageError::ObjectStore {
                    backend: "AzureBlobObjectStore",
                    detail: format!(
                        "Azure IMDS Managed Identity token request failed: {}",
                        e.without_url()
                    ),
                })?;
            let status = resp.status().as_u16();
            let body = resp.bytes().await.map_err(|e| StorageError::ObjectStore {
                backend: "AzureBlobObjectStore",
                detail: format!(
                    "failed reading Azure IMDS response body: {}",
                    e.without_url()
                ),
            })?;
            if !(200..=299).contains(&status) {
                return Err(StorageError::ObjectStore {
                    backend: "AzureBlobObjectStore",
                    detail: format!(
                        "Azure IMDS returned HTTP {status}: {}",
                        sanitize_error_body_snippet(&body)
                    ),
                });
            }
            parse_oauth_token_response("AzureBlobObjectStore", &body)
        })?;
        if let Ok(mut guard) = self.token_cache.lock() {
            *guard = Some(CachedBearerToken {
                token: token.clone(),
                expires_at: std::time::Instant::now() + ttl,
            });
        }
        Ok(token)
    }

    fn resolve_workload_identity_token(
        &self,
        tenant_id: &str,
        client_id: &str,
        federated_token_file: &str,
        authority_host: &str,
    ) -> Result<String> {
        if let Ok(guard) = self.token_cache.lock() {
            if let Some(ref cached) = *guard {
                if std::time::Instant::now() < cached.expires_at {
                    return Ok(cached.token.clone());
                }
            }
        }
        let _refresh_guard = self.refresh_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(guard) = self.token_cache.lock() {
            if let Some(ref cached) = *guard {
                if std::time::Instant::now() < cached.expires_at {
                    return Ok(cached.token.clone());
                }
            }
        }
        let assertion = read_bounded_token_file(
            "AzureBlobObjectStore",
            federated_token_file,
            "AZURE_FEDERATED_TOKEN_FILE",
        )?;
        let token_url = format!(
            "{}/{}/oauth2/v2.0/token",
            authority_host.trim_end_matches('/'),
            tenant_id.trim()
        );
        let form_body = build_query_string(&[
            ("grant_type", "client_credentials"),
            ("client_id", client_id.trim()),
            ("client_assertion_type", AZURE_CLIENT_ASSERTION_TYPE),
            ("client_assertion", assertion.as_str()),
            ("scope", AZURE_STORAGE_OAUTH_SCOPE),
        ]);
        let client = self.client.clone();
        let (token, ttl) = run_s3_async(async move {
            let resp = client
                .post(&token_url)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(form_body)
                .send()
                .await
                .map_err(|e| StorageError::ObjectStore {
                    backend: "AzureBlobObjectStore",
                    detail: format!(
                        "Azure AKS Workload Identity token exchange failed: {}",
                        e.without_url()
                    ),
                })?;
            let status = resp.status().as_u16();
            let body = resp.bytes().await.map_err(|e| StorageError::ObjectStore {
                backend: "AzureBlobObjectStore",
                detail: format!(
                    "failed reading Azure Workload Identity token response: {}",
                    e.without_url()
                ),
            })?;
            if !(200..=299).contains(&status) {
                return Err(StorageError::ObjectStore {
                    backend: "AzureBlobObjectStore",
                    detail: format!(
                        "Azure AKS Workload Identity token exchange returned HTTP {status}: {}",
                        sanitize_error_body_snippet(&body)
                    ),
                });
            }
            parse_oauth_token_response("AzureBlobObjectStore", &body)
        })?;
        if let Ok(mut guard) = self.token_cache.lock() {
            *guard = Some(CachedBearerToken {
                token: token.clone(),
                expires_at: std::time::Instant::now() + ttl,
            });
        }
        Ok(token)
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_azure(
        &self,
        method: reqwest::Method,
        blob_full_key: Option<&str>,
        query_params: &[(&str, &str)],
        content_type: Option<&str>,
        if_match: Option<&str>,
        if_none_match: Option<&str>,
        extra_xms: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Result<(u16, reqwest::header::HeaderMap, Vec<u8>)> {
        let (canonical_path, full_url) = self.build_target(blob_full_key, query_params);
        let max_attempts = self.config.max_attempts.max(1);
        let timeout_override = if body.len() >= LARGE_UPLOAD_TIMEOUT_THRESHOLD_BYTES {
            Some(self.config.timeout.max(LARGE_UPLOAD_MIN_TIMEOUT))
        } else {
            None
        };
        let is_probe = self.circuit_breaker.allow_request("AzureBlobObjectStore")?;
        let cb_guard = BreakerProbeGuard::new(&self.circuit_breaker, is_probe);
        let op_deadline = operation_retry_deadline(self.config.timeout, timeout_override);
        let is_refreshable = matches!(
            self.config.auth,
            AzureAuth::ManagedIdentity { .. } | AzureAuth::WorkloadIdentity { .. }
        );
        let mut auth_refreshed = false;
        let mut attempt = 0usize;

        while attempt < max_attempts {
            // Recompute fresh `x-ms-date` & SharedKey/IMDS/WorkloadIdentity auth on every attempt.
            let x_ms_date = chrono::Utc::now()
                .format("%a, %d %b %Y %H:%M:%S GMT")
                .to_string();

            let mut xms_headers: Vec<(&str, &str)> = Vec::with_capacity(extra_xms.len() + 2);
            xms_headers.push(("x-ms-date", x_ms_date.as_str()));
            xms_headers.push(("x-ms-version", self.config.api_version.as_str()));
            for &(k, v) in extra_xms {
                xms_headers.push((k, v));
            }

            let (auth_header, used_bearer_token): (Option<String>, Option<String>) =
                match &self.config.auth {
                    AzureAuth::SharedKey { account_name, .. } => {
                        let key = self.decoded_shared_key.as_deref().unwrap_or(&[]);
                        let clen = if method == reqwest::Method::PUT {
                            Some(body.len() as u64)
                        } else {
                            None
                        };
                        let (auth, _) = sign_azure_shared_key(
                            method.as_str(),
                            account_name,
                            key,
                            &canonical_path,
                            query_params,
                            clen,
                            content_type.unwrap_or(""),
                            if_match.unwrap_or(""),
                            if_none_match.unwrap_or(""),
                            &xms_headers,
                        );
                        (Some(auth), None)
                    }
                    AzureAuth::SasToken(_) => (None, None),
                    AzureAuth::BearerToken(tok) => {
                        (Some(format!("Bearer {}", tok.trim())), None)
                    }
                    AzureAuth::ManagedIdentity { token_url } => {
                        let tok = self.resolve_imds_token(token_url)?;
                        (Some(format!("Bearer {tok}")), Some(tok))
                    }
                    AzureAuth::WorkloadIdentity {
                        tenant_id,
                        client_id,
                        federated_token_file,
                        authority_host,
                    } => {
                        let tok = self.resolve_workload_identity_token(
                            tenant_id,
                            client_id,
                            federated_token_file,
                            authority_host,
                        )?;
                        (Some(format!("Bearer {tok}")), Some(tok))
                    }
                };

            let client = self.client.clone();
            let method_cl = method.clone();
            let full_url_cl = full_url.clone();
            let xms_owned: Vec<(String, String)> = xms_headers
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            let ct_owned = content_type.map(str::to_string);
            let im_owned = if_match.map(str::to_string);
            let inm_owned = if_none_match.map(str::to_string);
            let send_zero_cl = method == reqwest::Method::PUT && body.is_empty();
            // Never leak SAS tokens in HTTP error strings!
            let safe_path_for_err = canonical_path.clone();
            let attempt_body = body.clone();

            let send_res = run_s3_async(async move {
                let mut req = client.request(method_cl, &full_url_cl);
                if let Some(t) = timeout_override {
                    req = req.timeout(t);
                }
                if let Some(auth) = auth_header {
                    req = req.header("authorization", auth);
                }
                for (k, v) in xms_owned {
                    req = req.header(k, v);
                }
                if let Some(ct) = ct_owned {
                    req = req.header("content-type", ct);
                }
                if let Some(im) = im_owned {
                    req = req.header("if-match", im);
                }
                if let Some(inm) = inm_owned {
                    req = req.header("if-none-match", inm);
                }
                if send_zero_cl {
                    req = req.header("content-length", "0");
                }
                if !attempt_body.is_empty() {
                    req = req.body(attempt_body);
                }
                let resp = match req.send().await {
                    Ok(r) => r,
                    Err(e) => {
                        let retryable = is_retryable_reqwest_error(&e);
                        return Err((
                            retryable,
                            StorageError::ObjectStore {
                                backend: "AzureBlobObjectStore",
                                detail: format!(
                                    "Azure Blob HTTP request to {safe_path_for_err} failed: {}",
                                    e.without_url()
                                ),
                            },
                        ));
                    }
                };
                let status = resp.status().as_u16();
                let headers = resp.headers().clone();
                let bytes = match resp.bytes().await {
                    Ok(b) => b.to_vec(),
                    Err(e) => {
                        let retryable = is_retryable_reqwest_error(&e);
                        return Err((
                            retryable,
                            StorageError::ObjectStore {
                                backend: "AzureBlobObjectStore",
                                detail: format!(
                                    "failed reading Azure Blob HTTP response body for {safe_path_for_err}: {}",
                                    e.without_url()
                                ),
                            },
                        ));
                    }
                };
                Ok((status, headers, bytes))
            });

            match send_res {
                Ok((status, headers, resp_body)) => {
                    if status == 401 {
                        if let Some(ref failed_tok) = used_bearer_token {
                            if let Ok(mut guard) = self.token_cache.lock() {
                                if guard.as_ref().is_some_and(|c| &c.token == failed_tok) {
                                    *guard = None;
                                }
                            }
                        }
                        if is_refreshable && !auth_refreshed {
                            auth_refreshed = true;
                            tracing::warn!(
                                backend = "AzureBlobObjectStore",
                                method = %method,
                                path = %canonical_path,
                                "refreshing expired Azure Blob bearer token on 401 and retrying once"
                            );
                            continue;
                        }
                    }
                    if attempt + 1 < max_attempts
                        && is_retryable_http_status(status)
                        && std::time::Instant::now() < op_deadline
                    {
                        let ra = parse_retry_after_secs(&headers);
                        let delay = compute_retry_backoff(
                            attempt,
                            self.config.retry_base_delay,
                            &canonical_path,
                            ra,
                        );
                        let remaining = op_deadline.saturating_duration_since(std::time::Instant::now());
                        if !remaining.is_zero() {
                            let sleep_for = delay.min(remaining);
                            tracing::warn!(
                                backend = "AzureBlobObjectStore",
                                method = %method,
                                path = %canonical_path,
                                status,
                                attempt = attempt + 1,
                                max_attempts,
                                delay_ms = sleep_for.as_millis() as u64,
                                "retrying transient Azure Blob HTTP error"
                            );
                            sleep_retry_backoff(sleep_for);
                            attempt += 1;
                            continue;
                        }
                    }
                    if status >= 500 {
                        cb_guard.record_outage_failure();
                    } else {
                        cb_guard.record_success();
                    }
                    return Ok((status, headers, resp_body));
                }
                Err((retryable, err)) => {
                    if attempt + 1 < max_attempts
                        && retryable
                        && std::time::Instant::now() < op_deadline
                    {
                        let delay = compute_retry_backoff(
                            attempt,
                            self.config.retry_base_delay,
                            &canonical_path,
                            None,
                        );
                        let remaining = op_deadline.saturating_duration_since(std::time::Instant::now());
                        if !remaining.is_zero() {
                            let sleep_for = delay.min(remaining);
                            tracing::warn!(
                                backend = "AzureBlobObjectStore",
                                method = %method,
                                path = %canonical_path,
                                attempt = attempt + 1,
                                max_attempts,
                                delay_ms = sleep_for.as_millis() as u64,
                                error = %err,
                                "retrying transient Azure Blob transport error"
                            );
                            sleep_retry_backoff(sleep_for);
                            attempt += 1;
                            continue;
                        }
                    }
                    cb_guard.record_outage_failure();
                    return Err(err);
                }
            }
        }
        unreachable!("max_attempts >= 1 guarantees loop returns")
    }

    fn execute_azure_get_to_path(
        &self,
        blob_full_key: &str,
        dest: &Path,
    ) -> Result<(u16, reqwest::header::HeaderMap, StreamDownloadOutcome)> {
        let (canonical_path, full_url) = self.build_target(Some(blob_full_key), &[]);
        let max_attempts = self.config.max_attempts.max(1);
        let timeout_override = Some(self.config.timeout.max(LARGE_UPLOAD_MIN_TIMEOUT));
        let is_probe = self.circuit_breaker.allow_request("AzureBlobObjectStore")?;
        let cb_guard = BreakerProbeGuard::new(&self.circuit_breaker, is_probe);
        let op_deadline = operation_retry_deadline(self.config.timeout, timeout_override);
        let is_refreshable = matches!(
            self.config.auth,
            AzureAuth::ManagedIdentity { .. } | AzureAuth::WorkloadIdentity { .. }
        );
        let mut auth_refreshed = false;
        let mut attempt = 0usize;

        while attempt < max_attempts {
            let x_ms_date = chrono::Utc::now()
                .format("%a, %d %b %Y %H:%M:%S GMT")
                .to_string();
            let xms_headers: [(&str, &str); 2] = [
                ("x-ms-date", x_ms_date.as_str()),
                ("x-ms-version", self.config.api_version.as_str()),
            ];

            let (auth_header, used_bearer_token): (Option<String>, Option<String>) =
                match &self.config.auth {
                    AzureAuth::SharedKey { account_name, .. } => {
                        let key = self.decoded_shared_key.as_deref().unwrap_or(&[]);
                        let (auth, _) = sign_azure_shared_key(
                            reqwest::Method::GET.as_str(),
                            account_name,
                            key,
                            &canonical_path,
                            &[],
                            None,
                            "",
                            "",
                            "",
                            &xms_headers,
                        );
                        (Some(auth), None)
                    }
                    AzureAuth::SasToken(_) => (None, None),
                    AzureAuth::BearerToken(tok) => {
                        (Some(format!("Bearer {}", tok.trim())), None)
                    }
                    AzureAuth::ManagedIdentity { token_url } => {
                        let tok = self.resolve_imds_token(token_url)?;
                        (Some(format!("Bearer {tok}")), Some(tok))
                    }
                    AzureAuth::WorkloadIdentity {
                        tenant_id,
                        client_id,
                        federated_token_file,
                        authority_host,
                    } => {
                        let tok = self.resolve_workload_identity_token(
                            tenant_id,
                            client_id,
                            federated_token_file,
                            authority_host,
                        )?;
                        (Some(format!("Bearer {tok}")), Some(tok))
                    }
                };

            let client = self.client.clone();
            let full_url_cl = full_url.clone();
            let xms_owned: Vec<(String, String)> = xms_headers
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            let safe_path_for_err = canonical_path.clone();
            let dest_owned = dest.to_path_buf();

            let send_res = run_s3_async(async move {
                let mut req = client.request(reqwest::Method::GET, &full_url_cl);
                if let Some(t) = timeout_override {
                    req = req.timeout(t);
                }
                if let Some(auth) = auth_header {
                    req = req.header("authorization", auth);
                }
                for (k, v) in xms_owned {
                    req = req.header(k, v);
                }
                let resp = match req.send().await {
                    Ok(r) => r,
                    Err(e) => {
                        let retryable = is_retryable_reqwest_error(&e);
                        return Err((
                            retryable,
                            StorageError::ObjectStore {
                                backend: "AzureBlobObjectStore",
                                detail: format!(
                                    "Azure Blob HTTP request to {safe_path_for_err} failed: {}",
                                    e.without_url()
                                ),
                            },
                        ));
                    }
                };
                let err_suffix = format!(" for {safe_path_for_err}");
                stream_reqwest_response_to_path(
                    resp,
                    &dest_owned,
                    "AzureBlobObjectStore",
                    &err_suffix,
                )
                .await
            });

            match send_res {
                Ok((status, headers, outcome)) => {
                    if status == 401 {
                        if let Some(ref failed_tok) = used_bearer_token {
                            if let Ok(mut guard) = self.token_cache.lock() {
                                if guard.as_ref().is_some_and(|c| &c.token == failed_tok) {
                                    *guard = None;
                                }
                            }
                        }
                        if is_refreshable && !auth_refreshed {
                            auth_refreshed = true;
                            tracing::warn!(
                                backend = "AzureBlobObjectStore",
                                method = "GET",
                                path = %canonical_path,
                                "refreshing expired Azure Blob bearer token on 401 and retrying streaming GET once"
                            );
                            continue;
                        }
                    }
                    if attempt + 1 < max_attempts
                        && is_retryable_http_status(status)
                        && std::time::Instant::now() < op_deadline
                    {
                        let ra = parse_retry_after_secs(&headers);
                        let delay = compute_retry_backoff(
                            attempt,
                            self.config.retry_base_delay,
                            &canonical_path,
                            ra,
                        );
                        let remaining =
                            op_deadline.saturating_duration_since(std::time::Instant::now());
                        if !remaining.is_zero() {
                            let sleep_for = delay.min(remaining);
                            tracing::warn!(
                                backend = "AzureBlobObjectStore",
                                method = "GET",
                                path = %canonical_path,
                                status,
                                attempt = attempt + 1,
                                max_attempts,
                                delay_ms = sleep_for.as_millis() as u64,
                                "retrying transient Azure Blob streaming GET error"
                            );
                            sleep_retry_backoff(sleep_for);
                            attempt += 1;
                            continue;
                        }
                    }
                    if status >= 500 {
                        cb_guard.record_outage_failure();
                    } else {
                        cb_guard.record_success();
                    }
                    return Ok((status, headers, outcome));
                }
                Err((retryable, err)) => {
                    if attempt + 1 < max_attempts
                        && retryable
                        && std::time::Instant::now() < op_deadline
                    {
                        let delay = compute_retry_backoff(
                            attempt,
                            self.config.retry_base_delay,
                            &canonical_path,
                            None,
                        );
                        let remaining =
                            op_deadline.saturating_duration_since(std::time::Instant::now());
                        if !remaining.is_zero() {
                            let sleep_for = delay.min(remaining);
                            tracing::warn!(
                                backend = "AzureBlobObjectStore",
                                method = "GET",
                                path = %canonical_path,
                                attempt = attempt + 1,
                                max_attempts,
                                delay_ms = sleep_for.as_millis() as u64,
                                error = %err,
                                "retrying transient Azure Blob streaming GET transport error"
                            );
                            sleep_retry_backoff(sleep_for);
                            attempt += 1;
                            continue;
                        }
                    }
                    cb_guard.record_outage_failure();
                    return Err(err);
                }
            }
        }
        unreachable!("max_attempts >= 1 guarantees loop returns")
    }
}

impl ObjectStore for AzureBlobObjectStore {
    fn head(&self, key: &str) -> Result<ObjectMeta> {
        let norm = validate_object_key(key)?;
        let full = self.full_key(&norm);
        let (status, headers, body) = self.execute_azure(
            reqwest::Method::HEAD,
            Some(&full),
            &[],
            None,
            None,
            None,
            &[],
            Vec::new(),
        )?;
        match status {
            200..=299 => {
                let size = headers
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .ok_or_else(|| StorageError::ObjectStore {
                        backend: "AzureBlobObjectStore",
                        detail: format!("HEAD {norm} missing valid Content-Length header"),
                    })?;
                let etag = parse_header_etag(&headers).unwrap_or_default();
                let last_modified_ms = parse_http_last_modified(&headers);
                Ok(ObjectMeta {
                    key: norm,
                    size,
                    etag,
                    last_modified_ms,
                })
            }
            404 => Err(StorageError::NotFound { key: norm }),
            code => Err(StorageError::ObjectStore {
                backend: "AzureBlobObjectStore",
                detail: format!(
                    "HEAD {norm} failed with HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            }),
        }
    }

    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        let norm = validate_object_key(key)?;
        if len == 0 {
            return Ok(Vec::new());
        }
        let end_inclusive = offset
            .checked_add((len as u64) - 1)
            .ok_or_else(|| StorageError::Corrupt {
                kind: "AzureBlobObjectStore",
                detail: format!("range overflow for {norm}: offset={offset} len={len}"),
            })?;
        let full = self.full_key(&norm);
        let range_val = format!("bytes={offset}-{end_inclusive}");
        let (status, _headers, body) = self.execute_azure(
            reqwest::Method::GET,
            Some(&full),
            &[],
            None,
            None,
            None,
            &[("x-ms-range", &range_val)],
            Vec::new(),
        )?;
        match status {
            206 => {
                if body.len() != len {
                    // P0-07: An HTTP short range response is an uncertain transport/storage
                    // failure, NEVER definitive evidence that the stored object is corrupt.
                    return Err(StorageError::ObjectStore {
                        backend: "AzureBlobObjectStore",
                        detail: format!(
                            "short HTTP 206 GET x-ms-range {range_val} for {norm} returned {} bytes, expected {len}",
                            body.len()
                        ),
                    });
                }
                Ok(body)
            }
            200 => {
                let start = usize::try_from(offset).map_err(|_| StorageError::ObjectStore {
                    backend: "AzureBlobObjectStore",
                    detail: format!("offset {offset} exceeds usize"),
                })?;
                let end = start.checked_add(len).ok_or_else(|| StorageError::ObjectStore {
                    backend: "AzureBlobObjectStore",
                    detail: "range overflow".into(),
                })?;
                if end > body.len() {
                    return Err(StorageError::ObjectStore {
                        backend: "AzureBlobObjectStore",
                        detail: format!(
                            "short HTTP 200 GET body len {} shorter than requested {start}..{end}",
                            body.len()
                        ),
                    });
                }
                Ok(body[start..end].to_vec())
            }
            404 => Err(StorageError::NotFound { key: norm }),
            416 => Err(StorageError::ObjectStore {
                backend: "AzureBlobObjectStore",
                detail: format!("HTTP 416 Range Not Satisfiable for {norm} ({range_val})"),
            }),
            code => Err(StorageError::ObjectStore {
                backend: "AzureBlobObjectStore",
                detail: format!(
                    "GET range {norm} ({range_val}) failed with HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            }),
        }
    }

    fn get_all(&self, key: &str) -> Result<Vec<u8>> {
        let norm = validate_object_key(key)?;
        let full = self.full_key(&norm);
        let (status, _headers, body) = self.execute_azure(
            reqwest::Method::GET,
            Some(&full),
            &[],
            None,
            None,
            None,
            &[],
            Vec::new(),
        )?;
        match status {
            200..=299 => Ok(body),
            404 => Err(StorageError::NotFound { key: norm }),
            code => Err(StorageError::ObjectStore {
                backend: "AzureBlobObjectStore",
                detail: format!(
                    "GET {norm} failed with HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            }),
        }
    }

    fn download_to_path(&self, key: &str, dest: &Path) -> Result<(u64, String)> {
        let norm = validate_object_key(key)?;
        let full = self.full_key(&norm);
        let (status, _headers, outcome) = self.execute_azure_get_to_path(&full, dest)?;
        match (status, outcome) {
            (200..=299, StreamDownloadOutcome::Downloaded { bytes, sha256 }) => Ok((bytes, sha256)),
            (404, _) => Err(StorageError::NotFound { key: norm }),
            (code, StreamDownloadOutcome::ErrorBody(body)) => Err(StorageError::ObjectStore {
                backend: "AzureBlobObjectStore",
                detail: format!(
                    "GET {norm} failed with HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            }),
            (code, _) => Err(StorageError::ObjectStore {
                backend: "AzureBlobObjectStore",
                detail: format!("GET {norm} failed with unexpected HTTP {code}"),
            }),
        }
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<ObjectMeta> {
        let norm = validate_object_key(key)?;
        let full = self.full_key(&norm);
        let mut extra_xms: Vec<(&str, &str)> = vec![("x-ms-blob-type", "BlockBlob")];
        if let Some(scope) = self.resolve_encryption_scope(&norm) {
            extra_xms.push(("x-ms-encryption-scope", scope));
        }
        let (status, headers, body) = self.execute_azure(
            reqwest::Method::PUT,
            Some(&full),
            &[],
            Some("application/octet-stream"),
            None,
            None,
            &extra_xms,
            data.to_vec(),
        )?;
        match status {
            200..=299 => {
                let etag =
                    parse_header_etag(&headers).unwrap_or_else(|| hex_encode(&sha256(data)));
                Ok(ObjectMeta {
                    key: norm,
                    size: data.len() as u64,
                    etag,
                    last_modified_ms: Some(now_unix_ms()),
                })
            }
            code => Err(StorageError::ObjectStore {
                backend: "AzureBlobObjectStore",
                detail: format!(
                    "PUT BlockBlob {norm} failed with HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            }),
        }
    }

    fn put_if_match(
        &self,
        key: &str,
        data: &[u8],
        expected_etag: Option<&str>,
    ) -> Result<ObjectMeta> {
        let norm = validate_object_key(key)?;
        let full = self.full_key(&norm);
        let expected_norm = expected_etag.map(normalize_etag);
        let quoted_etag;
        let (if_match, if_none_match) = match &expected_norm {
            None => (None, Some("*")),
            Some(etag) => {
                quoted_etag = format!("\"{etag}\"");
                (Some(quoted_etag.as_str()), None)
            }
        };

        let mut extra_xms: Vec<(&str, &str)> = vec![("x-ms-blob-type", "BlockBlob")];
        if let Some(scope) = self.resolve_encryption_scope(&norm) {
            extra_xms.push(("x-ms-encryption-scope", scope));
        }
        let (status, headers, body) = self.execute_azure(
            reqwest::Method::PUT,
            Some(&full),
            &[],
            Some("application/octet-stream"),
            if_match,
            if_none_match,
            &extra_xms,
            data.to_vec(),
        )?;
        match status {
            200..=299 => {
                let etag =
                    parse_header_etag(&headers).unwrap_or_else(|| hex_encode(&sha256(data)));
                Ok(ObjectMeta {
                    key: norm,
                    size: data.len() as u64,
                    etag,
                    last_modified_ms: Some(now_unix_ms()),
                })
            }
            409 | 412 => Err(StorageError::CasConflict {
                key: norm,
                expected: expected_norm,
                actual: parse_header_etag(&headers),
            }),
            code => Err(StorageError::ObjectStore {
                backend: "AzureBlobObjectStore",
                detail: format!(
                    "conditional PUT BlockBlob {norm} failed with HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            }),
        }
    }

    fn delete(&self, key: &str) -> Result<()> {
        let norm = validate_object_key(key)?;
        let full = self.full_key(&norm);
        let (status, _headers, body) = self.execute_azure(
            reqwest::Method::DELETE,
            Some(&full),
            &[],
            None,
            None,
            None,
            &[],
            Vec::new(),
        )?;
        match status {
            200..=299 | 404 => Ok(()),
            code => Err(StorageError::ObjectStore {
                backend: "AzureBlobObjectStore",
                detail: format!(
                    "DELETE {norm} failed with HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            }),
        }
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        let prefix = validate_prefix(prefix)?;
        let full_prefix = self.full_key(prefix);
        let mut results = Vec::new();
        let mut marker: Option<String> = None;
        let max_pages = self.config.max_list_pages.max(1);
        let mut completed = false;

        for _ in 0..max_pages {
            let mut params: Vec<(&str, &str)> = vec![("restype", "container"), ("comp", "list")];
            if !full_prefix.is_empty() {
                params.push(("prefix", full_prefix.as_str()));
            }
            if let Some(ref m) = marker {
                params.push(("marker", m.as_str()));
            }

            let (status, _headers, body) = self.execute_azure(
                reqwest::Method::GET,
                None,
                &params,
                None,
                None,
                None,
                &[],
                Vec::new(),
            )?;
            if !(200..=299).contains(&status) {
                return Err(StorageError::ObjectStore {
                    backend: "AzureBlobObjectStore",
                    detail: format!(
                        "Azure ListBlobs (prefix={prefix:?}) failed with HTTP {status}: {}",
                        String::from_utf8_lossy(&body)
                    ),
                });
            }

            let xml = String::from_utf8_lossy(&body);
            let parsed = parse_azure_list_blobs_xml(&xml)?;
            for mut obj in parsed.objects {
                if let Some(logical_key) = self.strip_prefix(&obj.key) {
                    if !logical_key.is_empty() && logical_key.starts_with(prefix) {
                        obj.key = logical_key;
                        results.push(obj);
                    }
                }
            }

            match parsed.next_marker {
                None => {
                    completed = true;
                    break;
                }
                Some(next) if Some(&next) != marker.as_ref() => marker = Some(next),
                Some(_) => {
                    tracing::error!(
                        backend = "AzureBlobObjectStore",
                        prefix,
                        fetched = results.len(),
                        "Azure ListBlobs returned repeating NextMarker"
                    );
                    return Err(StorageError::ObjectStore {
                        backend: "AzureBlobObjectStore",
                        detail: format!(
                            "Azure ListBlobs (prefix={prefix:?}) returned repeating NextMarker after {} objects",
                            results.len()
                        ),
                    });
                }
            }
        }

        if !completed {
            tracing::error!(
                backend = "AzureBlobObjectStore",
                prefix,
                max_pages,
                fetched = results.len(),
                "Azure ListBlobs exceeded max pagination limit; refusing silently truncated listing"
            );
            return Err(StorageError::ObjectStore {
                backend: "AzureBlobObjectStore",
                detail: format!(
                    "Azure ListBlobs (prefix={prefix:?}) exceeded max pagination limit ({max_pages} pages, {} objects fetched); listing truncated",
                    results.len()
                ),
            });
        }

        results.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(results)
    }
}

// =============================================================================
// 3. Local NVMe Read-Through LRU Disk Cache (`NvmeRangeCache`)
// =============================================================================

/// Configuration for `NvmeRangeCache`.
#[derive(Debug, Clone)]
pub struct NvmeCacheConfig {
    /// Local NVMe directory storing immutable cached byte ranges & hot segments.
    pub cache_dir: PathBuf,
    /// Hard byte budget for cached payload + headers on disk before LRU eviction.
    pub max_bytes: u64,
}

impl NvmeCacheConfig {
    pub fn new(cache_dir: impl AsRef<Path>, max_bytes: u64) -> Self {
        Self {
            cache_dir: cache_dir.as_ref().to_path_buf(),
            max_bytes,
        }
    }
}

/// Snapshot of `NvmeRangeCache` hit/miss/eviction metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NvmeCacheMetrics {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub bytes_hit: u64,
    pub bytes_written: u64,
    pub bytes_evicted: u64,
    pub current_bytes: u64,
    pub entry_count: usize,
}

const COMPACT_FULL_SEG_BIT: u64 = 1u64 << 63;
/// Estimated in-RAM overhead per resident `NvmeCacheIndex` entry across `entries`, `by_object`,
/// `lru_order`, and `tracked_rel_hashes` (~160 B vs ~1.25 KiB before interning).
const ESTIMATED_INDEX_ENTRY_BYTES: usize = 160;
const MIN_AUTO_INDEX_RAM_BYTES: usize = 16 * 1024 * 1024;
const MAX_AUTO_INDEX_RAM_BYTES: usize = 2 * 1024 * 1024 * 1024;

#[inline]
fn hash32_prefix_u128(hash: &[u8; 32]) -> u128 {
    u128::from_be_bytes([
        hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7], hash[8], hash[9],
        hash[10], hash[11], hash[12], hash[13], hash[14], hash[15],
    ])
}

#[inline]
fn parse_sharded_rel_hash128(shard_name: &str, fname: &str) -> Option<u128> {
    let hex = fname.strip_suffix(&format!(".{CACHE_EXT}"))?;
    if hex.len() != 64 || !hex.starts_with(shard_name) {
        return None;
    }
    if !hex
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    u128::from_str_radix(&hex[..32], 16).ok()
}

/// Compact 24-byte `Copy` key for `NvmeCacheIndex` (interned `(key, etag)` -> `obj_id: u64`,
/// bit 63 of `len_and_kind` distinguishes `FullSegment` vs `Range`; zero heap allocations!).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct CompactEntryKey {
    obj_id: u64,
    offset: u64,
    len_and_kind: u64,
}

impl CompactEntryKey {
    #[inline]
    fn range(obj_id: u64, offset: u64, len: usize) -> Self {
        Self {
            obj_id,
            offset,
            len_and_kind: (len as u64) & !COMPACT_FULL_SEG_BIT,
        }
    }

    #[inline]
    fn full_segment(obj_id: u64) -> Self {
        Self {
            obj_id,
            offset: 0,
            len_and_kind: COMPACT_FULL_SEG_BIT,
        }
    }

    #[inline]
    fn is_full_segment(self) -> bool {
        (self.len_and_kind & COMPACT_FULL_SEG_BIT) != 0
    }

    #[inline]
    fn kind(self) -> u8 {
        if self.is_full_segment() {
            CACHE_KIND_FULL_SEG
        } else {
            CACHE_KIND_RANGE
        }
    }

    #[inline]
    fn range_len(self) -> usize {
        (self.len_and_kind & !COMPACT_FULL_SEG_BIT) as usize
    }
}

/// Compact 32-byte `Copy` metadata for `NvmeCacheIndex` — derives `.rng` paths on demand from
/// `(object_key, etag, offset, data_len)` instead of storing `rel_path: String` + `path: PathBuf`.
#[derive(Debug, Clone, Copy)]
struct CompactEntryMeta {
    data_offset: u32,
    data_len: u64,
    disk_bytes: u64,
    last_seq: u64,
}

struct InternedObject {
    key: Arc<str>,
    etag: Arc<str>,
    ref_count: usize,
}

struct RemovedEntry {
    key: Arc<str>,
    etag: Arc<str>,
    ckey: CompactEntryKey,
    meta: CompactEntryMeta,
    path: PathBuf,
}

struct ParsedCacheHeader {
    kind: u8,
    key: String,
    etag: String,
    offset: u64,
    data_offset: u64,
    data_len: u64,
}

struct NvmeCacheIndex {
    /// Interned `(object_key, etag)` table keyed by compact `u64` object ID.
    id_to_obj: HashMap<u64, InternedObject>,
    /// Reverse lookup `object_key -> [(etag, obj_id)]` for zero-alloc lookup & O(etags) invalidation.
    by_key_etag: HashMap<Arc<str>, Vec<(Arc<str>, u64)>>,
    next_obj_id: u64,
    interned_str_bytes: usize,
    entries: HashMap<CompactEntryKey, CompactEntryMeta>,
    /// Secondary index `obj_id -> set of CompactEntryKey` so `invalidate_object` is O(entries
    /// of that object) instead of O(all cached entries) (`D30-5`).
    by_object: HashMap<u64, HashSet<CompactEntryKey>>,
    /// 128-bit prefixes of SHA-256 `.rng` hashes currently tracked in `entries` (`D30-13`, 16B
    /// inline instead of heap-allocated `String`).
    tracked_rel_hashes: HashSet<u128>,
    /// Relative paths currently mid-write (`atomic_write_file` in progress) so the startup
    /// background orphan `.rng` sweeper NEVER unlinks a concurrent write (`D30-13`).
    inflight_rel_paths: HashMap<String, usize>,
    lru_order: BTreeMap<u64, CompactEntryKey>,
    next_seq: u64,
    current_bytes: u64,
    inflight_write_bytes: u64,
    index_log_ops: usize,
    /// FIFO queue of pending `index.log` operations enqueued while holding `self.index` so
    /// out-of-lock disk writes under `self.index_log_file` replay in EXACT mutation order
    /// (preventing `Compact` vs `Put`/`Del` reordering — Opus `H3`).
    pending_log_ops: VecDeque<PendingIndexLogOp>,
}

impl NvmeCacheIndex {
    fn new() -> Self {
        Self {
            id_to_obj: HashMap::new(),
            by_key_etag: HashMap::new(),
            next_obj_id: 1,
            interned_str_bytes: 0,
            entries: HashMap::new(),
            by_object: HashMap::new(),
            tracked_rel_hashes: HashSet::new(),
            inflight_rel_paths: HashMap::new(),
            lru_order: BTreeMap::new(),
            next_seq: 1,
            current_bytes: 0,
            inflight_write_bytes: 0,
            index_log_ops: 0,
            pending_log_ops: VecDeque::new(),
        }
    }

    #[inline]
    fn estimated_ram_bytes(&self) -> usize {
        self.entries
            .len()
            .saturating_mul(ESTIMATED_INDEX_ENTRY_BYTES)
            .saturating_add(self.interned_str_bytes)
    }

    #[inline]
    fn needs_eviction(
        &self,
        extra_disk_bytes: u64,
        extra_entries: usize,
        max_disk_bytes: u64,
        max_entries: usize,
        max_index_ram_bytes: usize,
    ) -> bool {
        self.current_bytes
            .saturating_add(self.inflight_write_bytes)
            .saturating_add(extra_disk_bytes)
            > max_disk_bytes
            || (max_entries > 0 && self.entries.len().saturating_add(extra_entries) > max_entries)
            || (max_index_ram_bytes > 0
                && self
                    .estimated_ram_bytes()
                    .saturating_add(extra_entries.saturating_mul(ESTIMATED_INDEX_ENTRY_BYTES))
                    > max_index_ram_bytes)
    }

    #[inline]
    fn lookup_obj_id(&self, key: &str, etag: &str) -> Option<u64> {
        self.by_key_etag
            .get(key)?
            .iter()
            .find(|(e, _)| e.as_ref() == etag)
            .map(|(_, id)| *id)
    }

    fn intern_object(&mut self, key: &str, etag: &str) -> u64 {
        if let Some(id) = self.lookup_obj_id(key, etag) {
            return id;
        }
        let obj_id = self.next_obj_id;
        self.next_obj_id = self.next_obj_id.saturating_add(1);
        let key_arc: Arc<str> = Arc::from(key);
        let etag_arc: Arc<str> = Arc::from(etag);
        self.interned_str_bytes = self
            .interned_str_bytes
            .saturating_add(key_arc.len().saturating_add(etag_arc.len()).saturating_add(64));
        self.by_key_etag
            .entry(Arc::clone(&key_arc))
            .or_default()
            .push((Arc::clone(&etag_arc), obj_id));
        self.id_to_obj.insert(
            obj_id,
            InternedObject {
                key: key_arc,
                etag: etag_arc,
                ref_count: 0,
            },
        );
        obj_id
    }

    fn release_obj_if_unused(&mut self, obj_id: u64) {
        let unused = self
            .id_to_obj
            .get(&obj_id)
            .is_some_and(|obj| obj.ref_count == 0);
        if !unused {
            return;
        }
        if let Some(obj) = self.id_to_obj.remove(&obj_id) {
            self.interned_str_bytes = self.interned_str_bytes.saturating_sub(
                obj.key.len().saturating_add(obj.etag.len()).saturating_add(64),
            );
            let remove_key = if let Some(list) = self.by_key_etag.get_mut(&obj.key) {
                list.retain(|(_, id)| *id != obj_id);
                list.is_empty()
            } else {
                false
            };
            if remove_key {
                self.by_key_etag.remove(&obj.key);
            }
        }
    }

    fn entry_rel_hash(&self, ckey: CompactEntryKey, data_len: u64) -> Option<[u8; 32]> {
        let obj = self.id_to_obj.get(&ckey.obj_id)?;
        Some(NvmeRangeCache::cache_rel_hash(
            ckey.kind(),
            &obj.key,
            &obj.etag,
            ckey.offset,
            data_len as usize,
        ))
    }

    fn entry_path(&self, ckey: CompactEntryKey, data_len: u64, cache_dir: &Path) -> Option<PathBuf> {
        let hash = self.entry_rel_hash(ckey, data_len)?;
        Some(cache_dir.join(NvmeRangeCache::rel_path_from_hash(&hash)))
    }

    fn remove_entry(&mut self, ckey: &CompactEntryKey, cache_dir: &Path) -> Option<RemovedEntry> {
        let removed = self.entries.remove(ckey)?;
        self.lru_order.remove(&removed.last_seq);
        self.current_bytes = self.current_bytes.saturating_sub(removed.disk_bytes);

        let (key_arc, etag_arc) = {
            let obj = self.id_to_obj.get(&ckey.obj_id)?;
            (Arc::clone(&obj.key), Arc::clone(&obj.etag))
        };
        let hash = NvmeRangeCache::cache_rel_hash(
            ckey.kind(),
            &key_arc,
            &etag_arc,
            ckey.offset,
            removed.data_len as usize,
        );
        self.tracked_rel_hashes.remove(&hash32_prefix_u128(&hash));
        if let Some(set) = self.by_object.get_mut(&ckey.obj_id) {
            set.remove(ckey);
            if set.is_empty() {
                self.by_object.remove(&ckey.obj_id);
            }
        }
        if let Some(obj) = self.id_to_obj.get_mut(&ckey.obj_id) {
            obj.ref_count = obj.ref_count.saturating_sub(1);
        }
        self.release_obj_if_unused(ckey.obj_id);

        Some(RemovedEntry {
            key: key_arc,
            etag: etag_arc,
            ckey: *ckey,
            meta: removed,
            path: cache_dir.join(NvmeRangeCache::rel_path_from_hash(&hash)),
        })
    }

    fn insert_entry_meta(&mut self, ckey: CompactEntryKey, meta: CompactEntryMeta) {
        let seq = meta.last_seq;
        let disk_bytes = meta.disk_bytes;
        let new_hash = self.entry_rel_hash(ckey, meta.data_len);
        if let Some(prev) = self.entries.insert(ckey, meta) {
            self.lru_order.remove(&prev.last_seq);
            self.current_bytes = self.current_bytes.saturating_sub(prev.disk_bytes);
            if prev.data_len != meta.data_len {
                if let Some(prev_hash) = self.entry_rel_hash(ckey, prev.data_len) {
                    self.tracked_rel_hashes
                        .remove(&hash32_prefix_u128(&prev_hash));
                }
            }
        } else {
            if let Some(obj) = self.id_to_obj.get_mut(&ckey.obj_id) {
                obj.ref_count = obj.ref_count.saturating_add(1);
            }
            self.by_object.entry(ckey.obj_id).or_default().insert(ckey);
        }
        if let Some(hash) = new_hash {
            self.tracked_rel_hashes.insert(hash32_prefix_u128(&hash));
        }
        self.lru_order.insert(seq, ckey);
        self.current_bytes = self.current_bytes.saturating_add(disk_bytes);
    }

    fn inc_inflight_path(&mut self, rel_path: &str) {
        *self
            .inflight_rel_paths
            .entry(rel_path.to_string())
            .or_insert(0) += 1;
    }

    fn dec_inflight_path(&mut self, rel_path: &str) {
        if let Some(cnt) = self.inflight_rel_paths.get_mut(rel_path) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.inflight_rel_paths.remove(rel_path);
            }
        }
    }
}

enum PendingIndexLogOp {
    Append(Vec<u8>),
    CompactBytes(Vec<u8>),
}

type RangeFlightKey = (String, String, u64, usize, bool);
type RangeFlightState = Arc<(Mutex<Option<std::result::Result<Arc<Vec<u8>>, String>>>, Condvar)>;

struct RangeFlightLeaderGuard<'a> {
    map: &'a Mutex<HashMap<RangeFlightKey, RangeFlightState>>,
    key: RangeFlightKey,
    state: RangeFlightState,
    completed: bool,
}

impl Drop for RangeFlightLeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            if let Ok(mut st) = self.state.0.lock() {
                if st.is_none() {
                    *st = Some(Err("range singleflight leader panicked".to_string()));
                }
            }
            self.state.1.notify_all();
        }
        if let Ok(mut m) = self.map.lock() {
            if m.get(&self.key)
                .is_some_and(|existing| Arc::ptr_eq(existing, &self.state))
            {
                m.remove(&self.key);
            }
        }
    }
}

struct InflightWriteGuard<'a> {
    index: &'a Mutex<NvmeCacheIndex>,
    reserved_bytes: u64,
    rel_path: Option<String>,
}

impl<'a> InflightWriteGuard<'a> {
    fn disarm(&mut self) {
        self.reserved_bytes = 0;
        self.rel_path = None;
    }
}

impl Drop for InflightWriteGuard<'_> {
    fn drop(&mut self) {
        if self.reserved_bytes > 0 || self.rel_path.is_some() {
            if let Ok(mut guard) = self.index.lock() {
                guard.inflight_write_bytes = guard
                    .inflight_write_bytes
                    .saturating_sub(self.reserved_bytes);
                if let Some(ref rel) = self.rel_path {
                    guard.dec_inflight_path(rel);
                }
            }
            self.reserved_bytes = 0;
            self.rel_path = None;
        }
    }
}

const RAM_CACHE_SHARDS: usize = 16;
const MIN_AUTO_RAM_RANGE_CACHE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_AUTO_RAM_RANGE_CACHE_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MIN_DISK_BYTES_FOR_RAM_TIER: u64 = 1024 * 1024;
const MAX_RAM_RANGE_ENTRY_BYTES: usize = 2 * 1024 * 1024;

struct RamRangeEntry {
    key: String,
    etag: String,
    offset: u64,
    len: usize,
    data: Arc<[u8]>,
    referenced: AtomicBool,
}

#[derive(Default)]
struct RamRangeShard {
    entries: HashMap<u128, RamRangeEntry>,
    order: VecDeque<u128>,
    current_bytes: u64,
}

#[inline]
fn auto_ram_range_cache_bytes_for_mem(effective_mem_bytes: u64) -> u64 {
    // Unified `nano-budget` formula: `clamp(6% RAM, 32 MiB, 8 GiB)`.
    (nano_budget::RuntimeResourceBudget::for_testing(effective_mem_bytes, 4)
        .ram_range_cache_bytes() as u64)
        .clamp(
            MIN_AUTO_RAM_RANGE_CACHE_BYTES,
            MAX_AUTO_RAM_RANGE_CACHE_BYTES,
        )
}

#[inline]
fn auto_max_index_ram_bytes_for_mem(effective_mem_bytes: u64) -> usize {
    // Unified `nano-budget` formula: `clamp(2% RAM, 16 MiB, 2 GiB)`.
    nano_budget::RuntimeResourceBudget::for_testing(effective_mem_bytes, 4)
        .index_ram_budget_bytes()
        .clamp(MIN_AUTO_INDEX_RAM_BYTES, MAX_AUTO_INDEX_RAM_BYTES)
}

fn configured_index_limits() -> (usize, usize) {
    let mem_bytes = nano_budget::RuntimeResourceBudget::detect().effective_memory_bytes;
    let max_index_ram_bytes = std::env::var("NANO_RANGE_CACHE_MAX_INDEX_RAM_BYTES")
        .ok()
        .filter(|s| !nano_budget::is_auto_or_empty(s))
        .and_then(|s| {
            let trimmed = s.trim();
            if trimmed == "0" {
                Some(0)
            } else {
                nano_budget::parse_human_memory_bytes(trimmed)
            }
        })
        .unwrap_or_else(|| auto_max_index_ram_bytes_for_mem(mem_bytes));
    let default_entries = (max_index_ram_bytes / ESTIMATED_INDEX_ENTRY_BYTES).max(1_024);
    let max_entries = std::env::var("NANO_RANGE_CACHE_MAX_ENTRIES")
        .ok()
        .filter(|s| !nano_budget::is_auto_or_empty(s))
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(default_entries);
    (max_entries, max_index_ram_bytes)
}

fn configured_ram_cache_per_shard(max_disk_bytes: u64) -> u64 {
    if max_disk_bytes < MIN_DISK_BYTES_FOR_RAM_TIER {
        return 0;
    }
    let env_override = std::env::var("NANO_RANGE_RAM_CACHE_BYTES")
        .ok()
        .filter(|s| !nano_budget::is_auto_or_empty(s))
        .or_else(|| {
            std::env::var("NANO_OCSF_RAM_CACHE_MAX_BYTES")
                .ok()
                .filter(|s| !nano_budget::is_auto_or_empty(s))
        })
        .and_then(|s| {
            let trimmed = s.trim();
            if trimmed == "0" {
                Some(0)
            } else {
                nano_budget::parse_human_memory_bytes_u64(trimmed)
            }
        });
    let total = env_override
        .unwrap_or_else(|| {
            auto_ram_range_cache_bytes_for_mem(
                nano_budget::RuntimeResourceBudget::detect().effective_memory_bytes,
            )
        })
        .min(max_disk_bytes);
    total / (RAM_CACHE_SHARDS as u64)
}

#[inline]
fn ram_entry_hash128(key: &str, etag: &str, offset: u64, len: usize) -> u128 {
    let mut h1 = xxh3_64_with_seed(key.as_bytes(), offset ^ (len as u64).rotate_left(17));
    h1 ^= xxh3_64_with_seed(etag.as_bytes(), h1.wrapping_add(0x9e37_79b9_7f4a_7c15));
    let mut h2 = xxh3_64_with_seed(
        key.as_bytes(),
        offset.rotate_left(29) ^ (len as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9),
    );
    h2 ^= xxh3_64_with_seed(etag.as_bytes(), h2 ^ 0x94d0_49bb_1331_11eb);
    ((h1 as u128) << 64) | (h2 as u128)
}

#[inline]
fn ram_shard_index_from_hash(h128: u128) -> usize {
    ((h128 >> 64) as usize) & (RAM_CACHE_SHARDS - 1)
}

/// Bounded FIFO map of object keys retired by `invalidate_object(key)` -> invalidation epoch
/// at retirement so preexisting `CachedObjectSource` / `SegmentReader` handles draining after a
/// completed invalidation can never repopulate RAM or NVMe cache (P1-17).
const MAX_RETIRED_CACHE_KEYS: usize = 65_536;

#[derive(Default)]
struct RetiredKeyEpochs {
    epochs: HashMap<String, u64>,
    order: VecDeque<String>,
}

impl RetiredKeyEpochs {
    fn record(&mut self, key: &str, epoch: u64) {
        if let Some(slot) = self.epochs.get_mut(key) {
            *slot = (*slot).max(epoch);
            return;
        }
        while self.epochs.len() >= MAX_RETIRED_CACHE_KEYS {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.epochs.remove(&oldest);
        }
        let owned = key.to_string();
        self.order.push_back(owned.clone());
        self.epochs.insert(owned, epoch);
    }

    fn is_retired_since(&self, key: &str, since_epoch: u64) -> bool {
        self.epochs.get(key).is_some_and(|&ep| ep > since_epoch)
    }
}

pub struct NvmeRangeCache {
    cache_dir: PathBuf,
    max_bytes: u64,
    max_entries: usize,
    max_index_ram_bytes: usize,
    index: Arc<Mutex<NvmeCacheIndex>>,
    /// Separate lock for `index.log` append & compaction so filesystem I/O NEVER blocks readers
    /// acquiring `self.index` (`FP-5B`).
    index_log_file: Mutex<Option<File>>,
    /// Set when an `index.log` append fails so the next flush reopens & rewrites a clean
    /// compacted `index.log` rather than leaving a torn tail or permanently disabling logging (`D30-13`).
    index_log_needs_reopen_compact: AtomicBool,
    /// Keyed singleflight coalescing concurrent cold GCS range-GETs across readers (`FP-5B`).
    range_inflight: Mutex<HashMap<RangeFlightKey, RangeFlightState>>,
    ram_shards: Vec<Mutex<RamRangeShard>>,
    ram_max_bytes_per_shard: u64,
    /// Monotonic counter bumped on every `invalidate_object` call so both foreground and
    /// background cache fills can NEVER resurrect GDPR-erased or invalidated entries!
    invalidation_epoch: AtomicU64,
    /// Per-key retirement epochs tracked until old readers drain (P1-17).
    retired_keys: Mutex<RetiredKeyEpochs>,
    loaded_from_index_log: bool,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
    bytes_hit: AtomicU64,
    bytes_written: AtomicU64,
    bytes_evicted: AtomicU64,
}

impl std::fmt::Debug for NvmeRangeCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NvmeRangeCache")
            .field("cache_dir", &self.cache_dir)
            .field("max_bytes", &self.max_bytes)
            .field("loaded_from_index_log", &self.loaded_from_index_log)
            .field("metrics", &self.metrics())
            .finish()
    }
}

impl Drop for NvmeRangeCache {
    fn drop(&mut self) {
        self.flush_pending_index_log_ops();
    }
}

const CACHE_KIND_RANGE: u8 = 1;
const CACHE_KIND_FULL_SEG: u8 = 2;

#[inline]
fn is_hex_shard_dir(name: &str) -> bool {
    name.len() == 2 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[inline]
fn is_safe_sharded_rel_path(rel: &str) -> bool {
    let Some((shard, file_name)) = rel.split_once('/') else {
        return false;
    };
    is_hex_shard_dir(shard)
        && !file_name.is_empty()
        && !file_name.contains('/')
        && !file_name.contains('\\')
        && file_name != "."
        && file_name != ".."
        && file_name.ends_with(&format!(".{CACHE_EXT}"))
}

impl NvmeRangeCache {
    /// Open or create a local NVMe range cache at `cache_dir` bounded by `max_bytes`.
    /// Loads metadata in O(index.log) without scanning `.rng` files when `index.log` is valid,
    /// migrates any legacy flat `.rng` files into 256-hex prefix shards, cleans leftover
    /// `.ocsf_tmp.*` files, and rebuilds `index.log` cleanly if missing or corrupt.
    pub fn open(cache_dir: impl AsRef<Path>, max_bytes: u64) -> Result<Self> {
        let (max_entries, max_index_ram_bytes) = configured_index_limits();
        Self::open_with_index_limits(cache_dir, max_bytes, max_entries, max_index_ram_bytes)
    }

    /// Open a local NVMe range cache with explicit `max_entries` and `max_index_ram_bytes` caps
    /// (`0` disables the corresponding metadata cap).
    pub fn open_with_index_limits(
        cache_dir: impl AsRef<Path>,
        max_bytes: u64,
        max_entries: usize,
        max_index_ram_bytes: usize,
    ) -> Result<Self> {
        let dir = cache_dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        // Cheap root-only listing (<= ~257 entries: 256 shard dirs + index.log + any legacy flat files).
        let mut legacy_flat_rngs: Vec<(u128, PathBuf, u64)> = Vec::new();
        for entry_res in fs::read_dir(&dir)? {
            let entry = entry_res?;
            let path = entry.path();
            let ft = entry.file_type()?;
            if !ft.is_file() {
                continue;
            }
            let Some(fname) = entry.file_name().to_str().map(|s| s.to_string()) else {
                continue;
            };
            if fname.contains(TMP_FILE_MARKER) {
                let _ = fs::remove_file(&path);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) == Some(CACHE_EXT) {
                let md = entry.metadata()?;
                let mtime_ns = md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                legacy_flat_rngs.push((mtime_ns, path, md.len()));
            }
        }
        legacy_flat_rngs.sort_by_key(|(mtime, _, _)| *mtime);

        let mut loaded_from_index_log = false;
        let mut needs_index_rewrite = false;
        let mut index = match Self::try_load_index_log(&dir) {
            Some(loaded) => {
                loaded_from_index_log = true;
                loaded
            }
            None => {
                needs_index_rewrite = true;
                Self::rebuild_index_from_disk(&dir, &legacy_flat_rngs)?
            }
        };

        // If `index.log` loaded cleanly AND legacy flat `.rng` files were also present in root
        // `cache_dir`, migrate those legacy files into 256-hex subdirs and fold them into `index`.
        if loaded_from_index_log && !legacy_flat_rngs.is_empty() {
            Self::migrate_legacy_flat_files(&dir, &legacy_flat_rngs, &mut index);
            needs_index_rewrite = true;
        }

        // Enforce `max_bytes`, `max_entries`, and `max_index_ram_bytes` immediately on startup.
        let mut init_evictions = 0u64;
        let mut init_evicted_bytes = 0u64;
        while index.needs_eviction(0, 0, max_bytes, max_entries, max_index_ram_bytes) {
            let Some((_, oldest_key)) = index.lru_order.pop_first() else {
                break;
            };
            if let Some(evicted) = index.remove_entry(&oldest_key, &dir) {
                let _ = fs::remove_file(&evicted.path);
                init_evictions += 1;
                init_evicted_bytes += evicted.meta.disk_bytes;
                needs_index_rewrite = true;
            }
        }

        if !needs_index_rewrite
            && index.index_log_ops >= INDEX_LOG_COMPACT_MIN_OPS
            && index.index_log_ops >= index.entries.len().saturating_mul(2)
        {
            needs_index_rewrite = true;
        }

        let index_log_path = dir.join(CACHE_INDEX_LOG_NAME);
        if needs_index_rewrite {
            let compacted = Self::encode_compacted_index_log(&index);
            atomic_write_file(&index_log_path, &compacted, false)?;
            index.index_log_ops = index.entries.len();
        }
        let log_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&index_log_path)
            .ok();

        let ram_max_bytes_per_shard = configured_ram_cache_per_shard(max_bytes);
        let ram_shards: Vec<Mutex<RamRangeShard>> = (0..RAM_CACHE_SHARDS)
            .map(|_| Mutex::new(RamRangeShard::default()))
            .collect();

        let shared_index = Arc::new(Mutex::new(index));
        if loaded_from_index_log {
            // D30-13: when startup fast-loads from `index.log`, spawn a low-priority background
            // sweep of `00/..ff/` to unlink untracked orphan `.rng` and leftover `.ocsf_tmp.*`
            // files left behind by prior crashes without blocking pod boot!
            let sweep_dir = dir.clone();
            let sweep_idx: Weak<Mutex<NvmeCacheIndex>> = Arc::downgrade(&shared_index);
            let _ = std::thread::Builder::new()
                .name("nano-range-orphan-sweep".to_string())
                .spawn(move || {
                    let _ = Self::sweep_orphan_rng_files_for(&sweep_dir, &sweep_idx);
                });
        }

        Ok(Self {
            cache_dir: dir,
            max_bytes,
            max_entries,
            max_index_ram_bytes,
            index: shared_index,
            index_log_file: Mutex::new(log_file),
            index_log_needs_reopen_compact: AtomicBool::new(false),
            range_inflight: Mutex::new(HashMap::new()),
            ram_shards,
            ram_max_bytes_per_shard,
            invalidation_epoch: AtomicU64::new(0),
            retired_keys: Mutex::new(RetiredKeyEpochs::default()),
            loaded_from_index_log,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(init_evictions),
            bytes_hit: AtomicU64::new(0),
            bytes_written: AtomicU64::new(0),
            bytes_evicted: AtomicU64::new(init_evicted_bytes),
        })
    }

    /// Synchronously scan `00/..ff/` shard subdirectories and unlink any untracked `.rng` files
    /// (plus stale `.ocsf_tmp.*` leftovers) not present in `entries` or `inflight_rel_paths`
    /// (`D30-13`). Returns the number of orphan files unlinked.
    pub fn sweep_orphan_rng_files(&self) -> usize {
        let weak = Arc::downgrade(&self.index);
        Self::sweep_orphan_rng_files_for(&self.cache_dir, &weak)
    }

    fn sweep_orphan_rng_files_for(
        dir: &Path,
        index_weak: &Weak<Mutex<NvmeCacheIndex>>,
    ) -> usize {
        let Ok(shards) = fs::read_dir(dir) else {
            return 0;
        };
        let mut unlinked = 0usize;
        for dir_entry in shards.flatten() {
            let Ok(ft) = dir_entry.file_type() else {
                continue;
            };
            if !ft.is_dir() {
                continue;
            }
            let Some(shard_name) = dir_entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if !is_hex_shard_dir(&shard_name) {
                continue;
            }
            let Ok(files) = fs::read_dir(dir_entry.path()) else {
                continue;
            };
            for file_entry in files.flatten() {
                let Ok(fft) = file_entry.file_type() else {
                    continue;
                };
                if !fft.is_file() {
                    continue;
                }
                let fpath = file_entry.path();
                let Some(fname) = file_entry.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                let Some(idx_arc) = index_weak.upgrade() else {
                    return unlinked;
                };
                if fname.contains(TMP_FILE_MARKER) {
                    // Only remove temp files when no write is currently targeting this shard or
                    // when the temp file is older than 60s.
                    let stale_tmp = file_entry
                        .metadata()
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| t.elapsed().ok())
                        .is_some_and(|age| age >= Duration::from_secs(60));
                    if stale_tmp && fs::remove_file(&fpath).is_ok() {
                        unlinked += 1;
                    }
                    continue;
                }
                if fpath.extension().and_then(|e| e.to_str()) != Some(CACHE_EXT) {
                    continue;
                }
                let rel_path = format!("{shard_name}/{fname}");
                let rel_hash128 = parse_sharded_rel_hash128(&shard_name, &fname);
                // Race-free check under `index`: a `.rng` file is an orphan iff it is neither
                // tracked in `tracked_rel_hashes` nor currently mid-write in `inflight_rel_paths`.
                let is_orphan = match idx_arc.lock() {
                    Ok(guard) => {
                        let is_tracked = rel_hash128
                            .is_some_and(|h| guard.tracked_rel_hashes.contains(&h));
                        !is_tracked && !guard.inflight_rel_paths.contains_key(&rel_path)
                    }
                    Err(_) => return unlinked,
                };
                if is_orphan && fs::remove_file(&fpath).is_ok() {
                    unlinked += 1;
                }
            }
        }
        if unlinked > 0 {
            tracing::info!(
                cache_dir = %dir.display(),
                unlinked_orphans = unlinked,
                "NvmeRangeCache swept untracked orphan .rng files on startup (D30-13)"
            );
        }
        unlinked
    }

    /// Returns `true` if startup loaded metadata directly from `index.log` without scanning `.rng`
    /// files on disk (`false` if `index.log` was missing/corrupt and rebuilt from disk).
    #[inline]
    pub fn loaded_from_index_log(&self) -> bool {
        self.loaded_from_index_log
    }

    /// Estimated heap memory bytes consumed by the in-memory `NvmeCacheIndex`.
    pub fn estimated_index_ram_bytes(&self) -> usize {
        self.index
            .lock()
            .map(|g| g.estimated_ram_bytes())
            .unwrap_or(0)
    }

    /// Total configured RAM range cache budget across all shards (`0` if disabled).
    pub fn ram_cache_max_bytes(&self) -> u64 {
        self.ram_max_bytes_per_shard
            .saturating_mul(RAM_CACHE_SHARDS as u64)
    }

    fn insert_parsed_cache_file(
        dir: &Path,
        src_path: &Path,
        disk_bytes: u64,
        parsed: ParsedCacheHeader,
        index: &mut NvmeCacheIndex,
    ) {
        let rel_path = Self::cache_rel_path(
            parsed.kind,
            &parsed.key,
            &parsed.etag,
            parsed.offset,
            parsed.data_len as usize,
        );
        let target_path = dir.join(&rel_path);
        if target_path != src_path {
            if let Some(parent) = target_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if target_path.is_file() {
                let _ = fs::remove_file(src_path);
            } else if fs::rename(src_path, &target_path).is_err() {
                let _ = fs::remove_file(src_path);
                return;
            }
        }
        let obj_id = index.intern_object(&parsed.key, &parsed.etag);
        let ckey = match parsed.kind {
            CACHE_KIND_RANGE => {
                let Ok(len) = usize::try_from(parsed.data_len) else {
                    return;
                };
                CompactEntryKey::range(obj_id, parsed.offset, len)
            }
            CACHE_KIND_FULL_SEG => CompactEntryKey::full_segment(obj_id),
            _ => return,
        };
        let Ok(data_offset_u32) = u32::try_from(parsed.data_offset) else {
            return;
        };
        let seq = index.next_seq;
        index.next_seq = index.next_seq.saturating_add(1);
        index.insert_entry_meta(
            ckey,
            CompactEntryMeta {
                data_offset: data_offset_u32,
                data_len: parsed.data_len,
                disk_bytes,
                last_seq: seq,
            },
        );
    }

    fn migrate_legacy_flat_files(
        dir: &Path,
        legacy_flat_rngs: &[(u128, PathBuf, u64)],
        index: &mut NvmeCacheIndex,
    ) {
        for (_, legacy_path, disk_bytes) in legacy_flat_rngs {
            if !legacy_path.is_file() {
                continue;
            }
            match Self::parse_cache_file_header(legacy_path, *disk_bytes) {
                Ok(parsed) => {
                    Self::insert_parsed_cache_file(dir, legacy_path, *disk_bytes, parsed, index);
                }
                Err(_) => {
                    let _ = fs::remove_file(legacy_path);
                }
            }
        }
    }

    fn rebuild_index_from_disk(
        dir: &Path,
        legacy_flat_rngs: &[(u128, PathBuf, u64)],
    ) -> Result<NvmeCacheIndex> {
        let mut index = NvmeCacheIndex::new();

        // 1. Gracefully migrate any legacy flat `<cache_dir>/<hash>.rng` files into 256-hex subdirs.
        Self::migrate_legacy_flat_files(dir, legacy_flat_rngs, &mut index);

        // 2. Scan all 256-hex prefix shard subdirectories (`00`..`ff`), cleaning stray tmp files.
        let mut discovered: Vec<(u128, PathBuf, u64)> = Vec::new();
        for dir_entry_res in fs::read_dir(dir)? {
            let dir_entry = dir_entry_res?;
            let ft = dir_entry.file_type()?;
            if !ft.is_dir() {
                continue;
            }
            let Some(shard_name) = dir_entry.file_name().to_str().map(|s| s.to_string()) else {
                continue;
            };
            if !is_hex_shard_dir(&shard_name) {
                continue;
            }
            let shard_path = dir_entry.path();
            for file_res in fs::read_dir(&shard_path)? {
                let file_entry = file_res?;
                let fpath = file_entry.path();
                if !file_entry.file_type()?.is_file() {
                    continue;
                }
                let Some(fname) = file_entry.file_name().to_str().map(|s| s.to_string()) else {
                    continue;
                };
                if fname.contains(TMP_FILE_MARKER) {
                    let _ = fs::remove_file(&fpath);
                    continue;
                }
                if fpath.extension().and_then(|e| e.to_str()) != Some(CACHE_EXT) {
                    continue;
                }
                let md = file_entry.metadata()?;
                let mtime_ns = md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                discovered.push((mtime_ns, fpath, md.len()));
            }
        }
        discovered.sort_by_key(|(mtime, _, _)| *mtime);

        for (_, path, disk_bytes) in discovered {
            match Self::parse_cache_file_header(&path, disk_bytes) {
                Ok(parsed) => {
                    Self::insert_parsed_cache_file(dir, &path, disk_bytes, parsed, &mut index);
                }
                Err(_) => {
                    let _ = fs::remove_file(&path);
                }
            }
        }

        Ok(index)
    }

    fn encode_index_record(body: &[u8], out: &mut Vec<u8>) {
        let len_u32 = body.len() as u32;
        let hash = xxh3_64_with_seed(body, 0);
        out.extend_from_slice(&len_u32.to_le_bytes());
        out.extend_from_slice(&hash.to_le_bytes());
        out.extend_from_slice(body);
    }

    fn encode_index_put_parts(
        kind: u8,
        key: &str,
        etag: &str,
        offset: u64,
        meta: &CompactEntryMeta,
        rel_path: &str,
        out: &mut Vec<u8>,
    ) {
        let mut body = Vec::with_capacity(
            1 + 1 + 8 * 5 + 2 + 4 + 4 + rel_path.len() + key.len() + etag.len(),
        );
        body.push(CACHE_INDEX_OP_PUT);
        body.push(kind);
        body.extend_from_slice(&meta.last_seq.to_le_bytes());
        body.extend_from_slice(&offset.to_le_bytes());
        body.extend_from_slice(&(meta.data_offset as u64).to_le_bytes());
        body.extend_from_slice(&meta.data_len.to_le_bytes());
        body.extend_from_slice(&meta.disk_bytes.to_le_bytes());
        body.extend_from_slice(&(rel_path.len() as u16).to_le_bytes());
        body.extend_from_slice(&(key.len() as u32).to_le_bytes());
        body.extend_from_slice(&(etag.len() as u32).to_le_bytes());
        body.extend_from_slice(rel_path.as_bytes());
        body.extend_from_slice(key.as_bytes());
        body.extend_from_slice(etag.as_bytes());
        Self::encode_index_record(&body, out);
    }

    fn encode_index_del_parts(
        ckey: CompactEntryKey,
        key: &str,
        etag: &str,
        out: &mut Vec<u8>,
    ) {
        let kind = ckey.kind();
        let offset = if ckey.is_full_segment() { 0 } else { ckey.offset };
        let data_len = if ckey.is_full_segment() {
            0u64
        } else {
            ckey.range_len() as u64
        };
        let mut body = Vec::with_capacity(1 + 1 + 8 + 8 + 4 + 4 + key.len() + etag.len());
        body.push(CACHE_INDEX_OP_DEL);
        body.push(kind);
        body.extend_from_slice(&offset.to_le_bytes());
        body.extend_from_slice(&data_len.to_le_bytes());
        body.extend_from_slice(&(key.len() as u32).to_le_bytes());
        body.extend_from_slice(&(etag.len() as u32).to_le_bytes());
        body.extend_from_slice(key.as_bytes());
        body.extend_from_slice(etag.as_bytes());
        Self::encode_index_record(&body, out);
    }

    fn encode_compacted_index_log(index: &NvmeCacheIndex) -> Vec<u8> {
        let mut buf = Vec::with_capacity(12 + index.entries.len().saturating_mul(192));
        buf.extend_from_slice(&CACHE_INDEX_LOG_MAGIC);
        buf.extend_from_slice(&CACHE_INDEX_LOG_VERSION.to_le_bytes());
        for ckey in index.lru_order.values() {
            let Some(meta) = index.entries.get(ckey) else {
                continue;
            };
            let Some(obj) = index.id_to_obj.get(&ckey.obj_id) else {
                continue;
            };
            let rel_path = Self::cache_rel_path(
                ckey.kind(),
                &obj.key,
                &obj.etag,
                ckey.offset,
                meta.data_len as usize,
            );
            Self::encode_index_put_parts(
                ckey.kind(),
                &obj.key,
                &obj.etag,
                ckey.offset,
                meta,
                &rel_path,
                &mut buf,
            );
        }
        buf
    }

    fn try_load_index_log(dir: &Path) -> Option<NvmeCacheIndex> {
        let log_path = dir.join(CACHE_INDEX_LOG_NAME);
        let file = File::open(&log_path).ok()?;
        let mut reader = BufReader::with_capacity(64 * 1024, file);

        let mut hdr = [0u8; 12];
        if reader.read_exact(&mut hdr).is_err() {
            return None;
        }
        if hdr[0..8] != CACHE_INDEX_LOG_MAGIC {
            return None;
        }
        let version = u32::from_le_bytes(hdr[8..12].try_into().ok()?);
        if version != CACHE_INDEX_LOG_VERSION {
            return None;
        }

        let mut index = NvmeCacheIndex::new();

        let mut rec_hdr = [0u8; 12];
        let mut body = Vec::new();
        loop {
            match reader.read_exact(&mut rec_hdr[0..1]) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(_) => return None,
            }
            if reader.read_exact(&mut rec_hdr[1..12]).is_err() {
                return None;
            }
            let rec_len = u32::from_le_bytes(rec_hdr[0..4].try_into().ok()?) as usize;
            let rec_hash = u64::from_le_bytes(rec_hdr[4..12].try_into().ok()?);
            if rec_len == 0 || rec_len > MAX_INDEX_LOG_RECORD_BYTES {
                return None;
            }
            body.resize(rec_len, 0);
            if reader.read_exact(&mut body).is_err() {
                return None;
            }
            if xxh3_64_with_seed(&body, 0) != rec_hash {
                return None;
            }

            let op = body[0];
            match op {
                CACHE_INDEX_OP_PUT => {
                    const PUT_FIXED: usize = 1 + 1 + 8 * 5 + 2 + 4 + 4;
                    if body.len() < PUT_FIXED {
                        return None;
                    }
                    let kind = body[1];
                    let seq = u64::from_le_bytes(body[2..10].try_into().ok()?);
                    let offset = u64::from_le_bytes(body[10..18].try_into().ok()?);
                    let data_offset = u64::from_le_bytes(body[18..26].try_into().ok()?);
                    let data_len = u64::from_le_bytes(body[26..34].try_into().ok()?);
                    let disk_bytes = u64::from_le_bytes(body[34..42].try_into().ok()?);
                    let rel_len = u16::from_le_bytes(body[42..44].try_into().ok()?) as usize;
                    let key_len = u32::from_le_bytes(body[44..48].try_into().ok()?) as usize;
                    let etag_len = u32::from_le_bytes(body[48..52].try_into().ok()?) as usize;
                    let expected_len = PUT_FIXED
                        .checked_add(rel_len)?
                        .checked_add(key_len)?
                        .checked_add(etag_len)?;
                    if body.len() != expected_len || key_len > 4096 || etag_len > 512 {
                        return None;
                    }
                    let rel_start = PUT_FIXED;
                    let key_start = rel_start + rel_len;
                    let etag_start = key_start + key_len;
                    let rel_path = std::str::from_utf8(&body[rel_start..key_start]).ok()?;
                    if !is_safe_sharded_rel_path(rel_path) {
                        return None;
                    }
                    let key = std::str::from_utf8(&body[key_start..etag_start]).ok()?;
                    let etag = std::str::from_utf8(&body[etag_start..]).ok()?;
                    let data_offset_u32 = u32::try_from(data_offset).ok()?;
                    let len_usize = usize::try_from(data_len).ok()?;
                    let expected_rel = Self::cache_rel_path(kind, key, etag, offset, len_usize);
                    if rel_path != expected_rel {
                        return None;
                    }

                    let obj_id = index.intern_object(key, etag);
                    let ckey = match kind {
                        CACHE_KIND_RANGE => CompactEntryKey::range(obj_id, offset, len_usize),
                        CACHE_KIND_FULL_SEG => CompactEntryKey::full_segment(obj_id),
                        _ => return None,
                    };
                    let eff_seq = if seq > 0 && !index.lru_order.contains_key(&seq) {
                        seq
                    } else {
                        index.next_seq
                    };
                    index.next_seq = index.next_seq.max(eff_seq.saturating_add(1));

                    let meta = CompactEntryMeta {
                        data_offset: data_offset_u32,
                        data_len,
                        disk_bytes,
                        last_seq: eff_seq,
                    };
                    index.insert_entry_meta(ckey, meta);
                    index.index_log_ops = index.index_log_ops.saturating_add(1);
                }
                CACHE_INDEX_OP_DEL => {
                    const DEL_FIXED: usize = 1 + 1 + 8 + 8 + 4 + 4;
                    if body.len() < DEL_FIXED {
                        return None;
                    }
                    let kind = body[1];
                    let offset = u64::from_le_bytes(body[2..10].try_into().ok()?);
                    let data_len = u64::from_le_bytes(body[10..18].try_into().ok()?);
                    let key_len = u32::from_le_bytes(body[18..22].try_into().ok()?) as usize;
                    let etag_len = u32::from_le_bytes(body[22..26].try_into().ok()?) as usize;
                    let expected_len = DEL_FIXED.checked_add(key_len)?.checked_add(etag_len)?;
                    if body.len() != expected_len || key_len > 4096 || etag_len > 512 {
                        return None;
                    }
                    let key_start = DEL_FIXED;
                    let etag_start = key_start + key_len;
                    let key = std::str::from_utf8(&body[key_start..etag_start]).ok()?;
                    let etag = std::str::from_utf8(&body[etag_start..]).ok()?;
                    if let Some(obj_id) = index.lookup_obj_id(key, etag) {
                        let ckey = match kind {
                            CACHE_KIND_RANGE => {
                                let len = usize::try_from(data_len).ok()?;
                                CompactEntryKey::range(obj_id, offset, len)
                            }
                            CACHE_KIND_FULL_SEG => CompactEntryKey::full_segment(obj_id),
                            _ => return None,
                        };
                        let _ = index.remove_entry(&ckey, dir);
                    }
                    index.index_log_ops = index.index_log_ops.saturating_add(1);
                }
                _ => return None,
            }
        }

        Some(index)
    }

    /// Enqueue an `index.log` mutation inside `guard.pending_log_ops` while holding `self.index`
    /// so subsequent out-of-lock disk writes under `self.index_log_file` replay in EXACT mutation
    /// order without ever reordering `Compact` vs `Put`/`Del` (Opus `H3`).
    fn enqueue_index_log_op(
        guard: &mut NvmeCacheIndex,
        encoded_batch: Vec<u8>,
        ops_added: usize,
    ) -> bool {
        if ops_added == 0 || encoded_batch.is_empty() {
            return false;
        }
        guard.index_log_ops = guard.index_log_ops.saturating_add(ops_added);
        let should_compact = guard.index_log_ops >= INDEX_LOG_COMPACT_MIN_OPS
            && guard.index_log_ops >= guard.entries.len().saturating_mul(2);
        if should_compact {
            let compacted = Self::encode_compacted_index_log(guard);
            guard.index_log_ops = guard.entries.len();
            // A full compaction snapshot supersedes every earlier unflushed log op.
            guard.pending_log_ops.clear();
            guard
                .pending_log_ops
                .push_back(PendingIndexLogOp::CompactBytes(compacted));
        } else {
            guard.pending_log_ops.push_back(PendingIndexLogOp::Append(encoded_batch));
        }
        true
    }

    /// Drain all queued `index.log` mutations in exact FIFO mutation order under
    /// `self.index_log_file` (lock hierarchy: `index_log_file` -> brief `index` swap only, NEVER
    /// the reverse — zero deadlocks, zero disk I/O under `self.index`, zero write reordering!).
    /// Automatically reopens and rewrites a compacted `index.log` on transient write errors so
    /// persistence never stays permanently disabled after a temporary disk/FD error (`D30-13`).
    fn flush_pending_index_log_ops(&self) {
        let Ok(mut f_guard) = self.index_log_file.lock() else {
            return;
        };
        let ops: VecDeque<PendingIndexLogOp> = {
            let Ok(mut idx) = self.index.lock() else {
                return;
            };
            std::mem::take(&mut idx.pending_log_ops)
        };
        let index_log_path = self.cache_dir.join(CACHE_INDEX_LOG_NAME);
        let mut need_reopen_compact =
            self.index_log_needs_reopen_compact.load(Ordering::Acquire) || f_guard.is_none();
        if ops.is_empty() && !need_reopen_compact {
            return;
        }
        if need_reopen_compact {
            let compacted = {
                let Ok(mut idx) = self.index.lock() else {
                    return;
                };
                let buf = Self::encode_compacted_index_log(&idx);
                idx.index_log_ops = idx.entries.len();
                buf
            };
            *f_guard = None;
            if atomic_write_file(&index_log_path, &compacted, false).is_ok() {
                if let Ok(reopened) = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&index_log_path)
                {
                    *f_guard = Some(reopened);
                    self.index_log_needs_reopen_compact
                        .store(false, Ordering::Release);
                    need_reopen_compact = false;
                }
            }
            if need_reopen_compact {
                // Still unable to rewrite/reopen; keep flag set for retry on next flush.
                self.index_log_needs_reopen_compact
                    .store(true, Ordering::Release);
                return;
            }
            // Fresh compacted snapshot already includes every state change from `ops`.
            return;
        }
        for op in ops {
            match op {
                PendingIndexLogOp::Append(batch) => {
                    if let Some(ref mut f) = *f_guard {
                        if f.write_all(&batch).is_err() {
                            *f_guard = None;
                            // Immediately attempt one clean compacted reopen so transient FD errors
                            // self-heal without leaving a torn tail in `index.log` (`D30-13`).
                            let compacted = {
                                let Ok(mut idx) = self.index.lock() else {
                                    self.index_log_needs_reopen_compact
                                        .store(true, Ordering::Release);
                                    return;
                                };
                                let buf = Self::encode_compacted_index_log(&idx);
                                idx.index_log_ops = idx.entries.len();
                                buf
                            };
                            if atomic_write_file(&index_log_path, &compacted, false).is_ok() {
                                *f_guard = OpenOptions::new()
                                    .create(true)
                                    .append(true)
                                    .open(&index_log_path)
                                    .ok();
                            }
                            if f_guard.is_none() {
                                self.index_log_needs_reopen_compact
                                    .store(true, Ordering::Release);
                                return;
                            }
                            return;
                        }
                    }
                }
                PendingIndexLogOp::CompactBytes(compacted) => {
                    *f_guard = None;
                    if atomic_write_file(&index_log_path, &compacted, false).is_ok() {
                        *f_guard = OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(&index_log_path)
                            .ok();
                    }
                    if f_guard.is_none() {
                        self.index_log_needs_reopen_compact
                            .store(true, Ordering::Release);
                    }
                }
            }
        }
    }

    /// Coalesce concurrent cold fetches for the exact same `(key, etag, offset, len)` so N
    /// simultaneous dashboard/search misses issue only 1 remote GET (`FP-5B`).
    pub(crate) fn fetch_range_singleflight<F>(
        &self,
        fkey: RangeFlightKey,
        fetch: F,
    ) -> Result<(Arc<Vec<u8>>, bool)>
    where
        F: FnOnce() -> Result<Vec<u8>>,
    {
        let (state, is_leader) = {
            let mut map = self.range_inflight.lock().map_err(|_| StorageError::ObjectStore {
                backend: "NvmeRangeCache",
                detail: "range_inflight lock poisoned".into(),
            })?;
            if let Some(existing) = map.get(&fkey) {
                (Arc::clone(existing), false)
            } else {
                let st: RangeFlightState = Arc::new((Mutex::new(None), Condvar::new()));
                map.insert(fkey.clone(), Arc::clone(&st));
                (st, true)
            }
        };

        if !is_leader {
            let mut guard = state.0.lock().map_err(|_| StorageError::ObjectStore {
                backend: "NvmeRangeCache",
                detail: "singleflight state poisoned".into(),
            })?;
            while guard.is_none() {
                guard = state.1.wait(guard).map_err(|_| StorageError::ObjectStore {
                    backend: "NvmeRangeCache",
                    detail: "singleflight condvar poisoned".into(),
                })?;
            }
            return match guard.as_ref().unwrap() {
                Ok(arc) => Ok((Arc::clone(arc), true)),
                Err(msg) => Err(StorageError::ObjectStore {
                    backend: "NvmeRangeCache",
                    detail: msg.clone(),
                }),
            };
        }

        let mut leader_guard = RangeFlightLeaderGuard {
            map: &self.range_inflight,
            key: fkey,
            state: Arc::clone(&state),
            completed: false,
        };
        let res = fetch();
        let outcome = match res {
            Ok(bytes) => {
                let arc = Arc::new(bytes);
                if let Ok(mut st) = state.0.lock() {
                    *st = Some(Ok(Arc::clone(&arc)));
                }
                leader_guard.completed = true;
                state.1.notify_all();
                Ok((arc, false))
            }
            Err(err) => {
                let msg = err.to_string();
                if let Ok(mut st) = state.0.lock() {
                    *st = Some(Err(msg));
                }
                leader_guard.completed = true;
                state.1.notify_all();
                Err(err)
            }
        };
        drop(leader_guard);
        outcome
    }

    pub fn from_config(cfg: NvmeCacheConfig) -> Result<Self> {
        Self::open(cfg.cache_dir, cfg.max_bytes)
    }

    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    pub fn metrics(&self) -> NvmeCacheMetrics {
        let (current_bytes, entry_count) = self
            .index
            .lock()
            .map(|g| (g.current_bytes, g.entries.len()))
            .unwrap_or((0, 0));
        NvmeCacheMetrics {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            bytes_hit: self.bytes_hit.load(Ordering::Relaxed),
            bytes_written: self.bytes_written.load(Ordering::Relaxed),
            bytes_evicted: self.bytes_evicted.load(Ordering::Relaxed),
            current_bytes,
            entry_count,
        }
    }

    pub fn reset_metrics(&self) {
        self.hits.store(0, Ordering::Relaxed);
        self.misses.store(0, Ordering::Relaxed);
        self.evictions.store(0, Ordering::Relaxed);
        self.bytes_hit.store(0, Ordering::Relaxed);
        self.bytes_written.store(0, Ordering::Relaxed);
        self.bytes_evicted.store(0, Ordering::Relaxed);
    }

    fn ram_get(&self, key: &str, etag_norm: &str, offset: u64, len: usize) -> Option<Vec<u8>> {
        if self.ram_max_bytes_per_shard == 0 || len == 0 || len > MAX_RAM_RANGE_ENTRY_BYTES {
            return None;
        }
        let h128 = ram_entry_hash128(key, etag_norm, offset, len);
        let shard_idx = ram_shard_index_from_hash(h128);
        let guard = self.ram_shards[shard_idx].lock().ok()?;
        let entry = guard.entries.get(&h128)?;
        if entry.offset == offset
            && entry.len == len
            && entry.key == key
            && entry.etag == etag_norm
        {
            entry.referenced.store(true, Ordering::Relaxed);
            Some(entry.data.to_vec())
        } else {
            None
        }
    }

    fn ram_put(&self, key: &str, etag_norm: &str, offset: u64, data: &[u8]) {
        let _ = self.ram_put_for_source_checked(key, etag_norm, offset, data, None, None);
    }

    /// Insert a range into the bounded RAM tier, aborting inside the shard lock if
    /// `expected_epoch` no longer matches `self.invalidation_epoch` (GDPR erasure linearizability).
    /// Returns `false` ONLY on an invalidation-epoch mismatch so ranges that are simply too large
    /// for RAM still proceed to disk caching.
    fn ram_put_checked(
        &self,
        key: &str,
        etag_norm: &str,
        offset: u64,
        data: &[u8],
        expected_epoch: Option<u64>,
    ) -> bool {
        self.ram_put_for_source_checked(key, etag_norm, offset, data, expected_epoch, None)
    }

    fn ram_put_for_source_checked(
        &self,
        key: &str,
        etag_norm: &str,
        offset: u64,
        data: &[u8],
        expected_epoch: Option<u64>,
        source_epoch: Option<u64>,
    ) -> bool {
        if expected_epoch.is_some_and(|ep| self.invalidation_epoch.load(Ordering::Acquire) != ep)
            || source_epoch.is_some_and(|se| self.is_key_retired_since(key, se))
        {
            return false;
        }
        if self.ram_max_bytes_per_shard == 0
            || data.is_empty()
            || data.len() > MAX_RAM_RANGE_ENTRY_BYTES
            || (data.len() as u64) > self.ram_max_bytes_per_shard
        {
            return true;
        }
        let h128 = ram_entry_hash128(key, etag_norm, offset, data.len());
        let shard_idx = ram_shard_index_from_hash(h128);
        let Ok(mut guard) = self.ram_shards[shard_idx].lock() else {
            return true;
        };
        if expected_epoch.is_some_and(|ep| self.invalidation_epoch.load(Ordering::Acquire) != ep)
            || source_epoch.is_some_and(|se| self.is_key_retired_since(key, se))
        {
            return false;
        }
        let mut replaced_collision = false;
        if let Some(existing) = guard.entries.get(&h128) {
            if existing.offset == offset
                && existing.len == data.len()
                && existing.key == key
                && existing.etag == etag_norm
            {
                existing.referenced.store(true, Ordering::Relaxed);
                return true;
            }
            // Rare 128-bit collision: evict previous occupant cleanly (reusing its `order` slot).
            if let Some(prev) = guard.entries.remove(&h128) {
                guard.current_bytes = guard.current_bytes.saturating_sub(prev.data.len() as u64);
                replaced_collision = true;
            }
        }
        let add_bytes = data.len() as u64;
        // CLOCK second-chance eviction: hot footers/filters/columns survive one-shot scans (`CP-1`).
        let mut scanned = 0usize;
        let max_scan = guard.order.len().saturating_mul(2).saturating_add(1);
        while guard.current_bytes.saturating_add(add_bytes) > self.ram_max_bytes_per_shard {
            let Some(cand_h) = guard.order.pop_front() else {
                break;
            };
            scanned += 1;
            if let Some(entry) = guard.entries.get(&cand_h) {
                if scanned <= max_scan && entry.referenced.swap(false, Ordering::Relaxed) {
                    guard.order.push_back(cand_h);
                    continue;
                }
            } else if cand_h == h128 {
                replaced_collision = false;
                continue;
            }
            if let Some(old_val) = guard.entries.remove(&cand_h) {
                guard.current_bytes = guard.current_bytes.saturating_sub(old_val.data.len() as u64);
            }
        }
        let arc: Arc<[u8]> = Arc::from(data);
        guard.entries.insert(
            h128,
            RamRangeEntry {
                key: key.to_string(),
                etag: etag_norm.to_string(),
                offset,
                len: data.len(),
                data: arc,
                referenced: AtomicBool::new(false),
            },
        );
        if !replaced_collision {
            guard.order.push_back(h128);
        }
        guard.current_bytes = guard.current_bytes.saturating_add(add_bytes);
        if guard.order.len() > guard.entries.len().saturating_mul(2).max(64) {
            let mut old_order = std::mem::take(&mut guard.order);
            let mut compacted = VecDeque::with_capacity(guard.entries.len());
            for h in old_order.drain(..) {
                if guard.entries.contains_key(&h) {
                    compacted.push_back(h);
                }
            }
            guard.order = compacted;
        }
        true
    }

    fn ram_evict_removed(&self, rem: &RemovedEntry) {
        if self.ram_max_bytes_per_shard == 0 {
            return;
        }
        if rem.ckey.is_full_segment() {
            self.ram_invalidate_object(&rem.key);
        } else {
            let offset = rem.ckey.offset;
            let len = rem.ckey.range_len();
            let h128 = ram_entry_hash128(&rem.key, &rem.etag, offset, len);
            let shard_idx = ram_shard_index_from_hash(h128);
            if let Ok(mut guard) = self.ram_shards[shard_idx].lock() {
                let matches = guard.entries.get(&h128).is_some_and(|e| {
                    e.offset == offset
                        && e.len == len
                        && e.key == rem.key.as_ref()
                        && e.etag == rem.etag.as_ref()
                });
                if matches {
                    if let Some(old) = guard.entries.remove(&h128) {
                        guard.current_bytes =
                            guard.current_bytes.saturating_sub(old.data.len() as u64);
                    }
                    if guard.entries.is_empty() {
                        guard.order.clear();
                    } else if guard.order.len() <= 256 {
                        if let Some(pos) = guard.order.iter().position(|&h| h == h128) {
                            guard.order.remove(pos);
                        }
                    } else if guard.order.len() > guard.entries.len().saturating_mul(2) {
                        let mut old_order = std::mem::take(&mut guard.order);
                        let mut compacted = VecDeque::with_capacity(guard.entries.len());
                        for h in old_order.drain(..) {
                            if guard.entries.contains_key(&h) {
                                compacted.push_back(h);
                            }
                        }
                        guard.order = compacted;
                    }
                }
            }
        }
    }

    fn ram_invalidate_object(&self, key: &str) {
        if self.ram_max_bytes_per_shard == 0 {
            return;
        }
        for shard in &self.ram_shards {
            if let Ok(mut guard) = shard.lock() {
                let mut removed_bytes = 0u64;
                guard.entries.retain(|_, v| {
                    if v.key == key {
                        removed_bytes = removed_bytes.saturating_add(v.data.len() as u64);
                        false
                    } else {
                        true
                    }
                });
                if removed_bytes > 0 {
                    guard.current_bytes = guard.current_bytes.saturating_sub(removed_bytes);
                    let mut old_order = std::mem::take(&mut guard.order);
                    let mut new_order = VecDeque::with_capacity(guard.entries.len());
                    for h in old_order.drain(..) {
                        if guard.entries.contains_key(&h) {
                            new_order.push_back(h);
                        }
                    }
                    guard.order = new_order;
                }
            }
        }
    }

    /// Current monotonic invalidation epoch (P1-17). Capture BEFORE starting any foreground or
    /// background object-store fetch and pass to checked insertion methods so an intervening
    /// `invalidate_object` can never be undone by stale bytes.
    #[inline]
    pub fn invalidation_epoch(&self) -> u64 {
        self.invalidation_epoch.load(Ordering::Acquire)
    }

    /// Returns `true` when `key` has been invalidated at an epoch strictly newer than `since_epoch`.
    #[inline]
    pub fn is_key_retired_since(&self, key: &str, since_epoch: u64) -> bool {
        self.retired_keys
            .lock()
            .map(|g| g.is_retired_since(key, since_epoch))
            .unwrap_or(false)
    }

    fn record_retired_key(&self, key: &str, epoch: u64) {
        if let Ok(mut guard) = self.retired_keys.lock() {
            guard.record(key, epoch);
        }
    }

    /// R3-a3-2 / D30-5 / P1-17: remove every cached range and full copy of object `key` (any etag)
    /// in O(entries of `key`) via `by_object` secondary index; returns the number of entries removed.
    pub fn invalidate_object(&self, key: &str) -> usize {
        // Bump `invalidation_epoch` AND record `key` in `retired_keys` BEFORE clearing RAM AND
        // again inside `self.index.lock()` so any concurrent foreground fetch, cache-hit RAM
        // promotion, or queued background write can NEVER resurrect invalidated (e.g. GDPR-erased)
        // bytes into RAM or disk!
        let ep1 = self
            .invalidation_epoch
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        self.record_retired_key(key, ep1);
        self.ram_invalidate_object(key);
        let mut paths = Vec::new();
        let mut has_log_ops = false;
        if let Ok(mut guard) = self.index.lock() {
            let ep2 = self
                .invalidation_epoch
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
            self.record_retired_key(key, ep2);
            let obj_ids: Vec<u64> = guard
                .by_key_etag
                .get(key)
                .map(|v| v.iter().map(|(_, id)| *id).collect())
                .unwrap_or_default();
            let mut ckeys: Vec<CompactEntryKey> = Vec::new();
            for obj_id in obj_ids {
                if let Some(set) = guard.by_object.get(&obj_id) {
                    ckeys.extend(set.iter().copied());
                }
            }
            if !ckeys.is_empty() {
                let mut log_batch = Vec::new();
                for k in ckeys {
                    if let Some(rem) = guard.remove_entry(&k, &self.cache_dir) {
                        Self::encode_index_del_parts(rem.ckey, &rem.key, &rem.etag, &mut log_batch);
                        paths.push(rem.path);
                    }
                }
                if !paths.is_empty() {
                    let n = paths.len();
                    has_log_ops = Self::enqueue_index_log_op(&mut guard, log_batch, n);
                }
            }
        }
        if has_log_ops {
            self.flush_pending_index_log_ops();
        }
        let n = paths.len();
        for p in paths {
            let _ = fs::remove_file(p);
        }
        n
    }

    pub fn has_full_segment(&self, key: &str, etag: &str) -> bool {
        let etag_norm = normalize_etag(etag);
        self.index
            .lock()
            .map(|g| {
                g.lookup_obj_id(key, &etag_norm)
                    .is_some_and(|obj_id| g.entries.contains_key(&CompactEntryKey::full_segment(obj_id)))
            })
            .unwrap_or(false)
    }

    /// Lock-light RAM-only lookup for `[offset .. offset + len]`, returning `Some(bytes)` only
    /// when already resident in the bounded in-RAM range tier (zero disk or network I/O).
    pub fn get_ram_range(&self, key: &str, etag: &str, offset: u64, len: usize) -> Option<Vec<u8>> {
        if len == 0 {
            return Some(Vec::new());
        }
        let etag_norm = normalize_etag(etag);
        let buf = self.ram_get(key, &etag_norm, offset, len)?;
        self.hits.fetch_add(1, Ordering::Relaxed);
        self.bytes_hit.fetch_add(buf.len() as u64, Ordering::Relaxed);
        Some(buf)
    }

    /// Look up `[offset .. offset + len]` for `(key, etag)`.
    /// Serves directly from an exact cached byte-range file OR via positional `pread` from a
    /// cached full hot segment. Returns `Ok(None)` on cache miss.
    pub fn get_range(
        &self,
        key: &str,
        etag: &str,
        offset: u64,
        len: usize,
    ) -> Result<Option<Vec<u8>>> {
        if len == 0 {
            return Ok(Some(Vec::new()));
        }
        let etag_norm = normalize_etag(etag);
        if let Some(buf) = self.ram_get(key, &etag_norm, offset, len) {
            self.hits.fetch_add(1, Ordering::Relaxed);
            self.bytes_hit.fetch_add(buf.len() as u64, Ordering::Relaxed);
            return Ok(Some(buf));
        }

        // Lookup + LRU recency bump under mutex (zero String allocation!); actual disk I/O runs
        // outside the lock! Capture `lookup_epoch` under the index lock so a concurrent
        // `invalidate_object` prevents stale cache-hit promotion back into RAM (P1-17).
        let (lookup_epoch, lookup): (u64, Option<(CompactEntryKey, PathBuf, u64, u64)>) = {
            let mut guard = self.index.lock().map_err(|_| StorageError::ObjectStore {
                backend: "NvmeRangeCache",
                detail: "cache index lock poisoned".into(),
            })?;
            let epoch = self.invalidation_epoch.load(Ordering::Acquire);
            let found = if let Some(obj_id) = guard.lookup_obj_id(key, &etag_norm) {
                let range_key = CompactEntryKey::range(obj_id, offset, len);
                let full_key = CompactEntryKey::full_segment(obj_id);
                if let Some(meta) = Self::touch_entry(&mut guard, &range_key) {
                    let rel = Self::cache_rel_path(
                        CACHE_KIND_RANGE,
                        key,
                        &etag_norm,
                        offset,
                        meta.data_len as usize,
                    );
                    Some((
                        range_key,
                        self.cache_dir.join(rel),
                        meta.data_offset as u64,
                        meta.disk_bytes,
                    ))
                } else if let Some(meta) = Self::touch_entry(&mut guard, &full_key) {
                    if let Some(req_end) = offset.checked_add(len as u64) {
                        if req_end <= meta.data_len {
                            let rel = Self::cache_rel_path(
                                CACHE_KIND_FULL_SEG,
                                key,
                                &etag_norm,
                                0,
                                meta.data_len as usize,
                            );
                            (meta.data_offset as u64)
                                .checked_add(offset)
                                .map(|read_off| {
                                    (full_key, self.cache_dir.join(rel), read_off, meta.disk_bytes)
                                })
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };
            (epoch, found)
        };

        let Some((matched_key, path, read_offset, disk_bytes)) = lookup else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        };

        match File::open(&path) {
            Ok(file) => match read_file_exact_range(&file, disk_bytes, read_offset, len) {
                Ok(buf) => {
                    let _ = self.ram_put_checked(key, &etag_norm, offset, &buf, Some(lookup_epoch));
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    self.bytes_hit.fetch_add(buf.len() as u64, Ordering::Relaxed);
                    Ok(Some(buf))
                }
                Err(_) => {
                    // Evicted or corrupted concurrently -> gracefully fall back as a miss.
                    self.misses.fetch_add(1, Ordering::Relaxed);
                    Ok(None)
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Concurrently evicted or externally removed -> self-heal index & treat as miss.
                let mut has_log_ops = false;
                if let Ok(mut guard) = self.index.lock() {
                    if let Some(rem) = guard.remove_entry(&matched_key, &self.cache_dir) {
                        let mut del_buf = Vec::new();
                        Self::encode_index_del_parts(rem.ckey, &rem.key, &rem.etag, &mut del_buf);
                        has_log_ops = Self::enqueue_index_log_op(&mut guard, del_buf, 1);
                    }
                }
                if has_log_ops {
                    self.flush_pending_index_log_ops();
                }
                self.misses.fetch_add(1, Ordering::Relaxed);
                Ok(None)
            }
            Err(e) => Err(StorageError::Io(e)),
        }
    }

    /// Synchronously flush any batched `index.log` operations queued by background write-behind.
    pub fn flush_index_log(&self) {
        self.flush_pending_index_log_ops();
    }

    /// Persist a fetched byte range `[offset .. offset + data.len()]` into the NVMe LRU cache
    /// using atomic write-temp + `rename`.
    pub fn put_range(&self, key: &str, etag: &str, offset: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() || self.max_bytes == 0 {
            return Ok(());
        }
        let etag_norm = normalize_etag(etag);
        let published = self.insert_entry_for_source_checked(
            CACHE_KIND_RANGE,
            key,
            &etag_norm,
            offset,
            data,
            None,
            None,
            true,
        )?;
        if published {
            self.ram_put(key, &etag_norm, offset, data);
        }
        Ok(())
    }

    /// Epoch-fenced foreground range insert (P1-17): aborts both NVMe disk and RAM insertion if
    /// `invalidation_epoch` advanced since `expected_epoch` (captured before remote GET).
    pub fn put_range_checked(
        &self,
        key: &str,
        etag: &str,
        offset: u64,
        data: &[u8],
        expected_epoch: u64,
    ) -> Result<()> {
        self.put_range_for_source_checked(key, etag, offset, data, expected_epoch, expected_epoch)
    }

    /// Epoch- and retired-key-fenced foreground range insert (P1-17): rejects stale fills when
    /// EITHER `key` was invalidated after `source_epoch` (reader open time) OR `invalidation_epoch`
    /// changed since `fetch_epoch` (captured immediately before the remote GET).
    pub fn put_range_for_source_checked(
        &self,
        key: &str,
        etag: &str,
        offset: u64,
        data: &[u8],
        source_epoch: u64,
        fetch_epoch: u64,
    ) -> Result<()> {
        if data.is_empty() || self.max_bytes == 0 {
            return Ok(());
        }
        let etag_norm = normalize_etag(etag);
        let published = self.insert_entry_for_source_checked(
            CACHE_KIND_RANGE,
            key,
            &etag_norm,
            offset,
            data,
            Some(fetch_epoch),
            Some(source_epoch),
            true,
        )?;
        if published {
            let _ = self.ram_put_for_source_checked(
                key,
                &etag_norm,
                offset,
                data,
                Some(fetch_epoch),
                Some(source_epoch),
            );
        }
        Ok(())
    }

    /// Query-hot-path best-effort range caching: immediately inserts into the bounded RAM range
    /// tier (nanosecond repeat/concurrent hits) and offloads local NVMe `.rng` file writes +
    /// batched `index.log` appends to a bounded shared background write-behind pool so low-IOPS
    /// cloud disks NEVER stall uncached multi-stripe scans!
    ///
    /// Falls back to synchronous [`Self::put_range`] when the RAM tier is disabled (tiny test
    /// caches below `MIN_DISK_BYTES_FOR_RAM_TIER`).
    pub fn put_range_background(
        self: &Arc<Self>,
        key: &str,
        etag: &str,
        offset: u64,
        data: &[u8],
    ) {
        if data.is_empty() || self.max_bytes == 0 {
            return;
        }
        let enqueued_epoch = self.invalidation_epoch.load(Ordering::Acquire);
        if self.ram_max_bytes_per_shard == 0 {
            let _ = self.put_range_checked(key, etag, offset, data, enqueued_epoch);
            return;
        }
        let etag_norm = normalize_etag(etag);
        if !self.ram_put_checked(key, &etag_norm, offset, data, Some(enqueued_epoch)) {
            return;
        }
        // Double-check against concurrent `invalidate_object` (GDPR erasure) before enqueueing:
        if self.invalidation_epoch.load(Ordering::Acquire) != enqueued_epoch {
            self.ram_invalidate_object(key);
            return;
        }
        bg_range_write_pool().enqueue(
            Arc::downgrade(self),
            key.to_string(),
            etag_norm,
            offset,
            data.to_vec(),
            enqueued_epoch,
        );
    }

    /// Persist an entire hot segment into the NVMe LRU cache using atomic write-temp + `rename`.
    pub fn put_full_segment(&self, key: &str, etag: &str, data: &[u8]) -> Result<()> {
        if data.is_empty() || self.max_bytes == 0 {
            return Ok(());
        }
        let etag_norm = normalize_etag(etag);
        self.insert_entry_checked(CACHE_KIND_FULL_SEG, key, &etag_norm, 0, data, None, true)
    }

    /// Epoch-fenced foreground full-segment insert (P1-17).
    pub fn put_full_segment_checked(
        &self,
        key: &str,
        etag: &str,
        data: &[u8],
        expected_epoch: u64,
    ) -> Result<()> {
        self.put_full_segment_for_source_checked(key, etag, data, expected_epoch, expected_epoch)
    }

    /// Epoch- and retired-key-fenced foreground full-segment insert (P1-17).
    pub fn put_full_segment_for_source_checked(
        &self,
        key: &str,
        etag: &str,
        data: &[u8],
        source_epoch: u64,
        fetch_epoch: u64,
    ) -> Result<()> {
        if data.is_empty() || self.max_bytes == 0 {
            return Ok(());
        }
        let etag_norm = normalize_etag(etag);
        let _ = self.insert_entry_for_source_checked(
            CACHE_KIND_FULL_SEG,
            key,
            &etag_norm,
            0,
            data,
            Some(fetch_epoch),
            Some(source_epoch),
            true,
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_entry_checked(
        &self,
        kind: u8,
        key: &str,
        etag_norm: &str,
        offset: u64,
        data: &[u8],
        expected_invalidation_epoch: Option<u64>,
        flush_log_now: bool,
    ) -> Result<()> {
        let _ = self.insert_entry_for_source_checked(
            kind,
            key,
            etag_norm,
            offset,
            data,
            expected_invalidation_epoch,
            None,
            flush_log_now,
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_entry_for_source_checked(
        &self,
        kind: u8,
        key: &str,
        etag_norm: &str,
        offset: u64,
        data: &[u8],
        expected_invalidation_epoch: Option<u64>,
        source_epoch: Option<u64>,
        flush_log_now: bool,
    ) -> Result<bool> {
        let is_stale = || {
            expected_invalidation_epoch
                .is_some_and(|ep| self.invalidation_epoch.load(Ordering::Acquire) != ep)
                || source_epoch.is_some_and(|se| self.is_key_retired_since(key, se))
        };
        if is_stale() {
            return Ok(false);
        }
        let header = Self::encode_header(kind, key, etag_norm, offset, data.len() as u64);
        let total_disk_bytes = (header.len() + data.len()) as u64;
        if total_disk_bytes > self.max_bytes {
            // Single entry exceeds entire cache budget; skip to avoid thrashing existing entries.
            return Ok(false);
        }
        let Ok(data_offset_u32) = u32::try_from(header.len()) else {
            return Ok(false);
        };

        let rel_path = Self::cache_rel_path(kind, key, etag_norm, offset, data.len());
        let target_path = self.cache_dir.join(&rel_path);

        // Pre-eviction & in-flight quota reservation under lock BEFORE writing the temp file so
        // `N` concurrent misses can NEVER overshoot `self.max_bytes` on NVMe (`P2-2`) or exceed
        // `self.max_entries` / `self.max_index_ram_bytes`!
        let mut pre_evicted: Vec<RemovedEntry> = Vec::new();
        let mut pre_evicted_count = 0u64;
        let mut pre_evicted_bytes = 0u64;
        let mut pre_has_log_ops = false;
        let reserved = {
            let mut guard = self.index.lock().map_err(|_| StorageError::ObjectStore {
                backend: "NvmeRangeCache",
                detail: "cache index lock poisoned".into(),
            })?;
            if is_stale() {
                return Ok(false);
            }

            // If this exact immutable `(key, etag, range)` is already cached on disk, simply bump
            // its LRU recency without redundant disk writes.
            if let Some(obj_id) = guard.lookup_obj_id(key, etag_norm) {
                let existing_ckey = if kind == CACHE_KIND_FULL_SEG {
                    CompactEntryKey::full_segment(obj_id)
                } else {
                    CompactEntryKey::range(obj_id, offset, data.len())
                };
                if let Some(existing) = guard.entries.get(&existing_ckey).copied() {
                    if existing.disk_bytes == total_disk_bytes
                        && guard
                            .entry_path(existing_ckey, existing.data_len, &self.cache_dir)
                            .is_some_and(|p| p.is_file())
                    {
                        let _ = Self::touch_entry(&mut guard, &existing_ckey);
                        return Ok(true);
                    }
                }
            }

            if guard.inflight_write_bytes.saturating_add(total_disk_bytes) > self.max_bytes {
                // Concurrent in-flight writes already occupy the cache byte budget; skip caching
                // this miss rather than overshooting `max_bytes`.
                return Ok(false);
            }

            let mut pre_log_batch = Vec::new();
            let mut pre_ops_added = 0usize;
            while guard.needs_eviction(
                total_disk_bytes,
                1,
                self.max_bytes,
                self.max_entries,
                self.max_index_ram_bytes,
            ) {
                let Some((_, oldest_key)) = guard.lru_order.pop_first() else {
                    break;
                };
                if let Some(ev) = guard.remove_entry(&oldest_key, &self.cache_dir) {
                    pre_evicted_count += 1;
                    pre_evicted_bytes += ev.meta.disk_bytes;
                    Self::encode_index_del_parts(ev.ckey, &ev.key, &ev.etag, &mut pre_log_batch);
                    pre_evicted.push(ev);
                    pre_ops_added += 1;
                }
            }
            if pre_ops_added > 0 {
                pre_has_log_ops =
                    Self::enqueue_index_log_op(&mut guard, pre_log_batch, pre_ops_added);
            }

            if guard
                .current_bytes
                .saturating_add(guard.inflight_write_bytes)
                .saturating_add(total_disk_bytes)
                <= self.max_bytes
            {
                guard.inflight_write_bytes = guard
                    .inflight_write_bytes
                    .saturating_add(total_disk_bytes);
                guard.inc_inflight_path(&rel_path);
                true
            } else {
                false
            }
        };

        if pre_has_log_ops && flush_log_now {
            self.flush_pending_index_log_ops();
        }

        // Unlink pre-evicted files & mirror evictions to RAM tier BEFORE allocating new temp bytes!
        for ev in &pre_evicted {
            self.ram_evict_removed(ev);
        }
        for ev in pre_evicted {
            let _ = fs::remove_file(ev.path);
        }
        if pre_evicted_count > 0 {
            self.evictions
                .fetch_add(pre_evicted_count, Ordering::Relaxed);
            self.bytes_evicted
                .fetch_add(pre_evicted_bytes, Ordering::Relaxed);
        }
        if !reserved {
            return Ok(false);
        }

        let mut inflight_guard = InflightWriteGuard {
            index: &self.index,
            reserved_bytes: total_disk_bytes,
            rel_path: Some(rel_path.clone()),
        };

        let mut full_payload = Vec::with_capacity(header.len() + data.len());
        full_payload.extend_from_slice(&header);
        full_payload.extend_from_slice(data);

        // Atomic write-temp + rename inside 256-hex prefix subdir (no fsync needed for cache).
        atomic_write_file(&target_path, &full_payload, false)?;
        self.bytes_written
            .fetch_add(data.len() as u64, Ordering::Relaxed);

        let mut evicted: Vec<RemovedEntry> = Vec::new();
        let mut evicted_count = 0u64;
        let mut evicted_bytes = 0u64;
        {
            let mut guard = self.index.lock().map_err(|_| StorageError::ObjectStore {
                backend: "NvmeRangeCache",
                detail: "cache index lock poisoned".into(),
            })?;
            // Transition reserved bytes & in-flight path into resident `entries` atomically!
            guard.inflight_write_bytes = guard
                .inflight_write_bytes
                .saturating_sub(total_disk_bytes);
            guard.dec_inflight_path(&rel_path);
            inflight_guard.disarm();

            // If an `invalidate_object` (e.g. GDPR erasure) raced while `atomic_write_file` was in
            // flight, discard this entry without publishing it to `entries` and unlink the file!
            if is_stale() {
                drop(guard);
                let _ = fs::remove_file(&target_path);
                return Ok(false);
            }

            let seq = guard.next_seq;
            guard.next_seq = guard.next_seq.saturating_add(1);

            let obj_id = guard.intern_object(key, etag_norm);
            let ckey = if kind == CACHE_KIND_FULL_SEG {
                CompactEntryKey::full_segment(obj_id)
            } else {
                CompactEntryKey::range(obj_id, offset, data.len())
            };

            let meta = CompactEntryMeta {
                data_offset: data_offset_u32,
                data_len: data.len() as u64,
                disk_bytes: total_disk_bytes,
                last_seq: seq,
            };

            let mut log_batch = Vec::with_capacity(256);
            let mut ops_added = 0usize;
            Self::encode_index_put_parts(kind, key, etag_norm, offset, &meta, &rel_path, &mut log_batch);
            ops_added += 1;

            guard.insert_entry_meta(ckey, meta);

            while guard.needs_eviction(
                0,
                0,
                self.max_bytes,
                self.max_entries,
                self.max_index_ram_bytes,
            ) {
                let Some((oldest_seq, oldest_key)) = guard.lru_order.pop_first() else {
                    break;
                };
                if oldest_key == ckey {
                    // Re-insert self and stop (always keep the freshly written entry if it fits max_bytes).
                    guard.lru_order.insert(oldest_seq, oldest_key);
                    break;
                }
                if let Some(ev) = guard.remove_entry(&oldest_key, &self.cache_dir) {
                    evicted_count += 1;
                    evicted_bytes += ev.meta.disk_bytes;
                    Self::encode_index_del_parts(ev.ckey, &ev.key, &ev.etag, &mut log_batch);
                    evicted.push(ev);
                    ops_added += 1;
                }
            }

            let has_log_ops = Self::enqueue_index_log_op(&mut guard, log_batch, ops_added);
            drop(guard);
            if has_log_ops && flush_log_now {
                self.flush_pending_index_log_ops();
            }
        }

        // Mirror post-commit evictions to RAM tier & unlink files outside the mutex.
        for ev in &evicted {
            self.ram_evict_removed(ev);
        }
        for ev in evicted {
            let _ = fs::remove_file(ev.path);
        }
        if evicted_count > 0 {
            self.evictions.fetch_add(evicted_count, Ordering::Relaxed);
            self.bytes_evicted
                .fetch_add(evicted_bytes, Ordering::Relaxed);
        }

        Ok(true)
    }

    fn touch_entry(index: &mut NvmeCacheIndex, ckey: &CompactEntryKey) -> Option<CompactEntryMeta> {
        let next_seq = index.next_seq;
        let entry = index.entries.get_mut(ckey)?;
        let old_seq = entry.last_seq;
        entry.last_seq = next_seq;
        let copied = *entry;
        index.next_seq = index.next_seq.saturating_add(1);
        index.lru_order.remove(&old_seq);
        index.lru_order.insert(next_seq, *ckey);
        Some(copied)
    }

    fn cache_rel_hash(
        kind: u8,
        key: &str,
        etag_norm: &str,
        offset: u64,
        len: usize,
    ) -> [u8; 32] {
        let mut h = Sha256Hasher::new();
        h.update(&[kind]);
        h.update(&(key.len() as u32).to_le_bytes());
        h.update(key.as_bytes());
        h.update(&(etag_norm.len() as u32).to_le_bytes());
        h.update(etag_norm.as_bytes());
        h.update(&offset.to_le_bytes());
        h.update(&(len as u64).to_le_bytes());
        h.finalize()
    }

    fn rel_path_from_hash(hash: &[u8; 32]) -> String {
        let hash_hex = hex_encode(hash);
        let shard = &hash_hex[..2];
        format!("{shard}/{hash_hex}.{CACHE_EXT}")
    }

    fn cache_rel_path(
        kind: u8,
        key: &str,
        etag_norm: &str,
        offset: u64,
        len: usize,
    ) -> String {
        let hash = Self::cache_rel_hash(kind, key, etag_norm, offset, len);
        Self::rel_path_from_hash(&hash)
    }

    fn encode_header(
        kind: u8,
        key: &str,
        etag_norm: &str,
        offset: u64,
        data_len: u64,
    ) -> Vec<u8> {
        // Format: [magic: 8B][kind: 1B][key_len: u32][etag_len: u32][offset: u64][data_len: u64][key][etag]
        let mut out = Vec::with_capacity(8 + 1 + 4 + 4 + 8 + 8 + key.len() + etag_norm.len());
        out.extend_from_slice(&CACHE_FILE_MAGIC);
        out.push(kind);
        out.extend_from_slice(&(key.len() as u32).to_le_bytes());
        out.extend_from_slice(&(etag_norm.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(key.as_bytes());
        out.extend_from_slice(etag_norm.as_bytes());
        out
    }

    fn parse_cache_file_header(path: &Path, disk_bytes: u64) -> Result<ParsedCacheHeader> {
        const FIXED_HDR: usize = 8 + 1 + 4 + 4 + 8 + 8;
        if (disk_bytes as usize) < FIXED_HDR {
            return Err(StorageError::Corrupt {
                kind: "NvmeRangeCache",
                detail: "truncated cache header".into(),
            });
        }
        let mut f = File::open(path)?;
        let mut fixed = [0u8; FIXED_HDR];
        f.read_exact(&mut fixed)?;
        if fixed[0..8] != CACHE_FILE_MAGIC {
            return Err(StorageError::Corrupt {
                kind: "NvmeRangeCache",
                detail: "invalid cache file magic".into(),
            });
        }
        let kind = fixed[8];
        let key_len = u32::from_le_bytes(fixed[9..13].try_into().unwrap()) as usize;
        let etag_len = u32::from_le_bytes(fixed[13..17].try_into().unwrap()) as usize;
        let offset = u64::from_le_bytes(fixed[17..25].try_into().unwrap());
        let data_len = u64::from_le_bytes(fixed[25..33].try_into().unwrap());

        if key_len > 4096 || etag_len > 512 {
            return Err(StorageError::Corrupt {
                kind: "NvmeRangeCache",
                detail: "oversized cache key/etag".into(),
            });
        }
        let header_len = (FIXED_HDR + key_len + etag_len) as u64;
        if header_len.saturating_add(data_len) != disk_bytes {
            return Err(StorageError::Corrupt {
                kind: "NvmeRangeCache",
                detail: "cache file size mismatch".into(),
            });
        }

        let mut str_buf = vec![0u8; key_len + etag_len];
        f.read_exact(&mut str_buf)?;
        let key = std::str::from_utf8(&str_buf[..key_len])
            .map_err(|_| StorageError::Corrupt {
                kind: "NvmeRangeCache",
                detail: "non-UTF8 key".into(),
            })?
            .to_string();
        let etag = std::str::from_utf8(&str_buf[key_len..])
            .map_err(|_| StorageError::Corrupt {
                kind: "NvmeRangeCache",
                detail: "non-UTF8 etag".into(),
            })?
            .to_string();

        match kind {
            CACHE_KIND_RANGE => {
                usize::try_from(data_len).map_err(|_| StorageError::Corrupt {
                    kind: "NvmeRangeCache",
                    detail: "cache range length exceeds usize".into(),
                })?;
            }
            CACHE_KIND_FULL_SEG => {}
            _ => {
                return Err(StorageError::Corrupt {
                    kind: "NvmeRangeCache",
                    detail: format!("unknown cache entry kind {kind}"),
                });
            }
        }
        Ok(ParsedCacheHeader {
            kind,
            key,
            etag,
            offset,
            data_offset: header_len,
            data_len,
        })
    }
}

/// Shared bounded background NVMe range-cache write-behind pool (`rc.13`): absorbs bursts of
/// best-effort `cache_range_hint` disk writes off the query critical path while bounding queued
/// RAM (`32 MiB`) and batching `index.log` appends (64× fewer log flushes).
///
/// Holds only `Weak<NvmeRangeCache>` so dropped caches free immediately with zero Arc cycles.
const BG_RANGE_WRITE_QUEUE_CAP: usize = 4_096;
const BG_RANGE_WRITE_MAX_PENDING_BYTES: usize = 32 * 1024 * 1024;
const BG_RANGE_WRITE_LOG_FLUSH_BATCH: usize = 64;

struct BgRangeWriteItem {
    cache: Weak<NvmeRangeCache>,
    key: String,
    etag_norm: String,
    offset: u64,
    data: Vec<u8>,
    enqueued_epoch: u64,
}

struct PendingBytesGuard {
    counter: Arc<AtomicUsize>,
    len: usize,
}

impl Drop for PendingBytesGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(self.len, Ordering::AcqRel);
    }
}

struct BgRangeWritePool {
    queue: Arc<(Mutex<VecDeque<BgRangeWriteItem>>, std::sync::Condvar)>,
    pending_bytes: Arc<AtomicUsize>,
}

impl BgRangeWritePool {
    fn new() -> Self {
        let queue = Arc::new((
            Mutex::new(VecDeque::<BgRangeWriteItem>::with_capacity(64)),
            std::sync::Condvar::new(),
        ));
        let pending_bytes = Arc::new(AtomicUsize::new(0));
        for idx in 0..2usize {
            let queue_cl = Arc::clone(&queue);
            let pending_cl = Arc::clone(&pending_bytes);
            let _ = std::thread::Builder::new()
                .name(format!("nano-range-wb-{idx}"))
                .spawn(move || {
                    let mut pending_flush: Vec<Arc<NvmeRangeCache>> = Vec::new();
                    let mut batch_ops = 0usize;
                    let flush_dirty_caches =
                        |caches: &mut Vec<Arc<NvmeRangeCache>>, ops: &mut usize| {
                            for c in caches.drain(..) {
                                c.flush_pending_index_log_ops();
                            }
                            *ops = 0;
                        };
                    let (lock, cvar) = &*queue_cl;
                    loop {
                        // Pop without holding the queue mutex across `Condvar::wait`! Whenever
                        // the queue drains, flush dirty `index.log` entries and drop ALL
                        // `Arc<NvmeRangeCache>` handles BEFORE parking on `cvar.wait` so peer
                        // workers and cache drops are never starved.
                        let item = {
                            let Ok(mut guard) = lock.lock() else {
                                flush_dirty_caches(&mut pending_flush, &mut batch_ops);
                                break;
                            };
                            if let Some(item) = guard.pop_front() {
                                item
                            } else if !pending_flush.is_empty() {
                                drop(guard);
                                flush_dirty_caches(&mut pending_flush, &mut batch_ops);
                                continue;
                            } else {
                                loop {
                                    if let Some(item) = guard.pop_front() {
                                        break item;
                                    }
                                    match cvar.wait(guard) {
                                        Ok(g) => guard = g,
                                        Err(_) => return,
                                    }
                                }
                            }
                        };
                        let _pending_guard = PendingBytesGuard {
                            counter: Arc::clone(&pending_cl),
                            len: item.data.len(),
                        };
                        if let Some(cache) = item.cache.upgrade() {
                            let _ = cache.insert_entry_checked(
                                CACHE_KIND_RANGE,
                                &item.key,
                                &item.etag_norm,
                                item.offset,
                                &item.data,
                                Some(item.enqueued_epoch),
                                false,
                            );
                            if !pending_flush.iter().any(|c| Arc::ptr_eq(c, &cache)) {
                                pending_flush.push(cache);
                            }
                            batch_ops += 1;
                            if batch_ops >= BG_RANGE_WRITE_LOG_FLUSH_BATCH {
                                flush_dirty_caches(&mut pending_flush, &mut batch_ops);
                            }
                        }
                    }
                });
        }
        Self {
            queue,
            pending_bytes,
        }
    }

    fn enqueue(
        &self,
        cache: Weak<NvmeRangeCache>,
        key: String,
        etag_norm: String,
        offset: u64,
        data: Vec<u8>,
        enqueued_epoch: u64,
    ) {
        let len = data.len();
        if len == 0 || len > BG_RANGE_WRITE_MAX_PENDING_BYTES {
            return;
        }
        let prev = self.pending_bytes.fetch_add(len, Ordering::AcqRel);
        if prev.saturating_add(len) > BG_RANGE_WRITE_MAX_PENDING_BYTES {
            self.pending_bytes.fetch_sub(len, Ordering::AcqRel);
            return;
        }
        let (lock, cvar) = &*self.queue;
        let Ok(mut guard) = lock.lock() else {
            self.pending_bytes.fetch_sub(len, Ordering::AcqRel);
            return;
        };
        if guard.len() >= BG_RANGE_WRITE_QUEUE_CAP {
            drop(guard);
            self.pending_bytes.fetch_sub(len, Ordering::AcqRel);
            return;
        }
        guard.push_back(BgRangeWriteItem {
            cache,
            key,
            etag_norm,
            offset,
            data,
            enqueued_epoch,
        });
        drop(guard);
        cvar.notify_one();
    }
}

fn bg_range_write_pool() -> &'static BgRangeWritePool {
    static POOL: OnceLock<BgRangeWritePool> = OnceLock::new();
    POOL.get_or_init(BgRangeWritePool::new)
}

// =============================================================================
// 4. Latency-Injected `SimulatedS3Store` Wrapper + Telemetry
// =============================================================================

/// Thread-safe atomic counters tracking object-store requests, transfer bytes, and NVMe cache hits.
#[derive(Debug, Default)]
pub struct ObjectStoreTelemetry {
    pub range_gets: AtomicU64,
    pub full_gets: AtomicU64,
    pub head_ops: AtomicU64,
    pub put_ops: AtomicU64,
    pub delete_ops: AtomicU64,
    pub list_ops: AtomicU64,
    pub bytes_transferred: AtomicU64,
    pub cache_hits: AtomicU64,
    pub simulated_rtt_ms: AtomicU64,
}

/// Immutable snapshot of `ObjectStoreTelemetry`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ObjectStoreTelemetrySnapshot {
    pub range_gets: u64,
    pub full_gets: u64,
    pub head_ops: u64,
    pub put_ops: u64,
    pub delete_ops: u64,
    pub list_ops: u64,
    pub bytes_transferred: u64,
    pub cache_hits: u64,
    pub simulated_rtt_ms: u64,
}

impl ObjectStoreTelemetry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn snapshot(&self) -> ObjectStoreTelemetrySnapshot {
        ObjectStoreTelemetrySnapshot {
            range_gets: self.range_gets.load(Ordering::Relaxed),
            full_gets: self.full_gets.load(Ordering::Relaxed),
            head_ops: self.head_ops.load(Ordering::Relaxed),
            put_ops: self.put_ops.load(Ordering::Relaxed),
            delete_ops: self.delete_ops.load(Ordering::Relaxed),
            list_ops: self.list_ops.load(Ordering::Relaxed),
            bytes_transferred: self.bytes_transferred.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            simulated_rtt_ms: self.simulated_rtt_ms.load(Ordering::Relaxed),
        }
    }

    pub fn reset(&self) {
        self.range_gets.store(0, Ordering::Relaxed);
        self.full_gets.store(0, Ordering::Relaxed);
        self.head_ops.store(0, Ordering::Relaxed);
        self.put_ops.store(0, Ordering::Relaxed);
        self.delete_ops.store(0, Ordering::Relaxed);
        self.list_ops.store(0, Ordering::Relaxed);
        self.bytes_transferred.store(0, Ordering::Relaxed);
        self.cache_hits.store(0, Ordering::Relaxed);
        self.simulated_rtt_ms.store(0, Ordering::Relaxed);
    }
}

/// `ObjectStore` wrapper that injects realistic per-GET S3 RTT latency (e.g. `50 ms`) and records
/// exact request/byte/cache-hit telemetry.
pub struct SimulatedS3Store {
    inner: Arc<dyn ObjectStore>,
    get_latency: Duration,
    real_sleep: bool,
    telemetry: Arc<ObjectStoreTelemetry>,
}

impl std::fmt::Debug for SimulatedS3Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimulatedS3Store")
            .field("get_latency", &self.get_latency)
            .field("real_sleep", &self.real_sleep)
            .field("telemetry", &self.telemetry.snapshot())
            .finish()
    }
}

impl SimulatedS3Store {
    pub fn new(inner: Arc<dyn ObjectStore>, get_latency: Duration) -> Self {
        Self::with_telemetry(inner, get_latency, ObjectStoreTelemetry::new())
    }

    pub fn with_telemetry(
        inner: Arc<dyn ObjectStore>,
        get_latency: Duration,
        telemetry: Arc<ObjectStoreTelemetry>,
    ) -> Self {
        Self {
            inner,
            get_latency,
            real_sleep: true,
            telemetry,
        }
    }

    /// Enable or disable real `std::thread::sleep(get_latency)` on each GET (default `true`).
    pub fn with_real_sleep(mut self, enabled: bool) -> Self {
        self.real_sleep = enabled;
        self
    }

    pub fn get_latency(&self) -> Duration {
        self.get_latency
    }

    pub fn telemetry(&self) -> &Arc<ObjectStoreTelemetry> {
        &self.telemetry
    }

    pub fn snapshot(&self) -> ObjectStoreTelemetrySnapshot {
        self.telemetry.snapshot()
    }

    pub fn reset_telemetry(&self) {
        self.telemetry.reset();
    }

    pub fn range_gets(&self) -> u64 {
        self.telemetry.range_gets.load(Ordering::Relaxed)
    }

    pub fn full_gets(&self) -> u64 {
        self.telemetry.full_gets.load(Ordering::Relaxed)
    }

    pub fn list_ops(&self) -> u64 {
        self.telemetry.list_ops.load(Ordering::Relaxed)
    }

    pub fn bytes_transferred(&self) -> u64 {
        self.telemetry.bytes_transferred.load(Ordering::Relaxed)
    }

    pub fn cache_hits(&self) -> u64 {
        self.telemetry.cache_hits.load(Ordering::Relaxed)
    }

    fn sleep_get_rtt(&self) {
        if self.real_sleep && !self.get_latency.is_zero() {
            std::thread::sleep(self.get_latency);
        }
        let rtt_ms = self.get_latency.as_millis() as u64;
        if rtt_ms > 0 {
            self.telemetry
                .simulated_rtt_ms
                .fetch_add(rtt_ms, Ordering::Relaxed);
        }
    }
}

impl ObjectStore for SimulatedS3Store {
    fn head(&self, key: &str) -> Result<ObjectMeta> {
        self.telemetry.head_ops.fetch_add(1, Ordering::Relaxed);
        self.inner.head(key)
    }

    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        self.sleep_get_rtt();
        let data = self.inner.get_range(key, offset, len)?;
        self.telemetry.range_gets.fetch_add(1, Ordering::Relaxed);
        self.telemetry
            .bytes_transferred
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        Ok(data)
    }

    fn get_all(&self, key: &str) -> Result<Vec<u8>> {
        self.sleep_get_rtt();
        let data = self.inner.get_all(key)?;
        self.telemetry.full_gets.fetch_add(1, Ordering::Relaxed);
        self.telemetry
            .bytes_transferred
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        Ok(data)
    }

    fn download_to_path(&self, key: &str, dest: &Path) -> Result<(u64, String)> {
        self.sleep_get_rtt();
        let (bytes, sha) = self.inner.download_to_path(key, dest)?;
        self.telemetry.full_gets.fetch_add(1, Ordering::Relaxed);
        self.telemetry
            .bytes_transferred
            .fetch_add(bytes, Ordering::Relaxed);
        Ok((bytes, sha))
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<ObjectMeta> {
        self.telemetry.put_ops.fetch_add(1, Ordering::Relaxed);
        self.inner.put(key, data)
    }

    fn put_if_match(
        &self,
        key: &str,
        data: &[u8],
        expected_etag: Option<&str>,
    ) -> Result<ObjectMeta> {
        self.telemetry.put_ops.fetch_add(1, Ordering::Relaxed);
        self.inner.put_if_match(key, data, expected_etag)
    }

    fn delete(&self, key: &str) -> Result<()> {
        self.telemetry.delete_ops.fetch_add(1, Ordering::Relaxed);
        self.inner.delete(key)
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        self.telemetry.list_ops.fetch_add(1, Ordering::Relaxed);
        self.inner.list_prefix(prefix)
    }

    fn record_cache_hit(&self, _bytes: u64) {
        self.telemetry.cache_hits.fetch_add(1, Ordering::Relaxed);
    }
}

// =============================================================================
// Unit & Integration Tests (including Cold-S3 Proof Gate + Live Mock S3 Server)
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::{QueryEngine, EXECUTED_GEAR_HEADER_ONLY};
    use crate::storage::{SegmentReader, SegmentWriter, WriterConfig};
    use crate::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
    use serde_json::{json, Value};
    use std::time::Instant;

    fn make_record(
        event_time_ms: i64,
        class_uid: u32,
        source_type_id: u16,
        source_type: &str,
        rand62: u64,
        payload: Value,
    ) -> OcsfRecord {
        let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
        OcsfRecord {
            id: mint_uuidv8(event_time_ms, class_uid, 1, rand62),
            event_time_ms,
            ingest_time_ms: event_time_ms + 20,
            class_uid,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id,
            source_type: source_type.to_string(),
            payload,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        }
    }

    // -------------------------------------------------------------------------
    // RFC 4231 HMAC-SHA256 & Official AWS SigV4 Test Vectors
    // -------------------------------------------------------------------------

    #[test]
    fn test_hmac_sha256_rfc4231_vectors() {
        // Test Case 1: Key = 20 bytes of 0x0b, Data = "Hi There"
        assert_eq!(
            hex_encode(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?"
        assert_eq!(
            hex_encode(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test Case 6 (long key > 64 bytes): Key = 131 bytes of 0xaa
        assert_eq!(
            hex_encode(&hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn test_aws_sigv4_official_s3_vectors() {
        // Official AWS S3 SigV4 docs Example: GET Object with Range header!
        // Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
        let out = sign_sigv4_request(
            "GET",
            "/test.txt",
            &[],
            &[
                ("host", "examplebucket.s3.amazonaws.com"),
                ("range", "bytes=0-9"),
                ("x-amz-content-sha256", EMPTY_SHA256_HEX),
                ("x-amz-date", "20130524T000000Z"),
            ],
            EMPTY_SHA256_HEX,
            "us-east-1",
            "s3",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "20130524T000000Z",
            "20130524",
        );
        assert_eq!(
            out.signed_headers,
            "host;range;x-amz-content-sha256;x-amz-date"
        );
        assert_eq!(
            out.signature,
            "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        assert_eq!(
            out.authorization,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );

        // Official AWS S3 SigV4 docs Example: PUT Object with payload SHA-256!
        let payload = b"Welcome to Amazon S3.";
        let payload_hash = hex_encode(&sha256(payload));
        assert_eq!(
            payload_hash,
            "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"
        );
        let put_out = sign_sigv4_request(
            "PUT",
            "/test%24file.text",
            &[],
            &[
                ("date", "Fri, 24 May 2013 00:00:00 GMT"),
                ("host", "examplebucket.s3.amazonaws.com"),
                ("x-amz-content-sha256", &payload_hash),
                ("x-amz-date", "20130524T000000Z"),
                ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
            ],
            &payload_hash,
            "us-east-1",
            "s3",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "20130524T000000Z",
            "20130524",
        );
        assert_eq!(
            put_out.signature,
            "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
        );

        // Verify path-style vs virtual-host-style target URL generation + redacted Debug.
        let cfg_path = S3Config::new(
            "https://acct123.r2.cloudflarestorage.com",
            "nano-lake",
            "auto",
            "AKIA_TEST",
            "SUPER_SECRET_KEY",
        )
        .with_prefix("tenant-a")
        .with_path_style(true);
        let dbg_str = format!("{cfg_path:?}");
        assert!(!dbg_str.contains("SUPER_SECRET_KEY"));
        assert!(dbg_str.contains("[REDACTED]"));

        let s3_path = S3CompatObjectStore::new(cfg_path).unwrap();
        let (host_p, uri_p, url_p) = s3_path.build_request_target(Some("tenant-a/seg 1.seg"), "");
        assert_eq!(host_p, "acct123.r2.cloudflarestorage.com");
        assert_eq!(uri_p, "/nano-lake/tenant-a/seg%201.seg");
        assert_eq!(
            url_p,
            "https://acct123.r2.cloudflarestorage.com/nano-lake/tenant-a/seg%201.seg"
        );

        let cfg_vhost = S3Config::new(
            "https://s3.us-east-1.amazonaws.com",
            "nano-lake",
            "us-east-1",
            "AKIA_TEST",
            "SECRET",
        )
        .with_path_style(false);
        let s3_vhost = S3CompatObjectStore::new(cfg_vhost).unwrap();
        let (host_v, uri_v, url_v) = s3_vhost.build_request_target(Some("segments/s1.seg"), "");
        assert_eq!(host_v, "nano-lake.s3.us-east-1.amazonaws.com");
        assert_eq!(uri_v, "/segments/s1.seg");
        assert_eq!(
            url_v,
            "https://nano-lake.s3.us-east-1.amazonaws.com/segments/s1.seg"
        );
    }

    // -------------------------------------------------------------------------
    // ObjectStore Conformance Suite (InMemory + LocalFs)
    // -------------------------------------------------------------------------

    fn assert_store_conformance(store: &dyn ObjectStore) {
        // 1. Missing object errors cleanly with NotFound.
        assert!(matches!(
            store.head("missing/key.seg"),
            Err(StorageError::NotFound { .. })
        ));
        assert!(matches!(
            store.get_all("missing/key.seg"),
            Err(StorageError::NotFound { .. })
        ));

        // 2. Reject path traversal & illegal keys.
        assert!(matches!(
            store.put("../escape.seg", b"bad"),
            Err(StorageError::InvalidKey { .. })
        ));
        assert!(matches!(
            store.put("/leading.seg", b"bad"),
            Err(StorageError::InvalidKey { .. })
        ));

        // 3. Put + Head + GetAll + GetRange.
        let payload = b"0123456789abcdefghijklmnopqrstuvwxyz";
        let m1 = store.put("segments/2026/a.seg", payload).unwrap();
        assert_eq!(m1.key, "segments/2026/a.seg");
        assert_eq!(m1.size, payload.len() as u64);
        assert!(!m1.etag.is_empty());

        let h1 = store.head("segments/2026/a.seg").unwrap();
        assert_eq!(h1.size, m1.size);
        assert_eq!(h1.etag, m1.etag);
        assert_eq!(store.get_all("segments/2026/a.seg").unwrap(), payload);
        assert_eq!(
            store.get_range("segments/2026/a.seg", 10, 6).unwrap(),
            b"abcdef"
        );
        assert!(store.get_range("segments/2026/a.seg", 30, 10).is_err());

        // 4. Atomic CAS `put_if_match` (If-None-Match:* & If-Match:"etag").
        let cas0 = store
            .put_if_match("manifest.json", br#"{"gen":1}"#, None)
            .unwrap();
        // Duplicate create-only MUST fail with CasConflict!
        assert!(matches!(
            store.put_if_match("manifest.json", br#"{"gen":99}"#, None),
            Err(StorageError::CasConflict { .. })
        ));
        // Update with matching ETag succeeds and rotates ETag!
        let cas1 = store
            .put_if_match("manifest.json", br#"{"gen":2}"#, Some(&cas0.etag))
            .unwrap();
        assert_ne!(cas1.etag, cas0.etag);
        // Stale ETag MUST be rejected cleanly!
        assert!(matches!(
            store.put_if_match("manifest.json", br#"{"gen":3}"#, Some(&cas0.etag)),
            Err(StorageError::CasConflict { .. })
        ));
        // Updating non-existent key with Some(etag) MUST fail with CasConflict!
        assert!(matches!(
            store.put_if_match("nonexistent.json", b"{}", Some("deadbeef")),
            Err(StorageError::CasConflict { .. })
        ));
        assert_eq!(store.get_all("manifest.json").unwrap(), br#"{"gen":2}"#);

        // 5. List prefix + sorting + Delete.
        store.put("segments/2026/b.seg", b"bbb").unwrap();
        store.put("other/c.seg", b"ccc").unwrap();
        let segs = store.list_prefix("segments/2026/").unwrap();
        let keys: Vec<&str> = segs.iter().map(|m| m.key.as_str()).collect();
        assert_eq!(keys, vec!["segments/2026/a.seg", "segments/2026/b.seg"]);

        store.delete("segments/2026/a.seg").unwrap();
        store.delete("segments/2026/a.seg").unwrap(); // idempotent
        assert!(matches!(
            store.head("segments/2026/a.seg"),
            Err(StorageError::NotFound { .. })
        ));
    }

    #[test]
    fn test_in_memory_and_local_fs_object_stores() {
        let mem = InMemoryObjectStore::new();
        assert_store_conformance(&mem);

        let dir = tempfile::tempdir().unwrap();
        let fs_store = LocalFsObjectStore::new(dir.path()).unwrap();
        assert_store_conformance(&fs_store);
    }

    // -------------------------------------------------------------------------
    // Live Local HTTP Mock S3 Server Test for `S3CompatObjectStore`
    // -------------------------------------------------------------------------

    #[test]
    fn test_s3_compat_object_store_live_http_sigv4_range_cas_list() {
        use axum::body::Bytes;
        use axum::extract::{Path as AxumPath, Query, State};
        use axum::http::{HeaderMap, StatusCode};
        use axum::response::{IntoResponse, Response};
        use axum::routing::any;
        use axum::Router;

        #[derive(Clone)]
        struct MockS3State {
            store: Arc<InMemoryObjectStore>,
            saw_sigv4: Arc<AtomicU64>,
        }

        fn verify_sigv4_headers(headers: &HeaderMap, saw: &AtomicU64) -> bool {
            let auth_ok = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.starts_with("AWS4-HMAC-SHA256 Credential=AKIA_MOCK/"))
                .unwrap_or(false);
            let date_ok = headers.contains_key("x-amz-date");
            let sha_ok = headers.contains_key("x-amz-content-sha256");
            if auth_ok && date_ok && sha_ok {
                saw.fetch_add(1, Ordering::Relaxed);
                true
            } else {
                false
            }
        }

        async fn handle_bucket(
            State(st): State<MockS3State>,
            AxumPath(_bucket): AxumPath<String>,
            Query(params): Query<HashMap<String, String>>,
            headers: HeaderMap,
        ) -> Response {
            if !verify_sigv4_headers(&headers, &st.saw_sigv4) {
                return (StatusCode::FORBIDDEN, "missing sigv4").into_response();
            }
            let prefix = params.get("prefix").map(|s| s.as_str()).unwrap_or("");
            let items = st.store.list_prefix(prefix).unwrap_or_default();
            let mut xml = String::from(
                r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated>"#,
            );
            for item in items {
                xml.push_str(&format!(
                    "<Contents><Key>{}</Key><Size>{}</Size><ETag>&quot;{}&quot;</ETag><LastModified>2026-11-26T00:00:00Z</LastModified></Contents>",
                    item.key, item.size, item.etag
                ));
            }
            xml.push_str("</ListBucketResult>");
            (StatusCode::OK, [("content-type", "application/xml")], xml).into_response()
        }

        async fn handle_object(
            State(st): State<MockS3State>,
            AxumPath((_bucket, key)): AxumPath<(String, String)>,
            method: axum::http::Method,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            if !verify_sigv4_headers(&headers, &st.saw_sigv4) {
                return (StatusCode::FORBIDDEN, "missing sigv4").into_response();
            }
            match method {
                axum::http::Method::HEAD => match st.store.head(&key) {
                    Ok(meta) => (
                        StatusCode::OK,
                        [
                            ("content-length", meta.size.to_string()),
                            ("etag", format!("\"{}\"", meta.etag)),
                        ],
                    )
                        .into_response(),
                    Err(StorageError::NotFound { .. }) => StatusCode::NOT_FOUND.into_response(),
                    Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                },
                axum::http::Method::GET => {
                    if let Some(range_hdr) = headers.get("range").and_then(|v| v.to_str().ok()) {
                        let Some(spec) = range_hdr.strip_prefix("bytes=") else {
                            return StatusCode::BAD_REQUEST.into_response();
                        };
                        let Some((s_str, e_str)) = spec.split_once('-') else {
                            return StatusCode::BAD_REQUEST.into_response();
                        };
                        let Ok(start) = s_str.parse::<u64>() else {
                            return StatusCode::BAD_REQUEST.into_response();
                        };
                        let Ok(end_inc) = e_str.parse::<u64>() else {
                            return StatusCode::BAD_REQUEST.into_response();
                        };
                        if end_inc < start {
                            return StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                        }
                        let len = (end_inc - start + 1) as usize;
                        match st.store.get_range(&key, start, len) {
                            Ok(slice) => (StatusCode::PARTIAL_CONTENT, slice).into_response(),
                            Err(StorageError::NotFound { .. }) => {
                                StatusCode::NOT_FOUND.into_response()
                            }
                            Err(_) => StatusCode::RANGE_NOT_SATISFIABLE.into_response(),
                        }
                    } else {
                        match st.store.get_all(&key) {
                            Ok(data) => (StatusCode::OK, data).into_response(),
                            Err(StorageError::NotFound { .. }) => {
                                StatusCode::NOT_FOUND.into_response()
                            }
                            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                        }
                    }
                }
                axum::http::Method::PUT => {
                    let if_none_match = headers
                        .get("if-none-match")
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.trim().to_string());
                    let if_match = headers
                        .get("if-match")
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.trim().to_string());
                    let res = if if_none_match.as_deref() == Some("*") {
                        st.store.put_if_match(&key, &body, None)
                    } else if let Some(expected) = if_match {
                        st.store.put_if_match(&key, &body, Some(&expected))
                    } else {
                        st.store.put(&key, &body)
                    };
                    match res {
                        Ok(meta) => (
                            StatusCode::OK,
                            [("etag", format!("\"{}\"", meta.etag))],
                        )
                            .into_response(),
                        Err(StorageError::CasConflict { .. }) => {
                            StatusCode::PRECONDITION_FAILED.into_response()
                        }
                        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                    }
                }
                axum::http::Method::DELETE => {
                    let _ = st.store.delete(&key);
                    StatusCode::NO_CONTENT.into_response()
                }
                _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
            }
        }

        let state = MockS3State {
            store: Arc::new(InMemoryObjectStore::new()),
            saw_sigv4: Arc::new(AtomicU64::new(0)),
        };
        let saw_counter = Arc::clone(&state.saw_sigv4);

        let (addr, shutdown_tx) = run_s3_async(async move {
            let app = Router::new()
                .route("/{bucket}", any(handle_bucket))
                .route("/{bucket}/{*key}", any(handle_object))
                .with_state(state);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = rx.await;
                    })
                    .await;
            });
            (addr, tx)
        });

        let s3 = S3CompatObjectStore::new(
            S3Config::new(
                format!("http://{addr}"),
                "nano-test-bucket",
                "us-east-1",
                "AKIA_MOCK",
                "SECRET_MOCK_KEY",
            )
            .with_prefix("lake/prod")
            .with_path_style(true),
        )
        .unwrap();

        assert_store_conformance(&s3);
        assert!(
            saw_counter.load(Ordering::Relaxed) >= 10,
            "expected every S3 HTTP request to carry valid SigV4 headers"
        );
        let _ = shutdown_tx.send(());
    }

    // -------------------------------------------------------------------------
    // `NvmeRangeCache` LRU Eviction, Zero Stale Reads & Restart Rehydration
    // -------------------------------------------------------------------------

    #[test]
    fn test_nvme_range_cache_lru_eviction_zero_stale_and_rehydration() {
        let dir = tempfile::tempdir().unwrap();
        // Budget enough for ~2 entries (~1.5 KiB each including header) so 3rd entry triggers LRU eviction!
        let cache = NvmeRangeCache::open(dir.path(), 3_200).unwrap();

        let data_a = vec![b'A'; 1_200];
        let data_b = vec![b'B'; 1_200];
        let data_c = vec![b'C'; 1_200];

        assert!(cache.get_range("seg1.seg", "etag1", 0, 1_200).unwrap().is_none());
        cache.put_range("seg1.seg", "etag1", 0, &data_a).unwrap();
        cache.put_range("seg2.seg", "etag2", 0, &data_b).unwrap();

        // Touch `seg1.seg` so `seg2.seg` becomes least-recently-used!
        assert_eq!(
            cache.get_range("seg1.seg", "etag1", 0, 1_200).unwrap().unwrap(),
            data_a
        );
        // Zero stale reads: same key + offset + len with DIFFERENT etag MUST miss!
        assert!(cache.get_range("seg1.seg", "etag1-v2", 0, 1_200).unwrap().is_none());

        // Insert `seg3.seg` -> MUST evict `seg2.seg` (LRU), keeping `seg1.seg` and `seg3.seg`!
        cache.put_range("seg3.seg", "etag3", 0, &data_c).unwrap();
        let m = cache.metrics();
        assert_eq!(m.evictions, 1, "expected exactly 1 LRU eviction");
        assert!(m.current_bytes <= 3_200);
        assert!(cache.get_range("seg2.seg", "etag2", 0, 1_200).unwrap().is_none());
        assert_eq!(
            cache.get_range("seg1.seg", "etag1", 0, 1_200).unwrap().unwrap(),
            data_a
        );
        assert_eq!(
            cache.get_range("seg3.seg", "etag3", 0, 1_200).unwrap().unwrap(),
            data_c
        );

        // Re-open cache from disk (simulating pod restart): entries survive & serve hits!
        drop(cache);
        let reopened = NvmeRangeCache::open(dir.path(), 3_200).unwrap();
        assert_eq!(
            reopened.get_range("seg1.seg", "etag1", 0, 1_200).unwrap().unwrap(),
            data_a
        );
        assert_eq!(
            reopened.get_range("seg3.seg", "etag3", 0, 1_200).unwrap().unwrap(),
            data_c
        );
        assert_eq!(reopened.metrics().hits, 2);
    }

    // -------------------------------------------------------------------------
    // LocalFileSource & MemorySource -> `SegmentReader::open_source`
    // -------------------------------------------------------------------------

    #[test]
    fn test_segment_reader_open_source_local_and_memory() {
        let base_ts = 1_760_000_000_000i64;
        let mut recs = Vec::new();
        for i in 0..300u64 {
            recs.push(make_record(
                base_ts + i as i64 * 100,
                4001,
                10,
                "zeek_conn",
                i + 1,
                json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": format!("10.0.0.{}", i % 250) },
                    "dst_endpoint": { "ip": format!("192.0.2.{}", i % 50) },
                    "message": format!("conn #{i}")
                }),
            ));
        }
        let target_id = recs[123].id;
        let (bytes, meta) = SegmentWriter::write_to_vec(
            recs,
            WriterConfig {
                segment_id: "src-test".into(),
                ..Default::default()
            },
        )
        .unwrap();

        // MemorySource
        let mem_reader =
            SegmentReader::open_source(Arc::new(MemorySource::new(bytes.clone()))).unwrap();
        assert_eq!(mem_reader.meta().row_count, meta.row_count);
        let (_, ev) = mem_reader.fetch_raw_event_by_id(&target_id).unwrap().unwrap();
        assert_eq!(ev["message"], "conn #123");

        // LocalFileSource
        let dir = tempfile::tempdir().unwrap();
        let seg_path = dir.path().join("src-test.seg");
        fs::write(&seg_path, &bytes).unwrap();
        let file_reader =
            SegmentReader::open_source(Arc::new(LocalFileSource::open(&seg_path).unwrap())).unwrap();
        assert_eq!(file_reader.file_len(), bytes.len() as u64);
        let (_, ev2) = file_reader.fetch_raw_event_by_id(&target_id).unwrap().unwrap();
        assert_eq!(ev2["message"], "conn #123");
    }

    // -------------------------------------------------------------------------
    // Cold-S3 Proof Gate Test (50 ms RTT, Multi-Class, Multi-Stripe, NVMe Cache, CAS)
    // -------------------------------------------------------------------------

    #[test]
    fn test_cold_s3_proof_gate_header_only_needle_hunt_uuidv8_warm_cache_and_cas() {
        let base_ts = 1_760_000_000_000i64;
        let stripe_rows = crate::storage::DEFAULT_STRIPE_ROWS; // 8,192 rows/stripe -> 32 PAX-256 mini-blocks!

        // Build realistic multi-class, multi-stripe OCSF corpus (4 classes, 12 full stripes = 98,304 rows):
        // - class 4001 (Network Activity): 6 stripes (49,152 rows) — rare IOC needle planted in stripe 4!
        // - class 1007 (Process Activity): 2 stripes (16,384 rows)
        // - class 3002 (Authentication):   2 stripes (16,384 rows)
        // - class 4002 (HTTP Activity):    2 stripes (16,384 rows)
        let needle_ip = "203.0.113.199";
        let needle_row_idx = stripe_rows * 4 + 1_337; // Inside stripe 4, mini-block 5!
        let mut needle_id = [0u8; 16];
        let mut needle_expected_payload = Value::Null;

        // Realistic SIEM log vocabulary (~256 realistic tokens combined variably per event, with
        // high-entropy metrics in typed OCSF numeric columns -> realistic ~75-110 B/ev compressed
        // segment density and compact BinaryFuse8 filters matching production OCSF-Seg workloads!).
        let mut lcg = 0x5eed_cafe_1234_5678u64;
        let mut next_rand = || -> u64 {
            lcg = lcg
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            lcg >> 16
        };
        let vocab: Vec<String> = (0..256)
            .map(|k| format!("tok_{k:03}_{}", ["alpha", "bravo", "delta", "omega"][k % 4]))
            .collect();
        let apps = ["ssl", "dns", "web-browsing", "ssh", "smb", "ntp", "ldap", "kerberos"];
        let zones = ["trust-corp", "dmz-edge", "cloud-vpc-east", "cloud-vpc-west"];
        let regions = ["us-east-1", "us-west-2", "eu-central-1", "ap-southeast-1"];
        let services = ["checkout", "payments", "authz", "gateway", "ledger", "search", "ingest", "worker"];
        let proc_names = ["svchost.exe", "powershell.exe", "conhost.exe", "sshd", "envoy", "containerd"];

        let mut net_records = Vec::with_capacity(stripe_rows * 6);
        for i in 0..(stripe_rows * 6) {
            let is_needle = i == needle_row_idx;
            let r1 = next_rand() as usize;
            let r2 = next_rand() as usize;
            let r3 = next_rand() as usize;
            let r4 = next_rand() as usize;
            let dst_ip = if is_needle {
                needle_ip.to_string()
            } else {
                format!("198.51.{}.{}", r1 % 16, (r2 % 128) + 1)
            };
            let src_ip = format!("10.{}.{}.{}", r3 % 8, r4 % 32, (r1 % 128) + 1);
            let app = apps[r1 % apps.len()];
            let src_zone = zones[r2 % zones.len()];
            let dst_zone = zones[r3 % zones.len()];
            let bytes_in = 512 + (next_rand() % 900_000);
            let bytes_out = 256 + (next_rand() % 900_000);
            let duration_ms = 1 + (next_rand() % 45_000);
            let spt = 1024 + (r4 % 60_000);
            let dpt = [53, 22, 80, 443, 8080, 8443][r2 % 6];
            let tags: Vec<&str> = (0..22)
                .map(|_| vocab[(next_rand() as usize) % vocab.len()].as_str())
                .collect();
            let raw = format!(
                "TRAFFIC end src={src_ip} dst={dst_ip} dpt={dpt} rule=allow_{:02} svc={} app={app} zone={src_zone}:{dst_zone} region={} ctx={}",
                r1 % 64,
                services[r2 % services.len()],
                regions[r1 % regions.len()],
                tags.join(" "),
            );
            let payload = json!({
                "class_uid": 4001,
                "category_uid": 4,
                "activity_id": 6,
                "disposition_id": 1,
                "duration": duration_ms,
                "device": { "hostname": format!("fw-edge-{:02}", r1 % 16) },
                "src_endpoint": { "ip": src_ip, "port": spt },
                "dst_endpoint": { "ip": dst_ip, "port": dpt },
                "connection_info": { "protocol_name": "tcp", "app_name": app },
                "traffic": { "bytes_in": bytes_in, "bytes_out": bytes_out, "packets_in": 1 + (r3 % 9000) },
                "message": format!("TRAFFIC allow {src_ip} -> {dst_ip}:{dpt} app={app} tags={} {}", tags[0], tags[1]),
                "raw_data": raw,
            });
            let rec = make_record(
                base_ts + (i as i64) * 100 + (r1 % 97) as i64,
                4001,
                10,
                "palo_alto_net",
                (i as u64) + 1,
                payload.clone(),
            );
            if is_needle {
                needle_id = rec.id;
                needle_expected_payload = payload;
            }
            net_records.push(rec);
        }

        let mut proc_records = Vec::with_capacity(stripe_rows * 2);
        for i in 0..(stripe_rows * 2) {
            let r1 = next_rand() as usize;
            let r2 = next_rand() as usize;
            let r3 = next_rand() as usize;
            let host = format!("wkstn-{:03}.corp.local", r1 % 200);
            let user = format!("corp\\user{:03}", r2 % 150);
            let pname = proc_names[r3 % proc_names.len()];
            let pid = 1000 + (next_rand() % 60_000);
            let ppid = 400 + (next_rand() % 8_000);
            let tags: Vec<&str> = (0..22)
                .map(|_| vocab[(next_rand() as usize) % vocab.len()].as_str())
                .collect();
            let cmd = format!(
                "{pname} --service={} --region={} --arg1={} --arg2={}",
                services[r1 % services.len()],
                regions[r2 % regions.len()],
                tags[0],
                tags[1]
            );
            let raw = format!(
                "<Event><System><EventID>1</EventID><Computer>{host}</Computer></System><EventData><User>{user}</User><CommandLine>{cmd}</CommandLine><Context>{}</Context></EventData></Event>",
                tags.join(" ")
            );
            proc_records.push(make_record(
                base_ts + (i as i64) * 100 + (r1 % 97) as i64,
                1007,
                20,
                "windows_sysmon",
                100_000 + (i as u64),
                json!({
                    "class_uid": 1007,
                    "category_uid": 1,
                    "activity_id": 1,
                    "device": { "hostname": host },
                    "actor": { "user": { "name": user } },
                    "process": { "pid": pid, "parent_process": { "pid": ppid }, "name": pname, "cmd_line": cmd },
                    "raw_data": raw,
                }),
            ));
        }

        let mut auth_records = Vec::with_capacity(stripe_rows * 2);
        for i in 0..(stripe_rows * 2) {
            let r1 = next_rand() as usize;
            let r2 = next_rand() as usize;
            let r3 = next_rand() as usize;
            let user = format!("analyst{:03}@corp.example", r1 % 200);
            let src_ip = format!("172.16.{}.{}", r2 % 16, (r3 % 128) + 1);
            let status_id = if r1 % 19 == 0 { 2 } else { 1 };
            let latency_ms = 10 + (next_rand() % 5000);
            let tags: Vec<&str> = (0..22)
                .map(|_| vocab[(next_rand() as usize) % vocab.len()].as_str())
                .collect();
            auth_records.push(make_record(
                base_ts + (i as i64) * 100 + (r2 % 97) as i64,
                3002,
                30,
                "okta_auth",
                200_000 + (i as u64),
                json!({
                    "class_uid": 3002,
                    "category_uid": 3,
                    "activity_id": 1,
                    "status_id": status_id,
                    "duration": latency_ms,
                    "user": { "name": user },
                    "src_endpoint": { "ip": src_ip },
                    "raw_data": format!(
                        r#"{{"eventType":"user.session.start","result":"{}","actor":"{user}","ip":"{src_ip}","region":"{}","svc":"{}","ctx":"{}"}}"#,
                        if status_id == 1 { "SUCCESS" } else { "FAILURE" },
                        regions[r1 % regions.len()],
                        services[r3 % services.len()],
                        tags.join(" "),
                    ),
                }),
            ));
        }

        let mut http_records = Vec::with_capacity(stripe_rows * 2);
        for i in 0..(stripe_rows * 2) {
            let r1 = next_rand() as usize;
            let r2 = next_rand() as usize;
            let r3 = next_rand() as usize;
            let host = format!("cdn-{:03}.example.net", r1 % 128);
            let svc = services[r2 % services.len()];
            let url = format!("https://{host}/v1/{svc}/asset-{:03}", r3 % 200);
            let code = [200, 200, 200, 204, 304, 404, 502][r1 % 7];
            let resp_bytes = 1024 + (next_rand() % 900_000);
            let latency_ms = 5 + (next_rand() % 4000);
            let tags: Vec<&str> = (0..22)
                .map(|_| vocab[(next_rand() as usize) % vocab.len()].as_str())
                .collect();
            http_records.push(make_record(
                base_ts + (i as i64) * 100 + (r3 % 97) as i64,
                4002,
                40,
                "proxy_http",
                300_000 + (i as u64),
                json!({
                    "class_uid": 4002,
                    "category_uid": 4,
                    "duration": latency_ms,
                    "http_request": { "http_method": "GET", "url": { "hostname": host, "url_string": url } },
                    "http_response": { "code": code, "length": resp_bytes },
                    "raw_data": format!(
                        r#"{{"method":"GET","url":"{url}","status":{code},"edge":"envoy-{:02}","ctx":"{}"}}"#,
                        r2 % 16,
                        tags.join(" "),
                    ),
                }),
            ));
        }

        let seg_specs = [
            ("segments/seg_4001_net.seg", "seg-4001", net_records),
            ("segments/seg_1007_proc.seg", "seg-1007", proc_records),
            ("segments/seg_3002_auth.seg", "seg-3002", auth_records),
            ("segments/seg_4002_http.seg", "seg-4002", http_records),
        ];

        // Upload segments to latency-injected SimulatedS3Store (50 ms per GET!).
        let backing = Arc::new(InMemoryObjectStore::new());
        let s3 = Arc::new(SimulatedS3Store::new(backing, Duration::from_millis(50)));
        let s3_dyn: Arc<dyn ObjectStore> = s3.clone();

        let mut total_corpus_bytes = 0u64;
        let mut net_seg_bytes = 0u64;
        let mut uploaded_metas: Vec<ObjectMeta> = Vec::new();
        for (obj_key, seg_id, recs) in seg_specs {
            let (seg_bytes, _) = SegmentWriter::write_to_vec(
                recs,
                WriterConfig {
                    segment_id: seg_id.into(),
                    logical_path: Some(obj_key.into()),
                    ..Default::default()
                },
            )
            .unwrap();
            total_corpus_bytes += seg_bytes.len() as u64;
            if obj_key.contains("4001") {
                net_seg_bytes = seg_bytes.len() as u64;
            }
            let meta = s3.put(obj_key, &seg_bytes).unwrap();
            uploaded_metas.push(meta);
        }

        let cache_dir = tempfile::tempdir().unwrap();
        let nvme_cache = Arc::new(NvmeRangeCache::open(cache_dir.path(), 64 * 1024 * 1024).unwrap());

        // Helper to open all segments via `SegmentReader::open_source(CachedObjectSource)`.
        let open_all = |metas: &[ObjectMeta]| -> Vec<Arc<SegmentReader>> {
            metas
                .iter()
                .map(|m| {
                    let src = Arc::new(CachedObjectSource::from_meta(
                        Arc::clone(&s3_dyn),
                        Some(Arc::clone(&nvme_cache)),
                        m.clone(),
                    ));
                    Arc::new(SegmentReader::open_source(src).unwrap())
                })
                .collect()
        };

        // ---------------------------------------------------------------------
        // Gate A: Cold Open — ONLY 1–2 tiny tail range-GETs per segment!
        // ---------------------------------------------------------------------
        s3.reset_telemetry();
        let segments = open_all(&uploaded_metas);
        let open_snap = s3.snapshot();
        assert!(
            open_snap.range_gets <= (uploaded_metas.len() as u64) * 2,
            "opening {} segments issued too many range GETs: {}",
            uploaded_metas.len(),
            open_snap.range_gets
        );
        assert_eq!(open_snap.full_gets, 0, "open_source must NEVER full-download a segment");
        let open_ratio = open_snap.bytes_transferred as f64 / total_corpus_bytes as f64;
        assert!(
            open_ratio < 0.05,
            "cold open downloaded {:.2}% of corpus ({} / {} B)",
            open_ratio * 100.0,
            open_snap.bytes_transferred,
            total_corpus_bytes
        );

        let engine = QueryEngine::default();
        let rbac = RbacScope::unrestricted();

        // ---------------------------------------------------------------------
        // Gate B: Header-Only Query (`* | stats count by class_uid`) = 0 data GETs!
        // ---------------------------------------------------------------------
        s3.reset_telemetry();
        let (hdr_res, hdr_stats) = engine
            .execute_npl(
                "* | stats count by class_uid | sort class_uid",
                &segments,
                &rbac,
            )
            .unwrap();
        let hdr_snap = s3.snapshot();
        assert_eq!(hdr_res.executed_gear, EXECUTED_GEAR_HEADER_ONLY);
        assert_eq!(hdr_stats.stripes_scanned, 0);
        assert_eq!(hdr_snap.range_gets, 0, "header-only query MUST issue 0 data range GETs!");
        assert_eq!(hdr_snap.full_gets, 0);
        assert_eq!(hdr_snap.bytes_transferred, 0);
        assert_eq!(hdr_res.rows.len(), 4);
        assert_eq!(hdr_res.rows[0]["class_uid"], json!(1007));
        assert_eq!(hdr_res.rows[0]["count"], json!(stripe_rows * 2));
        assert_eq!(hdr_res.rows[1]["class_uid"], json!(3002));
        assert_eq!(hdr_res.rows[1]["count"], json!(stripe_rows * 2));
        assert_eq!(hdr_res.rows[2]["class_uid"], json!(4001));
        assert_eq!(hdr_res.rows[2]["count"], json!(stripe_rows * 6));
        assert_eq!(hdr_res.rows[3]["class_uid"], json!(4002));
        assert_eq!(hdr_res.rows[3]["count"], json!(stripe_rows * 2));

        // ---------------------------------------------------------------------
        // Gate C: Cold-S3 Needle Hunt (`dst_endpoint.ip="..."` + `UUIDv8` point-GET)
        // Must download < 5% of corpus bytes and finish fast even at 50 ms S3 RTT!
        // ---------------------------------------------------------------------
        s3.reset_telemetry();
        let t_cold = Instant::now();
        let needle_query = format!(
            r#"dst_endpoint.ip="{needle_ip}" | table event_time_ms, dst_endpoint.ip, src_endpoint.ip, device.hostname"#
        );
        let (hunt_res, hunt_stats) = engine.execute_npl(&needle_query, &segments, &rbac).unwrap();
        assert_eq!(hunt_res.rows.len(), 1, "expected exact 1 needle hit");
        assert_eq!(hunt_res.rows[0]["dst_endpoint.ip"], json!(needle_ip));
        assert!(
            hunt_stats.stripes_scanned <= 1 && (hunt_stats.segments_pruned_metadata > 0 || hunt_stats.stripes_pruned_fuse >= 11),
            "expected <=1/12 stripe scanned after header + BinaryFuse8 pruning, got scanned={} meta_pruned_segs={} fuse_pruned_stripes={}",
            hunt_stats.stripes_scanned,
            hunt_stats.segments_pruned_metadata,
            hunt_stats.stripes_pruned_fuse
        );

        let hunt_snap = s3.snapshot();
        // Now also run the bare-UUIDv8 single-event reconstruction on the needle's segment!
        let (stid, reconstructed) = segments[0]
            .fetch_raw_event_by_id(&needle_id)
            .unwrap()
            .expect("needle UUIDv8 must resolve");
        let cold_elapsed_ms = t_cold.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(stid, 10);
        assert_eq!(reconstructed, needle_expected_payload);

        let cold_query_snap = s3.snapshot();
        let hunt_plus_open_bytes = open_snap.bytes_transferred + hunt_snap.bytes_transferred;
        let hunt_plus_open_gets = open_snap.range_gets + hunt_snap.range_gets;
        let hunt_plus_open_ratio_pct =
            (hunt_plus_open_bytes as f64 / total_corpus_bytes as f64) * 100.0;
        let uuid_bytes = cold_query_snap.bytes_transferred - hunt_snap.bytes_transferred;
        let uuid_gets = cold_query_snap.range_gets - hunt_snap.range_gets;
        let uuid_seg_ratio_pct = (uuid_bytes as f64 / net_seg_bytes as f64) * 100.0;
        let uuid_corpus_ratio_pct = (uuid_bytes as f64 / total_corpus_bytes as f64) * 100.0;

        assert_eq!(cold_query_snap.full_gets, 0);
        assert!(
            hunt_plus_open_ratio_pct < 5.0,
            "cold-S3 footer + needle hunt downloaded {hunt_plus_open_ratio_pct:.2}% of corpus ({hunt_plus_open_bytes} / {total_corpus_bytes} B), expected < 5%!"
        );
        assert!(
            uuid_seg_ratio_pct < 5.0,
            "UUIDv8 PAX-256 point-fetch downloaded {uuid_seg_ratio_pct:.2}% of net segment ({uuid_bytes} / {net_seg_bytes} B), expected < 5%!"
        );
        assert!(
            cold_elapsed_ms < 2_500.0,
            "cold-S3 hunt + UUIDv8 at 50ms RTT took {cold_elapsed_ms:.1} ms (parallel range GETs should stay fast!)"
        );

        // ---------------------------------------------------------------------
        // Gate D: Warm NVMe Cache Run — 0 S3 GETs, 100% NVMe cache hits!
        // ---------------------------------------------------------------------
        s3.reset_telemetry();
        nvme_cache.reset_metrics();
        let t_warm = Instant::now();
        let warm_segments = open_all(&uploaded_metas);
        let (warm_hunt_res, _) = engine
            .execute_npl(&needle_query, &warm_segments, &rbac)
            .unwrap();
        let (_, warm_reconstructed) = warm_segments[0]
            .fetch_raw_event_by_id(&needle_id)
            .unwrap()
            .unwrap();
        let warm_elapsed_ms = t_warm.elapsed().as_secs_f64() * 1000.0;

        assert_eq!(warm_hunt_res.rows.len(), 1);
        assert_eq!(warm_reconstructed, needle_expected_payload);

        let warm_s3_snap = s3.snapshot();
        let warm_cache_metrics = nvme_cache.metrics();
        assert_eq!(warm_s3_snap.range_gets, 0, "warm cache run MUST issue 0 S3 range GETs!");
        assert_eq!(warm_s3_snap.full_gets, 0, "warm cache run MUST issue 0 S3 full GETs!");
        assert_eq!(warm_s3_snap.bytes_transferred, 0, "warm cache run MUST transfer 0 S3 bytes!");
        assert!(warm_s3_snap.cache_hits > 0, "expected >0 telemetry cache hits");
        assert_eq!(warm_cache_metrics.misses, 0, "expected 0 NVMe cache misses on warm run");
        assert_eq!(warm_cache_metrics.hits, warm_s3_snap.cache_hits);

        // ---------------------------------------------------------------------
        // Gate E: Atomic CAS `manifest.json` Update Rejects Stale ETag Cleanly
        // ---------------------------------------------------------------------
        let manifest_v1 = br#"{"version":1,"generation":1,"segments":["seg_4001_net.seg"]}"#;
        let manifest_v2 = br#"{"version":1,"generation":2,"segments":["seg_4001_net.seg","seg_1007_proc.seg"]}"#;
        let manifest_stale = br#"{"version":1,"generation":2,"segments":["stale-writer.seg"]}"#;

        let m_v1 = s3
            .put_if_match("manifest.json", manifest_v1, None)
            .expect("initial manifest create via If-None-Match:* must succeed");
        let m_v2 = s3
            .put_if_match("manifest.json", manifest_v2, Some(&m_v1.etag))
            .expect("manifest CAS update with current ETag must succeed");
        assert_ne!(m_v1.etag, m_v2.etag);

        let stale_err = s3
            .put_if_match("manifest.json", manifest_stale, Some(&m_v1.etag))
            .expect_err("stale ETag CAS update MUST be rejected");
        assert!(
            matches!(stale_err, StorageError::CasConflict { .. }),
            "expected CasConflict, got {stale_err:?}"
        );
        assert_eq!(s3.get_all("manifest.json").unwrap(), manifest_v2);

        println!(
            "[Cold-S3 Proof Gate @ 50ms RTT] corpus={} KiB | header_only_gets={} | cold_footer+hunt={} KiB ({:.2}% of corpus, {} GETs: open={}, hunt={}) | cold_uuid={} KiB ({:.2}% of net seg / {:.2}% of corpus, {} GETs) | cold_wall={:.1}ms | warm_s3_gets={} | warm_cache_hits={} | warm_wall={:.1}ms",
            total_corpus_bytes / 1024,
            hdr_snap.range_gets,
            hunt_plus_open_bytes / 1024,
            hunt_plus_open_ratio_pct,
            hunt_plus_open_gets,
            open_snap.range_gets,
            hunt_snap.range_gets,
            uuid_bytes / 1024,
            uuid_seg_ratio_pct,
            uuid_corpus_ratio_pct,
            uuid_gets,
            cold_elapsed_ms,
            warm_s3_snap.range_gets,
            warm_cache_metrics.hits,
            warm_elapsed_ms,
        );
    }

    #[test]
    fn test_cached_object_source_head_and_full_segment_prefetch() {
        let backing = Arc::new(InMemoryObjectStore::new());
        let s3 = Arc::new(SimulatedS3Store::new(backing, Duration::ZERO).with_real_sleep(false));
        let s3_dyn: Arc<dyn ObjectStore> = s3.clone();

        let payload: Vec<u8> = (0..16_384u32).map(|i| (i % 251) as u8).collect();
        s3.put("segments/hot.seg", &payload).unwrap();

        let cache_dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(NvmeRangeCache::open(cache_dir.path(), 1024 * 1024).unwrap());

        s3.reset_telemetry();
        let src = CachedObjectSource::open(Arc::clone(&s3_dyn), Some(Arc::clone(&cache)), "segments/hot.seg").unwrap();
        assert_eq!(s3.snapshot().head_ops, 1);
        assert_eq!(src.len(), payload.len() as u64);

        // Prefetch full hot segment once -> 1 full GET, 0 range GETs.
        src.prefetch_full_segment().unwrap();
        assert_eq!(s3.full_gets(), 1);
        assert_eq!(s3.range_gets(), 0);
        assert!(cache.has_full_segment("segments/hot.seg", src.etag()));

        // Arbitrary byte-range reads MUST now serve 100% from local NVMe full segment (0 S3 GETs)!
        s3.reset_telemetry();
        assert_eq!(src.read_range(0, 128).unwrap(), payload[0..128]);
        assert_eq!(src.read_range(4096, 512).unwrap(), payload[4096..4608]);
        assert_eq!(src.read_range(16_000, 384).unwrap(), payload[16_000..16_384]);
        assert_eq!(s3.range_gets(), 0);
        assert_eq!(s3.full_gets(), 0);
        assert_eq!(s3.cache_hits(), 3);
    }

    #[test]
    fn test_list_objects_v2_xml_parsing_and_unescaping() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>tok&amp;page=2</NextContinuationToken>
  <Contents>
    <Key>prod/a&amp;b/seg&lt;1&gt;_&amp;lt;lit&amp;gt;.seg</Key>
    <LastModified>2026-11-26T12:34:56.000Z</LastModified>
    <ETag>&quot;abc123def&quot;</ETag>
    <Size>4096</Size>
  </Contents>
</ListBucketResult>"#;
        let parsed = parse_list_objects_v2_xml(xml).unwrap();
        assert!(parsed.is_truncated);
        assert_eq!(parsed.next_continuation_token.as_deref(), Some("tok&page=2"));
        assert_eq!(parsed.objects.len(), 1);
        assert_eq!(parsed.objects[0].key, "prod/a&b/seg<1>_&lt;lit&gt;.seg");
        assert_eq!(parsed.objects[0].etag, "abc123def");
        assert_eq!(parsed.objects[0].size, 4096);
        assert!(parsed.objects[0].last_modified_ms.is_some());

        // Reject unsafe bucket names in S3Config validation.
        assert!(S3CompatObjectStore::new(S3Config::new(
            "https://s3.us-east-1.amazonaws.com",
            "bad/bucket",
            "us-east-1",
            "AKIA",
            "SECRET",
        ))
        .is_err());
        assert!(S3CompatObjectStore::new(S3Config::new(
            "https://s3.us-east-1.amazonaws.com",
            "bad..bucket",
            "us-east-1",
            "AKIA",
            "SECRET",
        ))
        .is_err());
    }

    #[test]
    fn test_cold_tier_config_providers_defaults_redaction_and_minio_rejection() {
        // 1. Unset env -> disabled NVMe-only mode (ZERO object store required!).
        let empty = ColdTierConfig::from_lookup(|_| None).unwrap();
        assert_eq!(empty.provider, ColdTierProvider::None);
        assert!(!empty.is_enabled());
        assert!(empty.build_object_store().unwrap().is_none());
        let probe_disabled = empty.probe();
        assert!(!probe_disabled.enabled);
        assert!(probe_disabled.reachable);

        // 2. Discontinued MinIO MUST be rejected with RustFS migration hint!
        let minio_err = ColdTierProvider::parse("minio").unwrap_err();
        let minio_msg = minio_err.to_string().to_ascii_lowercase();
        assert!(
            minio_msg.contains("rustfs") && minio_msg.contains("discontinued"),
            "unexpected minio error: {minio_err}"
        );

        // 3. RustFS defaults: path_style = true, region = us-east-1, secret redacted in Debug!
        let rustfs_env: HashMap<&str, &str> = HashMap::from([
            ("NANO_COLD_TIER_PROVIDER", "rustfs"),
            ("NANO_COLD_TIER_ENDPOINT", "http://127.0.0.1:9000"),
            ("NANO_COLD_TIER_BUCKET", "nanosiem-cold"),
            ("NANO_COLD_TIER_PREFIX", "/prod/tenant-a/"),
            ("NANO_COLD_TIER_ACCESS_KEY_ID", "RUSTFS_ACCESS_KEY"),
            ("NANO_COLD_TIER_SECRET_ACCESS_KEY", "TOP_SECRET_RUSTFS_KEY"),
            ("NANO_COLD_TIER_HOT_DAYS", "14"),
            ("NANO_COLD_TIER_RETENTION_DAYS", "365"),
        ]);
        let rustfs =
            ColdTierConfig::from_lookup(|k| rustfs_env.get(k).map(|v| (*v).to_string())).unwrap();
        assert_eq!(rustfs.provider, ColdTierProvider::RustFs);
        assert!(rustfs.is_enabled());
        assert!(rustfs.path_style, "RustFS must default to path_style=true");
        assert_eq!(rustfs.region, "us-east-1");
        assert_eq!(rustfs.prefix, "prod/tenant-a");
        assert_eq!(rustfs.hot_days, 14);
        assert_eq!(rustfs.retention_days, 365);
        assert_eq!(
            rustfs.object_uri("cold/seg1.parquet"),
            "rustfs://nanosiem-cold/prod/tenant-a/cold/seg1.parquet"
        );
        let dbg_str = format!("{rustfs:?}");
        assert!(!dbg_str.contains("TOP_SECRET_RUSTFS_KEY"));
        assert!(dbg_str.contains("[REDACTED]"));

        // 4. Cloudflare R2 defaults: region = auto, path_style = true.
        let r2_env: HashMap<&str, &str> = HashMap::from([
            ("NANO_COLD_TIER_PROVIDER", "r2"),
            (
                "NANO_COLD_TIER_ENDPOINT",
                "https://acct42.r2.cloudflarestorage.com",
            ),
            ("NANO_COLD_TIER_BUCKET", "r2-cold-lake"),
            ("NANO_COLD_TIER_ACCESS_KEY_ID", "R2_KEY"),
            ("NANO_COLD_TIER_SECRET_ACCESS_KEY", "R2_SECRET"),
        ]);
        let r2 = ColdTierConfig::from_lookup(|k| r2_env.get(k).map(|v| (*v).to_string())).unwrap();
        assert_eq!(r2.provider, ColdTierProvider::R2);
        assert_eq!(r2.region, "auto");
        assert!(r2.path_style);
        assert_eq!(
            r2.object_uri("seg.parquet"),
            "r2://r2-cold-lake/seg.parquet"
        );

        // 5. Standard AWS S3 defaults: path_style = false, auto-derived endpoint from region.
        let s3_env: HashMap<&str, &str> = HashMap::from([
            ("NANO_COLD_TIER_URI", "s3://aws-siem-archive/ocsf"),
            ("NANO_COLD_TIER_REGION", "eu-central-1"),
            ("AWS_ACCESS_KEY_ID", "AKIA_AWS"),
            ("AWS_SECRET_ACCESS_KEY", "AWS_SECRET"),
        ]);
        let s3 = ColdTierConfig::from_lookup(|k| s3_env.get(k).map(|v| (*v).to_string())).unwrap();
        assert_eq!(s3.provider, ColdTierProvider::S3);
        assert_eq!(s3.bucket.as_deref(), Some("aws-siem-archive"));
        assert_eq!(s3.prefix, "ocsf");
        assert!(!s3.path_style, "standard AWS S3 defaults to virtual-host style");
        assert_eq!(
            s3.effective_endpoint().as_deref(),
            Some("https://s3.eu-central-1.amazonaws.com")
        );

        // 6. Local filesystem URI shorthand (`file:///...`) infers `Local` cleanly.
        let tmp = tempfile::tempdir().unwrap();
        let file_uri = format!("file://{}", tmp.path().display());
        let local_env: HashMap<&str, String> = HashMap::from([
            ("NANO_COLD_TIER_URI", file_uri),
            ("NANO_COLD_TIER_HOT_DAYS", "3".to_string()),
            ("NANO_COLD_TIER_RETENTION_DAYS", "90".to_string()),
        ]);
        let local = ColdTierConfig::from_lookup(|k| local_env.get(k).cloned()).unwrap();
        assert_eq!(local.provider, ColdTierProvider::Local);
        assert_eq!(local.hot_days, 3);
        assert_eq!(local.retention_days, 90);
        let probe_local = local.probe();
        assert!(probe_local.enabled && probe_local.reachable);
    }

    #[test]
    fn test_rustfs_loopback_path_style_put_head_get_delete_and_probe() {
        use axum::body::Bytes;
        use axum::extract::{Path as AxumPath, Query, State};
        use axum::http::{HeaderMap, StatusCode};
        use axum::response::{IntoResponse, Response};
        use axum::routing::any;
        use axum::Router;

        #[derive(Clone)]
        struct RustFsMockState {
            store: Arc<InMemoryObjectStore>,
            ops: Arc<Mutex<Vec<(String, String)>>>,
        }

        async fn handle_bucket(
            State(st): State<RustFsMockState>,
            AxumPath(bucket): AxumPath<String>,
            Query(params): Query<HashMap<String, String>>,
            headers: HeaderMap,
        ) -> Response {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !auth.starts_with("AWS4-HMAC-SHA256 Credential=RUSTFS_KEY/") {
                return (StatusCode::FORBIDDEN, "bad sigv4").into_response();
            }
            st.ops
                .lock()
                .unwrap()
                .push(("LIST".into(), format!("/{bucket}")));
            let prefix = params.get("prefix").map(|s| s.as_str()).unwrap_or("");
            let items = st.store.list_prefix(prefix).unwrap_or_default();
            let mut xml = String::from(
                r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated>"#,
            );
            for item in items {
                xml.push_str(&format!(
                    "<Contents><Key>{}</Key><Size>{}</Size><ETag>&quot;{}&quot;</ETag></Contents>",
                    item.key, item.size, item.etag
                ));
            }
            xml.push_str("</ListBucketResult>");
            (StatusCode::OK, [("content-type", "application/xml")], xml).into_response()
        }

        async fn handle_object(
            State(st): State<RustFsMockState>,
            AxumPath((bucket, key)): AxumPath<(String, String)>,
            method: axum::http::Method,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !auth.starts_with("AWS4-HMAC-SHA256 Credential=RUSTFS_KEY/")
                || !headers.contains_key("x-amz-date")
                || !headers.contains_key("x-amz-content-sha256")
            {
                return (StatusCode::FORBIDDEN, "missing sigv4").into_response();
            }
            st.ops
                .lock()
                .unwrap()
                .push((method.as_str().to_string(), format!("/{bucket}/{key}")));
            match method {
                axum::http::Method::PUT => match st.store.put(&key, &body) {
                    Ok(meta) => (StatusCode::OK, [("etag", format!("\"{}\"", meta.etag))])
                        .into_response(),
                    Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                },
                axum::http::Method::HEAD => match st.store.head(&key) {
                    Ok(meta) => (
                        StatusCode::OK,
                        [
                            ("content-length", meta.size.to_string()),
                            ("etag", format!("\"{}\"", meta.etag)),
                        ],
                    )
                        .into_response(),
                    Err(StorageError::NotFound { .. }) => StatusCode::NOT_FOUND.into_response(),
                    Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                },
                axum::http::Method::GET => match st.store.get_all(&key) {
                    Ok(bytes) => (StatusCode::OK, bytes).into_response(),
                    Err(StorageError::NotFound { .. }) => StatusCode::NOT_FOUND.into_response(),
                    Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                },
                axum::http::Method::DELETE => {
                    let _ = st.store.delete(&key);
                    StatusCode::NO_CONTENT.into_response()
                }
                _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
            }
        }

        let state = RustFsMockState {
            store: Arc::new(InMemoryObjectStore::new()),
            ops: Arc::new(Mutex::new(Vec::new())),
        };
        let ops_log = Arc::clone(&state.ops);

        let (addr, shutdown_tx) = run_s3_async(async move {
            let app = Router::new()
                .route("/{bucket}", any(handle_bucket))
                .route("/{bucket}/{*key}", any(handle_object))
                .with_state(state);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = rx.await;
                    })
                    .await;
            });
            (addr, tx)
        });

        let cfg = ColdTierConfig::rustfs(
            format!("http://{addr}"),
            "rustfs-cold",
            "RUSTFS_KEY",
            "RUSTFS_SECRET",
        )
        .with_prefix("nanostore");
        assert!(cfg.path_style);

        // Read-only probe hits ListObjectsV2 on path-style `/rustfs-cold`.
        let probe = cfg.probe();
        assert!(probe.enabled && probe.reachable, "probe failed: {probe:?}");
        assert_eq!(probe.provider, ColdTierProvider::RustFs);

        // PUT -> HEAD -> GET -> DELETE lifecycle with path-style addressing.
        let store = cfg.build_object_store().unwrap().unwrap();
        let payload = b"PAR1mock-cold-parquet-payloadPAR1";
        let key = "cold/tenant=default/class=4001/l2_seg.parquet";
        let put_meta = store.put(key, payload).unwrap();
        assert_eq!(put_meta.size, payload.len() as u64);

        let head_meta = store.head(key).unwrap();
        assert_eq!(head_meta.size, payload.len() as u64);
        assert_eq!(head_meta.etag, put_meta.etag);

        let fetched = store.get_all(key).unwrap();
        assert_eq!(fetched, payload);

        store.delete(key).unwrap();
        assert!(matches!(store.head(key), Err(StorageError::NotFound { .. })));

        let ops = ops_log.lock().unwrap().clone();
        assert!(ops.iter().any(|(m, p)| m == "LIST" && p == "/rustfs-cold"));
        assert!(ops.iter().any(|(m, p)| m == "PUT"
            && p == "/rustfs-cold/nanostore/cold/tenant=default/class=4001/l2_seg.parquet"));
        assert!(ops.iter().any(|(m, p)| m == "HEAD"
            && p == "/rustfs-cold/nanostore/cold/tenant=default/class=4001/l2_seg.parquet"));
        assert!(ops.iter().any(|(m, p)| m == "GET"
            && p == "/rustfs-cold/nanostore/cold/tenant=default/class=4001/l2_seg.parquet"));
        assert!(ops.iter().any(|(m, p)| m == "DELETE"
            && p == "/rustfs-cold/nanostore/cold/tenant=default/class=4001/l2_seg.parquet"));

        let _ = shutdown_tx.send(());
    }

    // -------------------------------------------------------------------------
    // Pure-Rust Base64, Multi-Cloud Provider/URI Parsing, GCS & Azure Wire Tests
    // -------------------------------------------------------------------------

    #[test]
    fn test_base64_rfc4648_vectors() {
        for (plain, encoded) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
            (&[0x00, 0xff, 0x10, 0x83, 0x10, 0x51], "AP8QgxBR"),
        ] {
            assert_eq!(base64_encode(plain), encoded);
            assert_eq!(base64_decode(encoded).unwrap(), plain);
        }
        assert_eq!(base64_decode("  Zm9v\nYmFy ").unwrap(), b"foobar");
        assert!(base64_decode("abc").is_err());
        assert!(base64_decode("@@@@").is_err());
    }

    #[test]
    fn test_multicloud_provider_aliases_uri_parsing_and_secret_redaction() {
        // GCS aliases
        for alias in ["gcs", "gs", "google", "google_cloud_storage", "GOOGLE-CLOUD-STORAGE"] {
            assert_eq!(ColdTierProvider::parse(alias).unwrap(), ColdTierProvider::Gcs);
        }
        // Azure aliases
        for alias in ["azure", "azblob", "azure_blob", "abs", "blob", "AZURE"] {
            assert_eq!(ColdTierProvider::parse(alias).unwrap(), ColdTierProvider::Azure);
        }
        // MinIO remains explicitly rejected
        assert!(ColdTierProvider::parse("minio").is_err());

        // GCS URI parsing
        let g1 = parse_gcs_uri("gs://siem-gcp-lake/prod/ocsf").unwrap();
        assert_eq!(g1.bucket, "siem-gcp-lake");
        assert_eq!(g1.prefix.as_deref(), Some("prod/ocsf"));
        let g2 = parse_gcs_uri("https://storage.googleapis.com/siem-gcp-lake/cold").unwrap();
        assert_eq!(g2.endpoint.as_deref(), Some("https://storage.googleapis.com"));
        assert_eq!(g2.bucket, "siem-gcp-lake");
        assert_eq!(g2.prefix.as_deref(), Some("cold"));

        // Azure URI parsing (`az://`, `azblob://`, `abfs[s]://`, `*.blob.core.windows.net`)
        let a1 = parse_azure_uri("az://siem-container/cold/2026").unwrap();
        assert_eq!(a1.account_name, None);
        assert_eq!(a1.container, "siem-container");
        assert_eq!(a1.prefix.as_deref(), Some("cold/2026"));

        let a2 = parse_azure_uri("az://myacct.blob.core.windows.net/siem-container/prod").unwrap();
        assert_eq!(a2.account_name.as_deref(), Some("myacct"));
        assert_eq!(a2.container, "siem-container");
        assert_eq!(a2.prefix.as_deref(), Some("prod"));
        assert_eq!(
            a2.endpoint.as_deref(),
            Some("https://myacct.blob.core.windows.net")
        );

        let a3 = parse_azure_uri(
            "https://myacct.blob.core.windows.net/siem-container/archive?sv=2023-11-03&sig=TOP_SECRET_SAS",
        )
        .unwrap();
        assert_eq!(a3.account_name.as_deref(), Some("myacct"));
        assert_eq!(a3.container, "siem-container");
        assert_eq!(a3.prefix.as_deref(), Some("archive"));
        assert_eq!(a3.sas_token.as_deref(), Some("sv=2023-11-03&sig=TOP_SECRET_SAS"));
        assert!(!format!("{a3:?}").contains("TOP_SECRET_SAS"));

        let a4 = parse_azure_uri("abfss://siem-container@myacct.dfs.core.windows.net/lake").unwrap();
        assert_eq!(a4.account_name.as_deref(), Some("myacct"));
        assert_eq!(a4.container, "siem-container");
        assert_eq!(a4.prefix.as_deref(), Some("lake"));
        assert_eq!(
            a4.endpoint.as_deref(),
            Some("https://myacct.blob.core.windows.net")
        );

        // ColdTierConfig from_lookup: GCS HMAC mode vs GCS native Bearer mode
        let gcs_hmac_env = HashMap::from([
            ("NANO_COLD_TIER_URI", "gs://my-gcs-bucket/siem"),
            ("GCS_HMAC_ACCESS_KEY_ID", "GOOG1E_HMAC_ID"),
            ("GCS_HMAC_SECRET_ACCESS_KEY", "SUPER_SECRET_GCS_HMAC"),
        ]);
        let gcs_hmac = ColdTierConfig::from_lookup(|k| gcs_hmac_env.get(k).map(|v| (*v).to_string()))
            .unwrap();
        assert_eq!(gcs_hmac.provider, ColdTierProvider::Gcs);
        assert!(gcs_hmac.is_gcs_hmac_mode());
        assert_eq!(
            gcs_hmac.effective_endpoint().as_deref(),
            Some("https://storage.googleapis.com")
        );
        assert_eq!(
            gcs_hmac.object_uri("cold/seg.parquet"),
            "gs://my-gcs-bucket/siem/cold/seg.parquet"
        );
        assert!(!format!("{gcs_hmac:?}").contains("SUPER_SECRET_GCS_HMAC"));

        let gcs_bearer_env = HashMap::from([
            ("NANO_COLD_TIER_PROVIDER", "google_cloud_storage"),
            ("NANO_COLD_TIER_BUCKET", "my-gcs-bucket"),
            ("NANO_COLD_TIER_BEARER_TOKEN", "ya29.TOP_SECRET_BEARER"),
        ]);
        let gcs_bearer =
            ColdTierConfig::from_lookup(|k| gcs_bearer_env.get(k).map(|v| (*v).to_string()))
                .unwrap();
        assert_eq!(gcs_bearer.provider, ColdTierProvider::Gcs);
        assert!(!gcs_bearer.is_gcs_hmac_mode());
        assert!(!format!("{gcs_bearer:?}").contains("TOP_SECRET_BEARER"));
        assert!(gcs_bearer.build_object_store().unwrap().is_some());

        // P1-5: Accept `GCS_BEARER_TOKEN` alongside `NANO_COLD_TIER_BEARER_TOKEN` / `GOOGLE_OAUTH_ACCESS_TOKEN` / `GCS_ACCESS_TOKEN`!
        let gcs_bearer_alias_env = HashMap::from([
            ("NANO_COLD_TIER_URI", "gs://my-gcs-bucket/siem"),
            ("GCS_BEARER_TOKEN", "ya29.GCS_BEARER_ALIAS_SECRET"),
        ]);
        let gcs_bearer_alias = ColdTierConfig::from_lookup(|k| {
            gcs_bearer_alias_env.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
        assert_eq!(gcs_bearer_alias.provider, ColdTierProvider::Gcs);
        assert_eq!(
            gcs_bearer_alias.bearer_token.as_deref(),
            Some("ya29.GCS_BEARER_ALIAS_SECRET")
        );
        assert!(!format!("{gcs_bearer_alias:?}").contains("GCS_BEARER_ALIAS_SECRET"));
        assert!(gcs_bearer_alias.build_object_store().unwrap().is_some());

        // ColdTierConfig from_lookup: Azure SharedKey via connection string + SAS via URI
        let key_b64 = base64_encode(b"0123456789abcdef0123456789abcdef");
        let conn_str = format!(
            "DefaultEndpointsProtocol=https;AccountName=acmesiemsa;AccountKey={key_b64};EndpointSuffix=core.windows.net"
        );
        let az_env: HashMap<&str, String> = HashMap::from([
            ("NANO_COLD_TIER_PROVIDER", "azblob".into()),
            ("NANO_COLD_TIER_CONTAINER", "siem-cold".into()),
            ("NANO_COLD_TIER_PREFIX", "tenant-a".into()),
            ("AZURE_STORAGE_CONNECTION_STRING", conn_str),
        ]);
        let az_sk = ColdTierConfig::from_lookup(|k| az_env.get(k).cloned()).unwrap();
        assert_eq!(az_sk.provider, ColdTierProvider::Azure);
        assert_eq!(az_sk.account_name.as_deref(), Some("acmesiemsa"));
        assert_eq!(az_sk.bucket.as_deref(), Some("siem-cold"));
        assert_eq!(
            az_sk.object_uri("cold/seg.parquet"),
            "az://acmesiemsa.blob.core.windows.net/siem-cold/tenant-a/cold/seg.parquet"
        );
        assert!(!format!("{az_sk:?}").contains(&key_b64));
        assert!(az_sk.build_object_store().unwrap().is_some());

        // Azure SAS via HTTPS URL
        let az_sas_env = HashMap::from([(
            "NANO_COLD_TIER_URI",
            "https://acmesiemsa.blob.core.windows.net/siem-cold/pfx?sv=2023-11-03&sig=SECRET_SAS_SIG",
        )]);
        let az_sas =
            ColdTierConfig::from_lookup(|k| az_sas_env.get(k).map(|v| (*v).to_string())).unwrap();
        assert_eq!(az_sas.provider, ColdTierProvider::Azure);
        assert_eq!(az_sas.account_name.as_deref(), Some("acmesiemsa"));
        assert_eq!(az_sas.bucket.as_deref(), Some("siem-cold"));
        assert_eq!(az_sas.prefix, "pfx");
        assert!(!format!("{az_sas:?}").contains("SECRET_SAS_SIG"));
    }

    #[test]
    fn test_azure_shared_key_hmac_sha256_canonical_signing_and_xml_list_parsing() {
        let key = b"super-secret-azure-account-key-32b";
        let (auth, sts) = sign_azure_shared_key(
            "PUT",
            "myaccount",
            key,
            "/mycontainer/cold/a.parquet",
            &[],
            Some(128),
            "application/octet-stream",
            "\"etag-1\"",
            "",
            &[
                ("x-ms-version", "2023-11-03"),
                ("x-ms-date", "Fri, 27 Nov 2026 11:00:00 GMT"),
                ("x-ms-blob-type", "BlockBlob"),
            ],
        );
        let expected_sts = concat!(
            "PUT\n\n\n128\n\napplication/octet-stream\n\n\n\"etag-1\"\n\n\n\n",
            "x-ms-blob-type:BlockBlob\n",
            "x-ms-date:Fri, 27 Nov 2026 11:00:00 GMT\n",
            "x-ms-version:2023-11-03\n",
            "/myaccount/mycontainer/cold/a.parquet"
        );
        assert_eq!(sts, expected_sts);
        let expected_sig = base64_encode(&hmac_sha256(key, expected_sts.as_bytes()));
        assert_eq!(auth, format!("SharedKey myaccount:{expected_sig}"));

        // Zero-length PUT MUST sign Content-Length as empty string (x-ms-version >= 2015-02-21)!
        let (_auth0, sts0) = sign_azure_shared_key(
            "GET",
            "myaccount",
            key,
            "/mycontainer",
            &[
                ("restype", "container"),
                ("comp", "list"),
                ("prefix", "cold/"),
            ],
            Some(0),
            "",
            "",
            "",
            &[
                ("x-ms-date", "Fri, 27 Nov 2026 11:00:00 GMT"),
                ("x-ms-version", "2023-11-03"),
            ],
        );
        assert!(sts0.starts_with("GET\n\n\n\n\n\n\n\n\n\n\n\n"));
        assert!(sts0.ends_with("/myaccount/mycontainer\ncomp:list\nprefix:cold/\nrestype:container"));

        // Azure ListBlobs XML parsing with NextMarker & XML entity unescaping
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<EnumerationResults ServiceEndpoint="https://myaccount.blob.core.windows.net/" ContainerName="mycontainer">
  <Blobs>
    <Blob>
      <Name>cold/a&amp;b.seg</Name>
      <Properties>
        <Last-Modified>Fri, 27 Nov 2026 11:00:00 GMT</Last-Modified>
        <Etag>&quot;0x8DC123456&quot;</Etag>
        <Content-Length>2048</Content-Length>
      </Properties>
    </Blob>
  </Blobs>
  <NextMarker>marker&amp;page=2</NextMarker>
</EnumerationResults>"#;
        let parsed = parse_azure_list_blobs_xml(xml).unwrap();
        assert_eq!(parsed.next_marker.as_deref(), Some("marker&page=2"));
        assert_eq!(parsed.objects.len(), 1);
        assert_eq!(parsed.objects[0].key, "cold/a&b.seg");
        assert_eq!(parsed.objects[0].size, 2048);
        assert_eq!(parsed.objects[0].etag, "0x8DC123456");
        assert!(parsed.objects[0].last_modified_ms.is_some());
    }

    #[test]
    fn test_gcs_object_store_native_bearer_workload_identity_adc_xml_and_json_list_wire() {
        use axum::body::Bytes;
        use axum::extract::{Path as AxumPath, Query, State};
        use axum::http::{HeaderMap, StatusCode};
        use axum::response::{IntoResponse, Response};
        use axum::routing::{any, get, post};
        use axum::Router;

        #[derive(Clone)]
        struct MockGcsState {
            store: Arc<InMemoryObjectStore>,
            generations: Arc<Mutex<HashMap<String, u64>>>,
            next_gen: Arc<AtomicU64>,
            expected_token: String,
            saw_bearer: Arc<AtomicU64>,
            saw_gen_match_zero: Arc<AtomicU64>,
            saw_gen_match_nonzero: Arc<AtomicU64>,
            saw_if_match: Arc<AtomicU64>,
            saw_metadata_flavor: Arc<AtomicU64>,
            saw_adc_refresh: Arc<AtomicU64>,
            saw_sa_jwt: Arc<AtomicU64>,
            sa_pub_n: Arc<RsaBigUint>,
            sa_pub_e: Arc<RsaBigUint>,
        }

        fn check_bearer(headers: &HeaderMap, st: &MockGcsState) -> bool {
            let ok = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v == format!("Bearer {}", st.expected_token));
            if ok {
                st.saw_bearer.fetch_add(1, Ordering::Relaxed);
            }
            ok
        }

        // Paginated JSON list API: `/storage/v1/b/{bucket}/o` (1 item per page!)
        async fn handle_json_list(
            State(st): State<MockGcsState>,
            AxumPath(_bucket): AxumPath<String>,
            Query(params): Query<HashMap<String, String>>,
            headers: HeaderMap,
        ) -> Response {
            if !check_bearer(&headers, &st) {
                return (StatusCode::UNAUTHORIZED, "bad bearer").into_response();
            }
            let prefix = params.get("prefix").map(|s| s.as_str()).unwrap_or("");
            let page_idx: usize = params
                .get("pageToken")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let all = st.store.list_prefix(prefix).unwrap_or_default();
            let gens = st.generations.lock().unwrap();
            let page_items: Vec<Value> = all
                .iter()
                .skip(page_idx)
                .take(1)
                .map(|o| {
                    let g = gens.get(&o.key).copied().unwrap_or(1);
                    json!({
                        "name": o.key,
                        "size": o.size.to_string(),
                        "etag": o.etag,
                        "generation": g.to_string(),
                        "updated": "2026-11-27T00:00:00Z"
                    })
                })
                .collect();
            drop(gens);
            let next_tok = if page_idx + 1 < all.len() {
                Some((page_idx + 1).to_string())
            } else {
                None
            };
            let mut body = json!({ "kind": "storage#objects", "items": page_items });
            if let Some(tok) = next_tok {
                body["nextPageToken"] = json!(tok);
            }
            (
                StatusCode::OK,
                [("content-type", "application/json")],
                body.to_string(),
            )
                .into_response()
        }

        // Paginated XML list API: `/{bucket}` (1 item per page!)
        async fn handle_xml_list(
            State(st): State<MockGcsState>,
            AxumPath(_bucket): AxumPath<String>,
            Query(params): Query<HashMap<String, String>>,
            headers: HeaderMap,
        ) -> Response {
            if !check_bearer(&headers, &st) {
                return (StatusCode::UNAUTHORIZED, "bad bearer").into_response();
            }
            let prefix = params.get("prefix").map(|s| s.as_str()).unwrap_or("");
            let page_idx: usize = params
                .get("continuation-token")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let all = st.store.list_prefix(prefix).unwrap_or_default();
            let truncated = page_idx + 1 < all.len();
            let mut xml = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>{}</IsTruncated>"#,
                if truncated { "true" } else { "false" }
            );
            if truncated {
                xml.push_str(&format!(
                    "<NextContinuationToken>{}</NextContinuationToken>",
                    page_idx + 1
                ));
            }
            if let Some(item) = all.get(page_idx) {
                let g = st.generations.lock().unwrap().get(&item.key).copied().unwrap_or(1);
                xml.push_str(&format!(
                    "<Contents><Key>{}</Key><Generation>{}</Generation><Size>{}</Size><ETag>&quot;{}&quot;</ETag><LastModified>2026-11-27T00:00:00Z</LastModified></Contents>",
                    item.key, g, item.size, item.etag
                ));
            }
            xml.push_str("</ListBucketResult>");
            (StatusCode::OK, [("content-type", "application/xml")], xml).into_response()
        }

        async fn handle_object(
            State(st): State<MockGcsState>,
            AxumPath((_bucket, key)): AxumPath<(String, String)>,
            method: axum::http::Method,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            if !check_bearer(&headers, &st) {
                return (StatusCode::UNAUTHORIZED, "bad bearer").into_response();
            }
            match method {
                axum::http::Method::HEAD => match st.store.head(&key) {
                    Ok(meta) => {
                        let g = st.generations.lock().unwrap().get(&key).copied().unwrap_or(1);
                        (
                            StatusCode::OK,
                            [
                                ("content-length", meta.size.to_string()),
                                ("etag", format!("\"{}\"", meta.etag)),
                                ("x-goog-generation", g.to_string()),
                            ],
                        )
                            .into_response()
                    }
                    Err(StorageError::NotFound { .. }) => StatusCode::NOT_FOUND.into_response(),
                    Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                },
                axum::http::Method::GET => {
                    if let Some(range_hdr) = headers.get("range").and_then(|v| v.to_str().ok()) {
                        let Some(spec) = range_hdr.strip_prefix("bytes=") else {
                            return StatusCode::BAD_REQUEST.into_response();
                        };
                        let Some((s, e)) = spec.split_once('-') else {
                            return StatusCode::BAD_REQUEST.into_response();
                        };
                        let (Ok(start), Ok(end_inc)) = (s.parse::<u64>(), e.parse::<u64>()) else {
                            return StatusCode::BAD_REQUEST.into_response();
                        };
                        if end_inc < start {
                            return StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                        }
                        let len = (end_inc - start + 1) as usize;
                        match st.store.get_range(&key, start, len) {
                            Ok(slice) => (StatusCode::PARTIAL_CONTENT, slice).into_response(),
                            Err(StorageError::NotFound { .. }) => {
                                StatusCode::NOT_FOUND.into_response()
                            }
                            Err(_) => StatusCode::RANGE_NOT_SATISFIABLE.into_response(),
                        }
                    } else {
                        match st.store.get_all(&key) {
                            Ok(bytes) => (StatusCode::OK, bytes).into_response(),
                            Err(StorageError::NotFound { .. }) => {
                                StatusCode::NOT_FOUND.into_response()
                            }
                            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                        }
                    }
                }
                axum::http::Method::PUT => {
                    if headers.contains_key("if-match") {
                        st.saw_if_match.fetch_add(1, Ordering::Relaxed);
                        return (
                            StatusCode::BAD_REQUEST,
                            "GCS XML PUT does not support If-Match; use x-goog-if-generation-match",
                        )
                            .into_response();
                    }
                    let gen_match = headers
                        .get("x-goog-if-generation-match")
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.trim().to_string());
                    let mut gens = st.generations.lock().unwrap();
                    let cur_gen = gens.get(&key).copied();
                    if let Some(ref exp_str) = gen_match {
                        let Ok(exp_gen) = exp_str.parse::<u64>() else {
                            return StatusCode::BAD_REQUEST.into_response();
                        };
                        if exp_gen == 0 {
                            st.saw_gen_match_zero.fetch_add(1, Ordering::Relaxed);
                            if cur_gen.is_some() {
                                return StatusCode::PRECONDITION_FAILED.into_response();
                            }
                        } else {
                            st.saw_gen_match_nonzero.fetch_add(1, Ordering::Relaxed);
                            if cur_gen != Some(exp_gen) {
                                return StatusCode::PRECONDITION_FAILED.into_response();
                            }
                        }
                    }
                    match st.store.put(&key, &body) {
                        Ok(meta) => {
                            let new_gen = st.next_gen.fetch_add(1, Ordering::Relaxed);
                            gens.insert(key.clone(), new_gen);
                            (
                                StatusCode::OK,
                                [
                                    ("etag", format!("\"{}\"", meta.etag)),
                                    ("x-goog-generation", new_gen.to_string()),
                                ],
                            )
                                .into_response()
                        }
                        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                    }
                }
                axum::http::Method::DELETE => {
                    let _ = st.store.delete(&key);
                    st.generations.lock().unwrap().remove(&key);
                    StatusCode::NO_CONTENT.into_response()
                }
                _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
            }
        }

        async fn handle_metadata_token(
            State(st): State<MockGcsState>,
            headers: HeaderMap,
        ) -> Response {
            if headers
                .get("metadata-flavor")
                .and_then(|v| v.to_str().ok())
                != Some("Google")
            {
                return (StatusCode::FORBIDDEN, "missing Metadata-Flavor: Google").into_response();
            }
            st.saw_metadata_flavor.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [("content-type", "application/json")],
                json!({ "access_token": st.expected_token, "expires_in": 3600 }).to_string(),
            )
                .into_response()
        }

        fn decode_b64url(s: &str) -> Result<Vec<u8>> {
            let mut std_s = s.replace('-', "+").replace('_', "/");
            while std_s.len() % 4 != 0 {
                std_s.push('=');
            }
            base64_decode(&std_s)
        }

        async fn handle_oauth_refresh(
            State(st): State<MockGcsState>,
            body: Bytes,
        ) -> Response {
            let s = String::from_utf8_lossy(&body);
            if s.contains("grant_type=refresh_token") && s.contains("refresh_token=REFRESH_MOCK") {
                st.saw_adc_refresh.fetch_add(1, Ordering::Relaxed);
                return (
                    StatusCode::OK,
                    [("content-type", "application/json")],
                    json!({ "access_token": st.expected_token, "expires_in": 3600 }).to_string(),
                )
                    .into_response();
            }
            // Service Account RS256 JWT assertion exchange (`urn:ietf:params:oauth:grant-type:jwt-bearer`)
            if s.contains("jwt-bearer") {
                let Some(assertion_enc) = s
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("assertion="))
                else {
                    return (StatusCode::BAD_REQUEST, "missing assertion").into_response();
                };
                let parts: Vec<&str> = assertion_enc.split('.').collect();
                if parts.len() != 3 {
                    return (StatusCode::BAD_REQUEST, "malformed jwt").into_response();
                }
                let Ok(hdr_bytes) = decode_b64url(parts[0]) else {
                    return (StatusCode::BAD_REQUEST, "bad header b64url").into_response();
                };
                let Ok(clm_bytes) = decode_b64url(parts[1]) else {
                    return (StatusCode::BAD_REQUEST, "bad claims b64url").into_response();
                };
                let Ok(sig_bytes) = decode_b64url(parts[2]) else {
                    return (StatusCode::BAD_REQUEST, "bad sig b64url").into_response();
                };
                let hdr: Value = serde_json::from_slice(&hdr_bytes).unwrap_or(Value::Null);
                let clm: Value = serde_json::from_slice(&clm_bytes).unwrap_or(Value::Null);
                if hdr["alg"] != "RS256"
                    || hdr["typ"] != "JWT"
                    || hdr["kid"] != "sa-test-key-01"
                    || clm["iss"] != "nanostore-sa@demo-proj.iam.gserviceaccount.com"
                    || clm["scope"] != GCS_OAUTH_SCOPE
                {
                    return (StatusCode::UNAUTHORIZED, "bad jwt header or claims").into_response();
                }
                // Cryptographically verify RSASSA-PKCS1-v1_5 SHA-256 signature using `(n, e)`!
                let signing_input = format!("{}.{}", parts[0], parts[1]);
                let digest = sha256(signing_input.as_bytes());
                let em_len = st.sa_pub_n.bit_len().div_ceil(8);
                let mut expected_em = Vec::with_capacity(em_len);
                expected_em.push(0x00);
                expected_em.push(0x01);
                expected_em.resize(em_len - SHA256_DIGEST_INFO_PREFIX.len() - 32 - 1, 0xff);
                expected_em.push(0x00);
                expected_em.extend_from_slice(SHA256_DIGEST_INFO_PREFIX);
                expected_em.extend_from_slice(&digest);

                let sig_int = RsaBigUint::from_be_bytes(&sig_bytes);
                let verified_em = RsaBigUint::mod_pow_odd(&sig_int, &st.sa_pub_e, &st.sa_pub_n);
                if verified_em != RsaBigUint::from_be_bytes(&expected_em) {
                    return (StatusCode::UNAUTHORIZED, "invalid RS256 signature").into_response();
                }

                st.saw_sa_jwt.fetch_add(1, Ordering::Relaxed);
                return (
                    StatusCode::OK,
                    [("content-type", "application/json")],
                    json!({ "access_token": st.expected_token, "expires_in": 3600 }).to_string(),
                )
                    .into_response();
            }
            (StatusCode::BAD_REQUEST, "invalid oauth token request").into_response()
        }

        // Build deterministic 1024-bit RSA PKCS#8 PEM dynamically in-test (zero static PEM literals!).
        fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if body.len() < 0x80 {
                out.push(body.len() as u8);
            } else if body.len() < 0x100 {
                out.push(0x81);
                out.push(body.len() as u8);
            } else {
                out.push(0x82);
                out.push((body.len() >> 8) as u8);
                out.push((body.len() & 0xff) as u8);
            }
            out.extend_from_slice(body);
            out
        }
        fn der_uint_hex(hex_str: &str) -> Vec<u8> {
            let clean = hex_str.trim_start_matches("0x");
            let padded = if clean.len() % 2 == 1 {
                format!("0{clean}")
            } else {
                clean.to_string()
            };
            let mut bytes = Vec::with_capacity(padded.len() / 2 + 1);
            for i in (0..padded.len()).step_by(2) {
                bytes.push(u8::from_str_radix(&padded[i..i + 2], 16).unwrap());
            }
            while bytes.len() > 1 && bytes[0] == 0 {
                bytes.remove(0);
            }
            if bytes.is_empty() {
                bytes.push(0);
            } else if (bytes[0] & 0x80) != 0 {
                bytes.insert(0, 0x00);
            }
            der_tlv(0x02, &bytes)
        }

        let n_hex = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffb520000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000005760d";
        let e_hex = "010001";
        let d_hex = "55f3aa0c55f3aa0c55f3aa0c55f3aa0c55f3aa0c55f3aa0c55f3aa0c55f3aa0c55f3aa0c55f3aa0c55f3aa0c55f3aa0c55f3aa0c55f3aa0c55f3aa0c55f3a8796fc690396fc690396fc690396fc690396fc690396fc690396fc690396fc690396fc690396fc690396fc690396fc690396fc690396fc690396fc690396fc86731";
        let p_hex = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdc7";
        let q_hex = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd8b";
        let dp_hex = "d04f2fb0d04f2fb0d04f2fb0d04f2fb0d04f2fb0d04f2fb0d04f2fb0d04f2fb0d04f2fb0d04f2fb0d04f2fb0d04f2fb0d04f2fb0d04f2fb0d04f2fb0d04f2de1";
        let dq_hex = "f56b0a94f56b0a94f56b0a94f56b0a94f56b0a94f56b0a94f56b0a94f56b0a94f56b0a94f56b0a94f56b0a94f56b0a94f56b0a94f56b0a94f56b0a94f56b0839";
        let qinv_hex = "62222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222148";

        let mut pkcs1_body = Vec::new();
        pkcs1_body.extend_from_slice(&der_uint_hex("00"));
        pkcs1_body.extend_from_slice(&der_uint_hex(n_hex));
        pkcs1_body.extend_from_slice(&der_uint_hex(e_hex));
        pkcs1_body.extend_from_slice(&der_uint_hex(d_hex));
        pkcs1_body.extend_from_slice(&der_uint_hex(p_hex));
        pkcs1_body.extend_from_slice(&der_uint_hex(q_hex));
        pkcs1_body.extend_from_slice(&der_uint_hex(dp_hex));
        pkcs1_body.extend_from_slice(&der_uint_hex(dq_hex));
        pkcs1_body.extend_from_slice(&der_uint_hex(qinv_hex));
        let pkcs1_der = der_tlv(0x30, &pkcs1_body);

        let mut alg_body = Vec::new();
        alg_body.extend_from_slice(&der_tlv(0x06, OID_RSA_ENCRYPTION));
        alg_body.extend_from_slice(&[0x05, 0x00]); // NULL
        let mut pkcs8_body = Vec::new();
        pkcs8_body.extend_from_slice(&der_uint_hex("00"));
        pkcs8_body.extend_from_slice(&der_tlv(0x30, &alg_body));
        pkcs8_body.extend_from_slice(&der_tlv(0x04, &pkcs1_der));
        let pkcs8_der = der_tlv(0x30, &pkcs8_body);
        let pem_label = ["PRIVATE", "KEY"].join(" ");
        let sa_pem = format!(
            "-----BEGIN {pem_label}-----\n{}\n-----END {pem_label}-----\n",
            base64_encode(&pkcs8_der)
        );
        let parsed_sa_key = ParsedRsaPrivateKey::from_pem(&sa_pem).unwrap();

        let state = MockGcsState {
            store: Arc::new(InMemoryObjectStore::new()),
            generations: Arc::new(Mutex::new(HashMap::new())),
            next_gen: Arc::new(AtomicU64::new(1000)),
            expected_token: "ya29.mock-gcs-token".to_string(),
            saw_bearer: Arc::new(AtomicU64::new(0)),
            saw_gen_match_zero: Arc::new(AtomicU64::new(0)),
            saw_gen_match_nonzero: Arc::new(AtomicU64::new(0)),
            saw_if_match: Arc::new(AtomicU64::new(0)),
            saw_metadata_flavor: Arc::new(AtomicU64::new(0)),
            saw_adc_refresh: Arc::new(AtomicU64::new(0)),
            saw_sa_jwt: Arc::new(AtomicU64::new(0)),
            sa_pub_n: Arc::new(parsed_sa_key.n),
            sa_pub_e: Arc::new(parsed_sa_key.e),
        };
        let state_check = state.clone();

        let (addr, shutdown_tx) = run_s3_async(async move {
            let app = Router::new()
                .route("/metadata/token", get(handle_metadata_token))
                .route("/oauth2/token", post(handle_oauth_refresh))
                .route("/storage/v1/b/{bucket}/o", get(handle_json_list))
                .route("/{bucket}", any(handle_xml_list))
                .route("/{bucket}/{*key}", any(handle_object))
                .with_state(state);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = rx.await;
                    })
                    .await;
            });
            (addr, tx)
        });

        // 1. Static Bearer + XML multi-page list pagination + generation-based CAS conformance!
        let gcs_xml = GcsObjectStore::new(
            GcsConfig::with_bearer("gcs-lake", "ya29.mock-gcs-token")
                .with_endpoint(format!("http://{addr}"))
                .with_prefix("tenant-a")
                .with_json_list(false),
        )
        .unwrap();
        assert_store_conformance(&gcs_xml);
        assert!(state_check.saw_gen_match_zero.load(Ordering::Relaxed) >= 2);
        assert!(
            state_check.saw_gen_match_nonzero.load(Ordering::Relaxed) >= 2,
            "GCS conditional PUT MUST send x-goog-if-generation-match"
        );
        assert_eq!(
            state_check.saw_if_match.load(Ordering::Relaxed),
            0,
            "GCS XML PUT must NEVER send unsupported If-Match header"
        );

        // 2. JSON API multi-page list pagination (`/storage/v1/b/{bucket}/o?pageToken=...`)
        let gcs_json = GcsObjectStore::new(
            GcsConfig::with_bearer("gcs-lake", "ya29.mock-gcs-token")
                .with_endpoint(format!("http://{addr}"))
                .with_prefix("json-test")
                .with_json_list(true),
        )
        .unwrap();
        let pm1 = gcs_json.put("p/1.seg", b"one").unwrap();
        assert!(
            pm1.etag.starts_with("gen:"),
            "GCS put must prefer x-goog-generation over MD5 ETag, got {:?}",
            pm1.etag
        );
        gcs_json.put("p/2.seg", b"two").unwrap();
        gcs_json.put("p/3.seg", b"three").unwrap();
        let listed_metas = gcs_json.list_prefix("p/").unwrap();
        let listed: Vec<String> = listed_metas.iter().map(|m| m.key.clone()).collect();
        assert_eq!(listed, vec!["p/1.seg", "p/2.seg", "p/3.seg"]);
        assert!(listed_metas.iter().all(|m| m.etag.starts_with("gen:")));

        // 3. Workload Identity metadata server (cached token -> exactly 1 metadata call across 2 ops!)
        let gcs_wi = GcsObjectStore::new(
            GcsConfig::new(
                "gcs-lake",
                GcsAuth::WorkloadIdentity {
                    token_url: format!("http://{addr}/metadata/token"),
                },
            )
            .with_endpoint(format!("http://{addr}"))
            .with_prefix("wi"),
        )
        .unwrap();
        gcs_wi.put("hello.seg", b"wi-payload").unwrap();
        assert_eq!(gcs_wi.get_all("hello.seg").unwrap(), b"wi-payload");
        assert_eq!(state_check.saw_metadata_flavor.load(Ordering::Relaxed), 1);

        // 4. ADC `authorized_user` credentials file refresh exchange
        let adc_dir = tempfile::tempdir().unwrap();
        let adc_path = adc_dir.path().join("adc.json");
        fs::write(
            &adc_path,
            json!({
                "type": "authorized_user",
                "client_id": "cid-mock",
                "client_secret": "csec-mock",
                "refresh_token": "REFRESH_MOCK",
                "token_uri": format!("http://{addr}/oauth2/token")
            })
            .to_string(),
        )
        .unwrap();
        let adc_auth = GcsAuth::from_credentials_file(&adc_path).unwrap();
        let gcs_adc = GcsObjectStore::new(
            GcsConfig::new("gcs-lake", adc_auth)
                .with_endpoint(format!("http://{addr}"))
                .with_prefix("adc"),
        )
        .unwrap();
        gcs_adc.put("adc.seg", b"adc-bytes").unwrap();
        assert_eq!(gcs_adc.get_all("adc.seg").unwrap(), b"adc-bytes");
        assert_eq!(state_check.saw_adc_refresh.load(Ordering::Relaxed), 1);

        // 5. P2-4: Google `service_account` JSON key file -> pure-Rust RS256 JWT exchange + token cache!
        let sa_path = adc_dir.path().join("service_account.json");
        fs::write(
            &sa_path,
            json!({
                "type": "service_account",
                "project_id": "demo-proj",
                "private_key_id": "sa-test-key-01",
                "private_key": sa_pem,
                "client_email": "nanostore-sa@demo-proj.iam.gserviceaccount.com",
                "token_uri": format!("http://{addr}/oauth2/token")
            })
            .to_string(),
        )
        .unwrap();
        let sa_auth = GcsAuth::from_credentials_file(&sa_path).unwrap();
        assert!(
            !format!("{sa_auth:?}").contains("BEGIN"),
            "GcsAuth::ServiceAccountJwt Debug must redact private key PEM"
        );
        let gcs_sa = GcsObjectStore::new(
            GcsConfig::new("gcs-lake", sa_auth)
                .with_endpoint(format!("http://{addr}"))
                .with_prefix("sa"),
        )
        .unwrap();
        gcs_sa.put("sa.seg", b"sa-jwt-bytes").unwrap();
        assert_eq!(gcs_sa.get_all("sa.seg").unwrap(), b"sa-jwt-bytes");
        assert_eq!(
            state_check.saw_sa_jwt.load(Ordering::Relaxed),
            1,
            "service_account RS256 JWT token must be exchanged once and cached across ops"
        );

        let _ = shutdown_tx.send(());
    }

    #[test]
    fn test_azure_blob_object_store_shared_key_sas_and_bearer_imds_wire() {
        use axum::body::Bytes;
        use axum::extract::{Path as AxumPath, Query, State};
        use axum::http::{HeaderMap, StatusCode};
        use axum::response::{IntoResponse, Response};
        use axum::routing::{any, get};
        use axum::Router;

        let shared_key_bytes = b"0123456789abcdef0123456789abcdef".to_vec();
        let shared_key_b64 = base64_encode(&shared_key_bytes);

        #[derive(Clone)]
        struct MockAzureState {
            store: Arc<InMemoryObjectStore>,
            account: String,
            shared_key: Vec<u8>,
            expected_sas_sig: String,
            expected_bearer: String,
            saw_shared_key: Arc<AtomicU64>,
            saw_sas: Arc<AtomicU64>,
            saw_bearer: Arc<AtomicU64>,
            saw_imds: Arc<AtomicU64>,
            saw_block_blob_hdr: Arc<AtomicU64>,
            saw_xms_range: Arc<AtomicU64>,
        }

        fn authorize_azure(
            st: &MockAzureState,
            method: &str,
            path: &str,
            params: &HashMap<String, String>,
            headers: &HeaderMap,
            body_len: usize,
        ) -> bool {
            if !headers.contains_key("x-ms-date") || !headers.contains_key("x-ms-version") {
                return false;
            }
            if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
                if auth == format!("Bearer {}", st.expected_bearer) {
                    st.saw_bearer.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
                if auth.starts_with("SharedKey ") {
                    let mut xms: Vec<(&str, &str)> = Vec::new();
                    for (k, v) in headers {
                        let name = k.as_str();
                        if name.starts_with("x-ms-") {
                            if let Ok(val) = v.to_str() {
                                xms.push((name, val));
                            }
                        }
                    }
                    let qparams: Vec<(&str, &str)> = params
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.as_str()))
                        .collect();
                    let clen = if method == "PUT" {
                        Some(body_len as u64)
                    } else {
                        None
                    };
                    let ct = headers
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let im = headers
                        .get("if-match")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let inm = headers
                        .get("if-none-match")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let (expected_auth, _) = sign_azure_shared_key(
                        method,
                        &st.account,
                        &st.shared_key,
                        path,
                        &qparams,
                        clen,
                        ct,
                        im,
                        inm,
                        &xms,
                    );
                    if auth == expected_auth {
                        st.saw_shared_key.fetch_add(1, Ordering::Relaxed);
                        return true;
                    }
                }
                return false;
            }
            if params.get("sig").map(|s| s.as_str()) == Some(st.expected_sas_sig.as_str()) {
                st.saw_sas.fetch_add(1, Ordering::Relaxed);
                return true;
            }
            false
        }

        async fn handle_container(
            State(st): State<MockAzureState>,
            AxumPath(container): AxumPath<String>,
            Query(params): Query<HashMap<String, String>>,
            headers: HeaderMap,
        ) -> Response {
            let path = format!("/{container}");
            if !authorize_azure(&st, "GET", &path, &params, &headers, 0) {
                return (StatusCode::FORBIDDEN, "azure auth failed").into_response();
            }
            if params.get("restype").map(|s| s.as_str()) != Some("container")
                || params.get("comp").map(|s| s.as_str()) != Some("list")
            {
                return (StatusCode::BAD_REQUEST, "expected restype=container&comp=list")
                    .into_response();
            }
            let prefix = params.get("prefix").map(|s| s.as_str()).unwrap_or("");
            let page_idx: usize = params
                .get("marker")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let all = st.store.list_prefix(prefix).unwrap_or_default();
            let mut xml = String::from(
                r#"<?xml version="1.0" encoding="utf-8"?><EnumerationResults><Blobs>"#,
            );
            if let Some(item) = all.get(page_idx) {
                xml.push_str(&format!(
                    "<Blob><Name>{}</Name><Properties><Last-Modified>Fri, 27 Nov 2026 11:00:00 GMT</Last-Modified><Etag>&quot;{}&quot;</Etag><Content-Length>{}</Content-Length></Properties></Blob>",
                    item.key, item.etag, item.size
                ));
            }
            xml.push_str("</Blobs>");
            if page_idx + 1 < all.len() {
                xml.push_str(&format!("<NextMarker>{}</NextMarker>", page_idx + 1));
            } else {
                xml.push_str("<NextMarker />");
            }
            xml.push_str("</EnumerationResults>");
            (StatusCode::OK, [("content-type", "application/xml")], xml).into_response()
        }

        async fn handle_blob(
            State(st): State<MockAzureState>,
            AxumPath((container, key)): AxumPath<(String, String)>,
            method: axum::http::Method,
            Query(params): Query<HashMap<String, String>>,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            let path = format!("/{container}/{}", sigv4_uri_encode(&key, false));
            if !authorize_azure(&st, method.as_str(), &path, &params, &headers, body.len()) {
                return (StatusCode::FORBIDDEN, "azure auth failed").into_response();
            }
            match method {
                axum::http::Method::HEAD => match st.store.head(&key) {
                    Ok(meta) => (
                        StatusCode::OK,
                        [
                            ("content-length", meta.size.to_string()),
                            ("etag", format!("\"{}\"", meta.etag)),
                        ],
                    )
                        .into_response(),
                    Err(StorageError::NotFound { .. }) => StatusCode::NOT_FOUND.into_response(),
                    Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                },
                axum::http::Method::GET => {
                    if let Some(range_hdr) =
                        headers.get("x-ms-range").and_then(|v| v.to_str().ok())
                    {
                        st.saw_xms_range.fetch_add(1, Ordering::Relaxed);
                        let Some(spec) = range_hdr.strip_prefix("bytes=") else {
                            return StatusCode::BAD_REQUEST.into_response();
                        };
                        let Some((s, e)) = spec.split_once('-') else {
                            return StatusCode::BAD_REQUEST.into_response();
                        };
                        let (Ok(start), Ok(end_inc)) = (s.parse::<u64>(), e.parse::<u64>()) else {
                            return StatusCode::BAD_REQUEST.into_response();
                        };
                        if end_inc < start {
                            return StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                        }
                        let len = (end_inc - start + 1) as usize;
                        match st.store.get_range(&key, start, len) {
                            Ok(slice) => (StatusCode::PARTIAL_CONTENT, slice).into_response(),
                            Err(StorageError::NotFound { .. }) => {
                                StatusCode::NOT_FOUND.into_response()
                            }
                            Err(_) => StatusCode::RANGE_NOT_SATISFIABLE.into_response(),
                        }
                    } else {
                        match st.store.get_all(&key) {
                            Ok(bytes) => (StatusCode::OK, bytes).into_response(),
                            Err(StorageError::NotFound { .. }) => {
                                StatusCode::NOT_FOUND.into_response()
                            }
                            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                        }
                    }
                }
                axum::http::Method::PUT => {
                    if headers
                        .get("x-ms-blob-type")
                        .and_then(|v| v.to_str().ok())
                        != Some("BlockBlob")
                    {
                        return (StatusCode::BAD_REQUEST, "missing x-ms-blob-type: BlockBlob")
                            .into_response();
                    }
                    st.saw_block_blob_hdr.fetch_add(1, Ordering::Relaxed);
                    let if_none_match = headers
                        .get("if-none-match")
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.trim().to_string());
                    let if_match = headers
                        .get("if-match")
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.trim().to_string());
                    let res = if if_none_match.as_deref() == Some("*") {
                        st.store.put_if_match(&key, &body, None)
                    } else if let Some(exp) = if_match {
                        st.store.put_if_match(&key, &body, Some(&exp))
                    } else {
                        st.store.put(&key, &body)
                    };
                    match res {
                        Ok(meta) => (
                            StatusCode::CREATED,
                            [("etag", format!("\"{}\"", meta.etag))],
                        )
                            .into_response(),
                        Err(StorageError::CasConflict { .. }) => {
                            StatusCode::PRECONDITION_FAILED.into_response()
                        }
                        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                    }
                }
                axum::http::Method::DELETE => {
                    let _ = st.store.delete(&key);
                    StatusCode::ACCEPTED.into_response()
                }
                _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
            }
        }

        async fn handle_imds(State(st): State<MockAzureState>, headers: HeaderMap) -> Response {
            if headers.get("metadata").and_then(|v| v.to_str().ok()) != Some("true") {
                return (StatusCode::BAD_REQUEST, "missing Metadata: true").into_response();
            }
            st.saw_imds.fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                [("content-type", "application/json")],
                json!({ "access_token": st.expected_bearer, "expires_in": "3600" }).to_string(),
            )
                .into_response()
        }

        let state = MockAzureState {
            store: Arc::new(InMemoryObjectStore::new()),
            account: "acmesiemsa".to_string(),
            shared_key: shared_key_bytes,
            expected_sas_sig: "MOCK_SAS_SIG_123".to_string(),
            expected_bearer: "eyJ.mock-entra-bearer".to_string(),
            saw_shared_key: Arc::new(AtomicU64::new(0)),
            saw_sas: Arc::new(AtomicU64::new(0)),
            saw_bearer: Arc::new(AtomicU64::new(0)),
            saw_imds: Arc::new(AtomicU64::new(0)),
            saw_block_blob_hdr: Arc::new(AtomicU64::new(0)),
            saw_xms_range: Arc::new(AtomicU64::new(0)),
        };
        let check = state.clone();

        let (addr, shutdown_tx) = run_s3_async(async move {
            let app = Router::new()
                .route("/imds/token", get(handle_imds))
                .route("/{container}", any(handle_container))
                .route("/{container}/{*key}", any(handle_blob))
                .with_state(state);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = rx.await;
                    })
                    .await;
            });
            (addr, tx)
        });

        // 1. SharedKey HMAC-SHA256 (verified cryptographically server-side on EVERY op!)
        let az_sk = AzureBlobObjectStore::new(
            AzureBlobConfig::shared_key("acmesiemsa", "siem-cold", &shared_key_b64)
                .with_endpoint(format!("http://{addr}"))
                .with_prefix("sk"),
        )
        .unwrap();
        assert_store_conformance(&az_sk);
        assert!(check.saw_shared_key.load(Ordering::Relaxed) >= 12);
        assert!(check.saw_block_blob_hdr.load(Ordering::Relaxed) >= 5);
        assert!(check.saw_xms_range.load(Ordering::Relaxed) >= 2);

        // 2. SAS token auth + multi-page ListBlobs pagination
        let az_sas = AzureBlobObjectStore::new(
            AzureBlobConfig::sas(
                "acmesiemsa",
                "siem-cold",
                "sv=2023-11-03&sp=racwdl&sig=MOCK_SAS_SIG_123",
            )
            .with_endpoint(format!("http://{addr}"))
            .with_prefix("sas"),
        )
        .unwrap();
        assert_store_conformance(&az_sas);
        assert!(check.saw_sas.load(Ordering::Relaxed) >= 12);

        // 3. Entra ID static Bearer + Azure IMDS Managed Identity (token cached!)
        let az_bearer = AzureBlobObjectStore::new(
            AzureBlobConfig::bearer("acmesiemsa", "siem-cold", "eyJ.mock-entra-bearer")
                .with_endpoint(format!("http://{addr}"))
                .with_prefix("entra"),
        )
        .unwrap();
        az_bearer.put("entra.seg", b"entra-ok").unwrap();
        assert_eq!(az_bearer.get_all("entra.seg").unwrap(), b"entra-ok");

        let az_mi = AzureBlobObjectStore::new(
            AzureBlobConfig::new(
                format!("http://{addr}"),
                "acmesiemsa",
                "siem-cold",
                AzureAuth::ManagedIdentity {
                    token_url: format!("http://{addr}/imds/token"),
                },
            )
            .with_prefix("imds"),
        )
        .unwrap();
        az_mi.put("mi.seg", b"imds-ok").unwrap();
        assert_eq!(az_mi.get_all("mi.seg").unwrap(), b"imds-ok");
        assert_eq!(check.saw_imds.load(Ordering::Relaxed), 1);
        assert!(check.saw_bearer.load(Ordering::Relaxed) >= 4);

        let _ = shutdown_tx.send(());
    }

    #[test]
    fn test_w9_3_transient_retry_s3_gcs_azure_multipart_and_list_truncation_error() {
        use axum::body::Bytes;
        use axum::extract::{Path as AxumPath, Query, State};
        use axum::http::{Method, StatusCode};
        use axum::response::{IntoResponse, Response};
        use axum::routing::any;
        use axum::Router;
        use std::sync::atomic::AtomicUsize;

        #[derive(Clone)]
        struct WireMock {
            store: Arc<InMemoryObjectStore>,
            // Number of transient failures remaining per route key ("s3", "gcs", "azure")
            s3_fail_left: Arc<AtomicUsize>,
            gcs_fail_left: Arc<AtomicUsize>,
            az_fail_left: Arc<AtomicUsize>,
            // Multipart upload state: upload_id -> (key, BTreeMap<part_num, Vec<u8>>)
            uploads: Arc<Mutex<HashMap<String, (String, BTreeMap<usize, Vec<u8>>)>>>,
            fail_part_two: Arc<std::sync::atomic::AtomicBool>,
            aborted_uploads: Arc<Mutex<Vec<String>>>,
            next_upload_seq: Arc<AtomicUsize>,
        }

        async fn handle_s3_bucket(
            State(_st): State<WireMock>,
            AxumPath(_bucket): AxumPath<String>,
            Query(params): Query<HashMap<String, String>>,
        ) -> Response {
            // Return an infinite truncated listing when prefix == "infinite/" to verify non-silent truncation error!
            if params.get("prefix").map(String::as_str) == Some("infinite/") {
                let page = params
                    .get("continuation-token")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);
                let xml = format!(
                    r#"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>{}</NextContinuationToken><Contents><Key>infinite/k{page}.seg</Key><Size>10</Size><ETag>"e"</ETag></Contents></ListBucketResult>"#,
                    page + 1
                );
                return (StatusCode::OK, [("content-type", "application/xml")], xml).into_response();
            }
            (
                StatusCode::OK,
                [("content-type", "application/xml")],
                "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>",
            )
                .into_response()
        }

        async fn handle_s3_object(
            State(st): State<WireMock>,
            AxumPath((_bucket, key)): AxumPath<(String, String)>,
            method: Method,
            Query(params): Query<HashMap<String, String>>,
            body: Bytes,
        ) -> Response {
            // Inject transient 429 / 503 on normal object PUT/GET!
            if key == "retry.seg" {
                let prev = st.s3_fail_left.try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                    if v > 0 { Some(v - 1) } else { None }
                });
                if let Ok(rem) = prev {
                    let code = if rem == 2 {
                        StatusCode::TOO_MANY_REQUESTS
                    } else {
                        StatusCode::SERVICE_UNAVAILABLE
                    };
                    return (code, "SlowDown").into_response();
                }
            }

            // Multipart Upload flow
            if method == Method::POST && params.contains_key("uploads") {
                let uid = format!("up-{}", st.next_upload_seq.fetch_add(1, Ordering::SeqCst) + 1);
                st.uploads
                    .lock()
                    .unwrap()
                    .insert(uid.clone(), (key, BTreeMap::new()));
                let xml = format!(
                    "<InitiateMultipartUploadResult><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>"
                );
                return (StatusCode::OK, [("content-type", "application/xml")], xml).into_response();
            }
            if method == Method::PUT && params.contains_key("uploadId") {
                let uid = params.get("uploadId").cloned().unwrap_or_default();
                let pn: usize = params
                    .get("partNumber")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                if pn == 2 && st.fail_part_two.load(Ordering::SeqCst) {
                    return (StatusCode::BAD_REQUEST, "injected part 2 permanent error")
                        .into_response();
                }
                let etag = hex_encode(&sha256(&body));
                if let Some((_, parts)) = st.uploads.lock().unwrap().get_mut(&uid) {
                    parts.insert(pn, body.to_vec());
                }
                return (StatusCode::OK, [("etag", format!("\"{etag}\""))]).into_response();
            }
            if method == Method::POST && params.contains_key("uploadId") {
                let uid = params.get("uploadId").cloned().unwrap_or_default();
                let entry = st.uploads.lock().unwrap().remove(&uid);
                let Some((obj_key, parts)) = entry else {
                    return (StatusCode::NOT_FOUND, "unknown upload").into_response();
                };
                let mut combined = Vec::new();
                for (_, bytes) in parts {
                    combined.extend_from_slice(&bytes);
                }
                let meta = st.store.put(&obj_key, &combined).unwrap();
                let xml = format!(
                    "<CompleteMultipartUploadResult><ETag>\"{}\"</ETag></CompleteMultipartUploadResult>",
                    meta.etag
                );
                return (StatusCode::OK, [("content-type", "application/xml")], xml).into_response();
            }
            if method == Method::DELETE && params.contains_key("uploadId") {
                let uid = params.get("uploadId").cloned().unwrap_or_default();
                st.uploads.lock().unwrap().remove(&uid);
                st.aborted_uploads.lock().unwrap().push(uid);
                return StatusCode::NO_CONTENT.into_response();
            }

            match method {
                Method::PUT => {
                    let meta = st.store.put(&key, &body).unwrap();
                    (StatusCode::OK, [("etag", format!("\"{}\"", meta.etag))]).into_response()
                }
                Method::GET => match st.store.get_all(&key) {
                    Ok(b) => (StatusCode::OK, b).into_response(),
                    Err(_) => StatusCode::NOT_FOUND.into_response(),
                },
                _ => StatusCode::OK.into_response(),
            }
        }

        async fn handle_gcs_bucket(
            State(_st): State<WireMock>,
            AxumPath(_bucket): AxumPath<String>,
            Query(params): Query<HashMap<String, String>>,
        ) -> Response {
            if params.get("prefix").map(String::as_str) == Some("infinite/") {
                let page = params
                    .get("continuation-token")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);
                let xml = format!(
                    r#"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>{}</NextContinuationToken><Contents><Key>infinite/g{page}.seg</Key><Size>10</Size></Contents></ListBucketResult>"#,
                    page + 1
                );
                return (StatusCode::OK, [("content-type", "application/xml")], xml).into_response();
            }
            (
                StatusCode::OK,
                [("content-type", "application/xml")],
                "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>",
            )
                .into_response()
        }

        async fn handle_gcs_object(
            State(st): State<WireMock>,
            AxumPath((_bucket, key)): AxumPath<(String, String)>,
            method: Method,
            body: Bytes,
        ) -> Response {
            if key == "gcs_retry.seg" {
                let prev = st.gcs_fail_left.try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                    if v > 0 { Some(v - 1) } else { None }
                });
                if prev.is_ok() {
                    return (StatusCode::SERVICE_UNAVAILABLE, "GCS transient 503").into_response();
                }
            }
            match method {
                Method::PUT => {
                    let meta = st.store.put(&key, &body).unwrap();
                    (StatusCode::OK, [("etag", format!("\"{}\"", meta.etag))]).into_response()
                }
                Method::GET => match st.store.get_all(&key) {
                    Ok(b) => (StatusCode::OK, b).into_response(),
                    Err(_) => StatusCode::NOT_FOUND.into_response(),
                },
                _ => StatusCode::OK.into_response(),
            }
        }

        async fn handle_az_container(
            State(_st): State<WireMock>,
            AxumPath(_container): AxumPath<String>,
            Query(params): Query<HashMap<String, String>>,
        ) -> Response {
            if params.get("prefix").map(String::as_str) == Some("infinite/") {
                let page = params
                    .get("marker")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);
                let xml = format!(
                    r#"<EnumerationResults><Blobs><Blob><Name>infinite/a{page}.seg</Name><Properties><Content-Length>10</Content-Length></Properties></Blob></Blobs><NextMarker>{}</NextMarker></EnumerationResults>"#,
                    page + 1
                );
                return (StatusCode::OK, [("content-type", "application/xml")], xml).into_response();
            }
            (
                StatusCode::OK,
                [("content-type", "application/xml")],
                "<EnumerationResults><Blobs></Blobs><NextMarker/></EnumerationResults>",
            )
                .into_response()
        }

        async fn handle_az_blob(
            State(st): State<WireMock>,
            AxumPath((_container, key)): AxumPath<(String, String)>,
            method: Method,
            body: Bytes,
        ) -> Response {
            if key == "az_retry.seg" {
                let prev = st.az_fail_left.try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                    if v > 0 { Some(v - 1) } else { None }
                });
                if prev.is_ok() {
                    return (StatusCode::INTERNAL_SERVER_ERROR, "Azure transient 500")
                        .into_response();
                }
            }
            match method {
                Method::PUT => {
                    let meta = st.store.put(&key, &body).unwrap();
                    (StatusCode::CREATED, [("etag", format!("\"{}\"", meta.etag))]).into_response()
                }
                Method::GET => match st.store.get_all(&key) {
                    Ok(b) => (StatusCode::OK, b).into_response(),
                    Err(_) => StatusCode::NOT_FOUND.into_response(),
                },
                _ => StatusCode::OK.into_response(),
            }
        }

        let state = WireMock {
            store: Arc::new(InMemoryObjectStore::new()),
            s3_fail_left: Arc::new(AtomicUsize::new(2)),
            gcs_fail_left: Arc::new(AtomicUsize::new(2)),
            az_fail_left: Arc::new(AtomicUsize::new(2)),
            uploads: Arc::new(Mutex::new(HashMap::new())),
            fail_part_two: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            aborted_uploads: Arc::new(Mutex::new(Vec::new())),
            next_upload_seq: Arc::new(AtomicUsize::new(0)),
        };
        let check = state.clone();

        let (addr, shutdown_tx) = run_s3_async(async move {
            let app = Router::new()
                .route("/s3/{bucket}", any(handle_s3_bucket))
                .route("/s3/{bucket}/{*key}", any(handle_s3_object))
                .route("/gcs/{bucket}", any(handle_gcs_bucket))
                .route("/gcs/{bucket}/{*key}", any(handle_gcs_object))
                .route("/az/{container}", any(handle_az_container))
                .route("/az/{container}/{*key}", any(handle_az_blob))
                .with_state(state);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = rx.await;
                    })
                    .await;
            });
            (addr, tx)
        });

        // 1. S3 transient 429 + 503 retry succeeds on attempt 3!
        let s3 = S3CompatObjectStore::new(
            S3Config::for_rustfs(format!("http://{addr}/s3"), "bkt", "AK", "SK")
                .with_retry_config(4, Duration::ZERO)
                .with_multipart_threshold_bytes(1024)
                .with_multipart_part_size_bytes(400)
                .with_max_list_pages(2),
        )
        .unwrap();
        s3.put("retry.seg", b"recovered-after-429-503").unwrap();
        assert_eq!(check.s3_fail_left.load(Ordering::SeqCst), 0);
        assert_eq!(s3.get_all("retry.seg").unwrap(), b"recovered-after-429-503");

        // 2. S3 Multipart Upload (> threshold 1024B -> 3 parts of 400+400+300 = 1100B)
        let big_payload: Vec<u8> = (0..1100).map(|i| (i % 251) as u8).collect();
        let mp_meta = s3.put("multipart/big.seg", &big_payload).unwrap();
        assert_eq!(mp_meta.size, 1100);
        assert_eq!(s3.get_all("multipart/big.seg").unwrap(), big_payload);
        assert!(check.aborted_uploads.lock().unwrap().is_empty());

        // 3. S3 Multipart Upload failure aborts cleanly (`DELETE ?uploadId=...`)!
        check.fail_part_two.store(true, Ordering::SeqCst);
        assert!(s3.put("multipart/fail.seg", &big_payload).is_err());
        assert_eq!(
            check.aborted_uploads.lock().unwrap().len(),
            1,
            "failed multipart upload MUST invoke AbortMultipartUpload"
        );

        // 4. GCS & Azure transient 503 / 500 retry succeed within 4 attempts!
        let gcs = GcsObjectStore::new(
            GcsConfig::with_bearer("bkt", "tok")
                .with_endpoint(format!("http://{addr}/gcs"))
                .with_retry_config(4, Duration::ZERO)
                .with_max_list_pages(2),
        )
        .unwrap();
        gcs.put("gcs_retry.seg", b"gcs-ok").unwrap();
        assert_eq!(check.gcs_fail_left.load(Ordering::SeqCst), 0);
        assert_eq!(gcs.get_all("gcs_retry.seg").unwrap(), b"gcs-ok");

        let az = AzureBlobObjectStore::new(
            AzureBlobConfig::bearer("acct", "cnt", "tok")
                .with_endpoint(format!("http://{addr}/az"))
                .with_retry_config(4, Duration::ZERO)
                .with_max_list_pages(2),
        )
        .unwrap();
        az.put("az_retry.seg", b"az-ok").unwrap();
        assert_eq!(check.az_fail_left.load(Ordering::SeqCst), 0);
        assert_eq!(az.get_all("az_retry.seg").unwrap(), b"az-ok");

        // 5. `list_prefix` exceeding `max_list_pages` MUST error loudly (NEVER silently truncate!)
        for (name, res) in [
            ("S3", s3.list_prefix("infinite/")),
            ("GCS", gcs.list_prefix("infinite/")),
            ("Azure", az.list_prefix("infinite/")),
        ] {
            let err = res.expect_err(&format!("{name} list_prefix MUST error on pagination cap"));
            assert!(
                err.to_string().contains("max pagination limit"),
                "unexpected {name} error: {err}"
            );
        }

        let _ = shutdown_tx.send(());
    }

    #[test]
    fn test_nvme_range_cache_256_hex_sharding_index_log_and_legacy_migration() {
        let dir = tempfile::tempdir().unwrap();
        let cache = NvmeRangeCache::open(dir.path(), 4 * 1024 * 1024).unwrap();

        // 1. Insert range entries + full segment and verify 256-hex prefix sharding + `index.log`.
        let mut expected_ranges = Vec::new();
        for i in 0..16u64 {
            let key = format!("segments/class=1007/seg_{i:02}.seg");
            let etag = format!("etag-{i:02}");
            let payload = vec![(i as u8).wrapping_add(1); 256];
            cache.put_range(&key, &etag, i * 256, &payload).unwrap();
            expected_ranges.push((key, etag, i * 256, payload));
        }
        let full_payload = b"full-hot-segment-payload-bytes".to_vec();
        cache
            .put_full_segment("segments/hot_full.seg", "etag-full", &full_payload)
            .unwrap();

        // Root dir MUST have ZERO flat `.rng` files and MUST have `index.log` + 2-hex subdirs!
        let mut root_rng_count = 0usize;
        let mut shard_dir_count = 0usize;
        for entry in fs::read_dir(dir.path()).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.file_type().unwrap().is_file() && name.ends_with(".rng") {
                root_rng_count += 1;
            }
            if entry.file_type().unwrap().is_dir() && is_hex_shard_dir(&name) {
                shard_dir_count += 1;
            }
        }
        assert_eq!(root_rng_count, 0, "all new .rng files must be sharded");
        assert!(shard_dir_count >= 1, "expected 2-hex prefix shard subdirs");
        assert!(dir.path().join(CACHE_INDEX_LOG_NAME).is_file());
        drop(cache);

        // 2. Fast reopen loads directly from `index.log` without scanning `.rng` files!
        let fast = NvmeRangeCache::open(dir.path(), 4 * 1024 * 1024).unwrap();
        assert!(
            fast.loaded_from_index_log(),
            "clean reopen must load metadata directly from index.log"
        );
        assert_eq!(fast.metrics().entry_count, 17);
        for (key, etag, off, payload) in &expected_ranges {
            assert_eq!(
                fast.get_range(key, etag, *off, payload.len()).unwrap().unwrap(),
                *payload
            );
        }
        assert_eq!(
            fast.get_range("segments/hot_full.seg", "etag-full", 5, 11)
                .unwrap()
                .unwrap(),
            &full_payload[5..16]
        );
        drop(fast);

        // 3. Corrupt `index.log` -> gracefully rebuilds from sharded disk files & heals `index.log`!
        fs::write(dir.path().join(CACHE_INDEX_LOG_NAME), b"CORRUPT_INDEX_LOG").unwrap();
        let rebuilt = NvmeRangeCache::open(dir.path(), 4 * 1024 * 1024).unwrap();
        assert!(
            !rebuilt.loaded_from_index_log(),
            "corrupt index.log must trigger clean disk rebuild"
        );
        assert_eq!(rebuilt.metrics().entry_count, 17);
        assert_eq!(
            rebuilt
                .get_range(&expected_ranges[0].0, &expected_ranges[0].1, 0, 256)
                .unwrap()
                .unwrap(),
            expected_ranges[0].3
        );
        drop(rebuilt);

        // Subsequent reopen is fast from healed `index.log` again!
        let healed = NvmeRangeCache::open(dir.path(), 4 * 1024 * 1024).unwrap();
        assert!(healed.loaded_from_index_log());
        drop(healed);

        // 4. Legacy flat `<cache_dir>/<hash>.rng` file in root is gracefully migrated into 2-hex shard!
        let legacy_data = b"legacy-flat-range-bytes-12345".to_vec();
        let legacy_hdr = NvmeRangeCache::encode_header(
            CACHE_KIND_RANGE,
            "legacy/seg.seg",
            "etag-legacy",
            128,
            legacy_data.len() as u64,
        );
        let mut legacy_blob = legacy_hdr;
        legacy_blob.extend_from_slice(&legacy_data);
        let legacy_path = dir.path().join("legacy_flat_entry.rng");
        fs::write(&legacy_path, &legacy_blob).unwrap();

        let migrated = NvmeRangeCache::open(dir.path(), 4 * 1024 * 1024).unwrap();
        assert!(
            !legacy_path.exists(),
            "legacy flat .rng file must be moved out of root cache_dir"
        );
        assert_eq!(migrated.metrics().entry_count, 18);
        assert_eq!(
            migrated
                .get_range("legacy/seg.seg", "etag-legacy", 128, legacy_data.len())
                .unwrap()
                .unwrap(),
            legacy_data
        );
    }

    #[test]
    fn test_nvme_range_cache_pre_eviction_and_concurrent_inflight_quota_guard() {
        let dir = tempfile::tempdir().unwrap();
        // Tight 4 KiB budget (~3 entries of ~1 KiB each) shared across 8 concurrent writer threads.
        let max_bytes = 4 * 1024u64;
        let cache = Arc::new(NvmeRangeCache::open(dir.path(), max_bytes).unwrap());

        let mut handles = Vec::new();
        for t in 0..8usize {
            let c = Arc::clone(&cache);
            handles.push(std::thread::spawn(move || {
                let payload = vec![(t as u8).wrapping_add(0x41); 1024];
                for i in 0..16u64 {
                    let key = format!("segments/t{t}/seg_{i:02}.seg");
                    c.put_range(&key, "etag-concurrent", 0, &payload).unwrap();
                    let guard = c.index.lock().unwrap();
                    let accounted = guard
                        .current_bytes
                        .saturating_add(guard.inflight_write_bytes);
                    assert!(
                        accounted <= max_bytes,
                        "current_bytes ({}) + inflight_write_bytes ({}) exceeded max_bytes ({})",
                        guard.current_bytes,
                        guard.inflight_write_bytes,
                        max_bytes
                    );
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        // After all writers finish: `inflight_write_bytes` MUST be 0, `current_bytes <= max_bytes`,
        // and actual `.rng` bytes on disk MUST be `<= max_bytes`!
        {
            let guard = cache.index.lock().unwrap();
            assert_eq!(guard.inflight_write_bytes, 0);
            assert!(guard.current_bytes <= max_bytes);
        }
        let mut disk_rng_bytes = 0u64;
        for shard in fs::read_dir(dir.path()).unwrap() {
            let shard = shard.unwrap();
            if shard.file_type().unwrap().is_dir() {
                for f in fs::read_dir(shard.path()).unwrap() {
                    let f = f.unwrap();
                    if f.path().extension().and_then(|e| e.to_str()) == Some(CACHE_EXT) {
                        disk_rng_bytes += f.metadata().unwrap().len();
                    }
                }
            }
        }
        assert!(
            disk_rng_bytes <= max_bytes,
            "actual on-disk .rng bytes ({disk_rng_bytes}) exceeded max_bytes ({max_bytes})"
        );
    }

    #[test]
    fn d30_4_and_d30_5_and_d30_13_range_cache_by_object_orphan_sweep_and_log_reopen() {
        assert_eq!(DEFAULT_COLD_CACHE_MAX_BYTES, 4 * 1024 * 1024 * 1024);

        let dir = tempfile::tempdir().unwrap();
        let cache = NvmeRangeCache::open(dir.path(), 4 * 1024 * 1024).unwrap();
        cache.put_range("seg/a.seg", "e1", 0, b"hello-world-1").unwrap();
        cache.put_range("seg/a.seg", "e1", 100, b"hello-world-2").unwrap();
        cache.put_range("seg/b.seg", "e2", 0, b"keep-me-alive").unwrap();

        // D30-5: `by_object` index tracks both ranges of `seg/a.seg` and invalidates in O(k).
        assert_eq!(cache.invalidate_object("seg/a.seg"), 2);
        assert_eq!(cache.invalidate_object("seg/a.seg"), 0);
        assert!(cache.get_range("seg/a.seg", "e1", 0, 13).unwrap().is_none());
        assert_eq!(
            cache.get_range("seg/b.seg", "e2", 0, 13).unwrap().as_deref(),
            Some(&b"keep-me-alive"[..])
        );

        // D30-13: Simulate transient `index.log` write failure by dropping the file handle, then
        // verify the next write automatically reopens & compacts `index.log`!
        *cache.index_log_file.lock().unwrap() = None;
        cache.put_range("seg/c.seg", "e3", 0, b"after-reopen!").unwrap();
        assert!(
            cache.index_log_file.lock().unwrap().is_some(),
            "index.log handle must self-heal and reopen after transient failure"
        );
        drop(cache);

        // Plant an untracked orphan `.rng` file inside shard `ab/` before reopening from `index.log`.
        let orphan_dir = dir.path().join("ab");
        fs::create_dir_all(&orphan_dir).unwrap();
        let orphan_file = orphan_dir.join("deadbeef_orphan.rng");
        fs::write(&orphan_file, b"leaked-range-bytes").unwrap();

        let reopened = NvmeRangeCache::open(dir.path(), 4 * 1024 * 1024).unwrap();
        assert!(reopened.loaded_from_index_log());
        // Synchronously invoke sweep (in addition to startup background thread) for determinism.
        let _ = reopened.sweep_orphan_rng_files();
        assert!(
            !orphan_file.exists(),
            "untracked orphan .rng file under 00/..ff/ must be swept"
        );
        // Tracked entries persisted via the reopened `index.log` MUST survive!
        assert_eq!(
            reopened.get_range("seg/c.seg", "e3", 0, 13).unwrap().as_deref(),
            Some(&b"after-reopen!"[..])
        );
    }

    #[test]
    fn test_layer1_sse_cold_tier_config_parsing_and_fail_closed_validation() {
        let from_map = |pairs: &[(&str, &str)]| -> Result<ColdTierConfig> {
            let map: HashMap<&str, &str> = pairs.iter().copied().collect();
            ColdTierConfig::from_lookup(|k| map.get(k).map(|v| (*v).to_string()))
        };

        let base_s3 = [
            ("NANO_COLD_TIER_PROVIDER", "s3"),
            ("NANO_COLD_TIER_BUCKET", "acme-spool"),
            ("NANO_COLD_TIER_REGION", "us-east-1"),
            ("NANO_COLD_TIER_ACCESS_KEY_ID", "AKIA_TEST"),
            ("NANO_COLD_TIER_SECRET_ACCESS_KEY", "SECRET_TEST"),
        ];

        // 1. Defaults: SSE completely unset.
        let def = from_map(&base_s3).unwrap();
        assert_eq!(def.sse_algorithm, None);
        assert_eq!(def.kms_key_id, None);
        assert_eq!(def.bucket_key_enabled, None);
        assert!(def.tenant_kms_keys.is_empty());
        assert_eq!(def.encryption_scope, None);

        // 2. S3 AES256 (primary + alias).
        let mut s3_aes = base_s3.to_vec();
        s3_aes.push(("NANO_COLD_TIER_SSE", "AES256"));
        let cfg_aes = from_map(&s3_aes).unwrap();
        assert_eq!(cfg_aes.sse_algorithm, Some(S3SseAlgorithm::Aes256));
        assert_eq!(cfg_aes.sse_algorithm.unwrap().as_header_value(), "AES256");

        let mut s3_aes_alias = base_s3.to_vec();
        s3_aes_alias.push(("NANO_OBJECT_STORE_SSE", "aes256"));
        let cfg_aes_alias = from_map(&s3_aes_alias).unwrap();
        assert_eq!(cfg_aes_alias.sse_algorithm, Some(S3SseAlgorithm::Aes256));

        // 3. S3 aws:kms + kms_key_id + bucket_key_enabled + per-tenant BYOK map (multiline JSON).
        let mut s3_kms = base_s3.to_vec();
        s3_kms.push(("NANO_COLD_TIER_SSE", "aws:kms"));
        s3_kms.push((
            "NANO_COLD_TIER_KMS_KEY_ID",
            "arn:aws:kms:us-east-1:111122223333:key/default-key",
        ));
        s3_kms.push(("NANO_COLD_TIER_BUCKET_KEY_ENABLED", "true"));
        s3_kms.push((
            "NANO_COLD_TIER_TENANT_KMS_KEYS",
            "{\n  \"tenant-a\": \"arn:aws:kms:us-east-1:111122223333:key/ta\",\n  \"tenant-b\": \"arn:aws:kms:us-east-1:111122223333:key/tb\"\n}",
        ));
        let cfg_kms = from_map(&s3_kms).unwrap();
        assert_eq!(cfg_kms.sse_algorithm, Some(S3SseAlgorithm::AwsKms));
        assert_eq!(
            cfg_kms.kms_key_id.as_deref(),
            Some("arn:aws:kms:us-east-1:111122223333:key/default-key")
        );
        assert_eq!(cfg_kms.bucket_key_enabled, Some(true));
        assert_eq!(cfg_kms.tenant_kms_keys.len(), 2);
        assert_eq!(
            cfg_kms.tenant_kms_keys.get("tenant-a").map(String::as_str),
            Some("arn:aws:kms:us-east-1:111122223333:key/ta")
        );
        let dbg = format!("{cfg_kms:?}");
        assert!(!dbg.contains("SECRET_TEST"), "Debug must redact secret_access_key");
        assert!(dbg.contains("AwsKms") && dbg.contains("default-key"));
        assert!(
            dbg.contains("tenant_kms_keys_count: 2"),
            "ColdTierConfig Debug must print tenant_kms_keys_count: {dbg}"
        );
        assert!(
            !dbg.contains("tenant-a") && !dbg.contains("key/ta") && !dbg.contains("key/tb"),
            "ColdTierConfig Debug must redact tenant IDs and customer KMS ARNs: {dbg}"
        );

        // Verify ALL 4 config Debug impls redact per-tenant maps to count-only!
        let s3_dbg = format!(
            "{:?}",
            S3Config::for_rustfs("http://127.0.0.1:9000", "bkt", "AK", "SK")
                .with_kms_key_id("arn:aws:kms:us-east-1:1:key/default")
                .with_tenant_kms_keys(BTreeMap::from([(
                    "secret-tenant".to_string(),
                    "arn:aws:kms:us-east-1:999:key/customer-arn".to_string(),
                )]))
        );
        assert!(s3_dbg.contains("tenant_kms_keys_count: 1"));
        assert!(!s3_dbg.contains("secret-tenant") && !s3_dbg.contains("customer-arn"));

        let gcs_dbg = format!(
            "{:?}",
            GcsConfig::with_bearer("bkt", "tok")
                .with_kms_key_name("projects/p/locations/us/keyRings/r/cryptoKeys/def")
                .with_tenant_kms_keys(BTreeMap::from([(
                    "secret-tenant".to_string(),
                    "projects/cust/locations/us/keyRings/r/cryptoKeys/k1".to_string(),
                )]))
        );
        assert!(gcs_dbg.contains("tenant_kms_keys_count: 1"));
        assert!(!gcs_dbg.contains("secret-tenant") && !gcs_dbg.contains("projects/cust"));

        let az_dbg = format!(
            "{:?}",
            AzureBlobConfig::bearer("acct", "cnt", "tok")
                .with_encryption_scope("default-scope")
                .with_tenant_encryption_scopes(BTreeMap::from([(
                    "secret-tenant".to_string(),
                    "customer-secret-scope".to_string(),
                )]))
        );
        assert!(az_dbg.contains("tenant_encryption_scopes_count: 1"));
        assert!(!az_dbg.contains("secret-tenant") && !az_dbg.contains("customer-secret-scope"));

        // 4. Implicit aws:kms when NANO_OBJECT_STORE_KMS_KEY_ID is set without SSE env var.
        let mut s3_implicit = base_s3.to_vec();
        s3_implicit.push((
            "NANO_OBJECT_STORE_KMS_KEY_ID",
            "arn:aws:kms:us-east-1:111122223333:key/implicit",
        ));
        s3_implicit.push(("NANO_OBJECT_STORE_BUCKET_KEY_ENABLED", "false"));
        let cfg_imp = from_map(&s3_implicit).unwrap();
        assert_eq!(cfg_imp.sse_algorithm, Some(S3SseAlgorithm::AwsKms));
        assert_eq!(cfg_imp.bucket_key_enabled, Some(false));

        // 5. GCS CMEK via NANO_COLD_TIER_KMS_KEY_ID and NANO_COLD_TIER_GCS_KMS_KEY_NAME + tenant map.
        let gcs_cfg = from_map(&[
            ("NANO_COLD_TIER_PROVIDER", "gcs"),
            ("NANO_COLD_TIER_BUCKET", "gcp-spool"),
            ("NANO_COLD_TIER_BEARER_TOKEN", "ya29.test-token"),
            (
                "NANO_COLD_TIER_GCS_KMS_KEY_NAME",
                "projects/p/locations/us/keyRings/r/cryptoKeys/default",
            ),
            (
                "NANO_COLD_TIER_TENANT_KMS_KEYS",
                r#"{"acme":"projects/p/locations/us/keyRings/r/cryptoKeys/acme"}"#,
            ),
        ])
        .unwrap();
        assert_eq!(gcs_cfg.sse_algorithm, None);
        assert_eq!(
            gcs_cfg.kms_key_id.as_deref(),
            Some("projects/p/locations/us/keyRings/r/cryptoKeys/default")
        );
        assert_eq!(
            gcs_cfg.tenant_kms_keys.get("acme").map(String::as_str),
            Some("projects/p/locations/us/keyRings/r/cryptoKeys/acme")
        );

        let gcs_via_kms_id = from_map(&[
            ("NANO_COLD_TIER_PROVIDER", "gcs"),
            ("NANO_COLD_TIER_BUCKET", "gcp-spool"),
            ("NANO_COLD_TIER_BEARER_TOKEN", "ya29.test-token"),
            (
                "NANO_COLD_TIER_KMS_KEY_ID",
                "projects/p/locations/us/keyRings/r/cryptoKeys/shared",
            ),
        ])
        .unwrap();
        assert_eq!(
            gcs_via_kms_id.kms_key_id.as_deref(),
            Some("projects/p/locations/us/keyRings/r/cryptoKeys/shared")
        );

        // 6. Azure encryption scope (primary + alias) + per-tenant scope map.
        let az_key = base64_encode(b"0123456789abcdef0123456789abcdef");
        let az_cfg = from_map(&[
            ("NANO_COLD_TIER_PROVIDER", "azure"),
            ("NANO_COLD_TIER_ACCOUNT", "acmesa"),
            ("NANO_COLD_TIER_BUCKET", "spool"),
            ("AZURE_STORAGE_KEY", az_key.as_str()),
            ("NANO_COLD_TIER_AZURE_ENCRYPTION_SCOPE", "scope-default"),
            (
                "NANO_COLD_TIER_TENANT_KMS_KEYS",
                r#"{"tenant-a":"scope-tenant-a"}"#,
            ),
        ])
        .unwrap();
        assert_eq!(az_cfg.encryption_scope.as_deref(), Some("scope-default"));
        assert_eq!(
            az_cfg.tenant_kms_keys.get("tenant-a").map(String::as_str),
            Some("scope-tenant-a")
        );

        let az_alias = from_map(&[
            ("NANO_COLD_TIER_PROVIDER", "azure"),
            ("NANO_COLD_TIER_ACCOUNT", "acmesa"),
            ("NANO_COLD_TIER_BUCKET", "spool"),
            ("AZURE_STORAGE_KEY", az_key.as_str()),
            ("NANO_COLD_TIER_ENCRYPTION_SCOPE", "scope-alias"),
        ])
        .unwrap();
        assert_eq!(az_alias.encryption_scope.as_deref(), Some("scope-alias"));

        // 7. Fail-closed rejections!
        let reject_cases: Vec<(&str, Vec<(&str, &str)>)> = vec![
            ("unknown SSE algorithm", vec![("NANO_COLD_TIER_SSE", "AES128")]),
            ("unsupported DSSE", vec![("NANO_COLD_TIER_SSE", "aws:kms:dsse")]),
            ("SSE=none unknown", vec![("NANO_COLD_TIER_SSE", "none")]),
            (
                "AES256 + kms_key_id",
                vec![
                    ("NANO_COLD_TIER_SSE", "AES256"),
                    ("NANO_COLD_TIER_KMS_KEY_ID", "arn:aws:kms:us-east-1:1:key/k"),
                ],
            ),
            (
                "AES256 + bucket_key_enabled",
                vec![
                    ("NANO_COLD_TIER_SSE", "AES256"),
                    ("NANO_COLD_TIER_BUCKET_KEY_ENABLED", "true"),
                ],
            ),
            (
                "AES256 + tenant_kms_keys",
                vec![
                    ("NANO_COLD_TIER_SSE", "AES256"),
                    ("NANO_COLD_TIER_TENANT_KMS_KEYS", r#"{"t1":"arn:aws:kms:us-east-1:1:key/k"}"#),
                ],
            ),
            (
                "bucket_key_enabled without SSE",
                vec![("NANO_COLD_TIER_BUCKET_KEY_ENABLED", "true")],
            ),
            (
                "invalid bucket_key_enabled bool",
                vec![
                    ("NANO_COLD_TIER_SSE", "aws:kms"),
                    ("NANO_COLD_TIER_BUCKET_KEY_ENABLED", "maybe"),
                ],
            ),
            (
                "malformed tenant_kms_keys JSON",
                vec![("NANO_COLD_TIER_TENANT_KMS_KEYS", "{not-json")],
            ),
            (
                "tenant_kms_keys array instead of object",
                vec![("NANO_COLD_TIER_TENANT_KMS_KEYS", r#"["arn:1"]"#)],
            ),
            (
                "tenant_kms_keys non-string value",
                vec![("NANO_COLD_TIER_TENANT_KMS_KEYS", r#"{"t1":123}"#)],
            ),
            (
                "tenant_kms_keys empty tenant ID",
                vec![("NANO_COLD_TIER_TENANT_KMS_KEYS", r#"{"":"arn:1"}"#)],
            ),
            (
                "tenant_kms_keys slash in tenant ID",
                vec![("NANO_COLD_TIER_TENANT_KMS_KEYS", r#"{"a/b":"arn:1"}"#)],
            ),
            (
                "tenant_kms_keys empty value",
                vec![("NANO_COLD_TIER_TENANT_KMS_KEYS", r#"{"t1":"   "}"#)],
            ),
            (
                "CR/LF injection in kms_key_id",
                vec![(
                    "NANO_COLD_TIER_KMS_KEY_ID",
                    "arn:aws:kms:us-east-1:1:key/k\r\nX-Injected: evil",
                )],
            ),
            (
                "trailing LF injection in kms_key_id",
                vec![("NANO_COLD_TIER_KMS_KEY_ID", "arn:aws:kms:us-east-1:1:key/k\n")],
            ),
            (
                "NUL injection in kms_key_id",
                vec![("NANO_COLD_TIER_KMS_KEY_ID", "arn:aws:kms:us-east-1:1:key/k\0")],
            ),
            (
                "CR/LF injection in SSE algorithm",
                vec![("NANO_COLD_TIER_SSE", "AES256\r\n")],
            ),
            (
                "CR/LF injection in tenant_kms_keys value",
                vec![(
                    "NANO_COLD_TIER_TENANT_KMS_KEYS",
                    "{\"t1\":\"arn:aws:kms:us-east-1:1:key/k\\r\\nX-Evil: 1\"}",
                )],
            ),
            (
                "azure scope on S3 provider",
                vec![("NANO_COLD_TIER_AZURE_ENCRYPTION_SCOPE", "bad-on-s3")],
            ),
            (
                "GCS KMS key name on S3 provider",
                vec![(
                    "NANO_COLD_TIER_GCS_KMS_KEY_NAME",
                    "projects/p/locations/us/keyRings/r/cryptoKeys/k",
                )],
            ),
            (
                "GCS KMS key name alias on S3 provider",
                vec![(
                    "NANO_OBJECT_STORE_GCS_KMS_KEY_NAME",
                    "projects/p/locations/us/keyRings/r/cryptoKeys/k",
                )],
            ),
            (
                "GCS KMS key name header injection on S3 provider",
                vec![(
                    "NANO_COLD_TIER_GCS_KMS_KEY_NAME",
                    "projects/p/k\r\nX-Injected: 1",
                )],
            ),
            (
                "header injection in secondary alias even when primary is valid",
                vec![
                    (
                        "NANO_COLD_TIER_KMS_KEY_ID",
                        "arn:aws:kms:us-east-1:1:key/good",
                    ),
                    (
                        "NANO_OBJECT_STORE_KMS_KEY_ID",
                        "arn:aws:kms:us-east-1:1:key/bad\r\nX-Evil: 1",
                    ),
                ],
            ),
            (
                "tenant_kms_keys without default SSE-KMS on S3",
                vec![(
                    "NANO_COLD_TIER_TENANT_KMS_KEYS",
                    r#"{"tenant-a":"arn:aws:kms:us-east-1:1:key/ta"}"#,
                )],
            ),
            (
                "bucket_key_enabled + tenant_kms_keys without default SSE-KMS on S3",
                vec![
                    ("NANO_COLD_TIER_BUCKET_KEY_ENABLED", "true"),
                    (
                        "NANO_COLD_TIER_TENANT_KMS_KEYS",
                        r#"{"tenant-a":"arn:aws:kms:us-east-1:1:key/ta"}"#,
                    ),
                ],
            ),
            (
                "duplicate exact tenant ID in JSON",
                vec![
                    ("NANO_COLD_TIER_SSE", "aws:kms"),
                    (
                        "NANO_COLD_TIER_TENANT_KMS_KEYS",
                        r#"{"acme":"arn:aws:kms:us-east-1:1:key/1","acme":"arn:aws:kms:us-east-1:1:key/2"}"#,
                    ),
                ],
            ),
            (
                "duplicate trimmed tenant ID in JSON",
                vec![
                    ("NANO_COLD_TIER_SSE", "aws:kms"),
                    (
                        "NANO_COLD_TIER_TENANT_KMS_KEYS",
                        r#"{"acme":"arn:aws:kms:us-east-1:1:key/1"," acme ":"arn:aws:kms:us-east-1:1:key/2"}"#,
                    ),
                ],
            ),
            (
                "case-colliding tenant IDs in JSON",
                vec![
                    ("NANO_COLD_TIER_SSE", "aws:kms"),
                    (
                        "NANO_COLD_TIER_TENANT_KMS_KEYS",
                        r#"{"Acme":"arn:aws:kms:us-east-1:1:key/1","acme":"arn:aws:kms:us-east-1:1:key/2"}"#,
                    ),
                ],
            ),
            (
                "sanitization-colliding tenant IDs in JSON",
                vec![
                    ("NANO_COLD_TIER_SSE", "aws:kms"),
                    (
                        "NANO_COLD_TIER_TENANT_KMS_KEYS",
                        r#"{"acme.corp":"arn:aws:kms:us-east-1:1:key/1","acme-corp":"arn:aws:kms:us-east-1:1:key/2"}"#,
                    ),
                ],
            ),
        ];

        for (label, extra) in reject_cases {
            let mut merged = base_s3.to_vec();
            merged.extend(extra);
            assert!(
                from_map(&merged).is_err(),
                "expected fail-closed rejection for case: {label}"
            );
        }

        // Non-GCS providers (Azure, RustFS, R2, Local) MUST reject NANO_COLD_TIER_GCS_KMS_KEY_NAME!
        assert!(from_map(&[
            ("NANO_COLD_TIER_PROVIDER", "azure"),
            ("NANO_COLD_TIER_ACCOUNT", "acmesa"),
            ("NANO_COLD_TIER_BUCKET", "spool"),
            ("AZURE_STORAGE_KEY", az_key.as_str()),
            ("NANO_COLD_TIER_GCS_KMS_KEY_NAME", "projects/p/k"),
        ])
        .is_err());
        assert!(from_map(&[
            ("NANO_COLD_TIER_PROVIDER", "rustfs"),
            ("NANO_COLD_TIER_ENDPOINT", "http://127.0.0.1:9000"),
            ("NANO_COLD_TIER_BUCKET", "spool"),
            ("NANO_COLD_TIER_ACCESS_KEY_ID", "AK"),
            ("NANO_COLD_TIER_SECRET_ACCESS_KEY", "SK"),
            ("NANO_COLD_TIER_GCS_KMS_KEY_NAME", "projects/p/k"),
        ])
        .is_err());

        // Per-tenant maps MUST require a default key/scope on GCS and Azure!
        assert!(from_map(&[
            ("NANO_COLD_TIER_PROVIDER", "gcs"),
            ("NANO_COLD_TIER_BUCKET", "gcp-spool"),
            ("NANO_COLD_TIER_BEARER_TOKEN", "ya29.tok"),
            (
                "NANO_COLD_TIER_TENANT_KMS_KEYS",
                r#"{"acme":"projects/p/locations/us/keyRings/r/cryptoKeys/acme"}"#,
            ),
        ])
        .is_err());
        assert!(from_map(&[
            ("NANO_COLD_TIER_PROVIDER", "azure"),
            ("NANO_COLD_TIER_ACCOUNT", "acmesa"),
            ("NANO_COLD_TIER_BUCKET", "spool"),
            ("AZURE_STORAGE_KEY", az_key.as_str()),
            ("NANO_COLD_TIER_TENANT_KMS_KEYS", r#"{"acme":"scope-acme"}"#),
        ])
        .is_err());

        // GCS S3-interop HMAC + CMEK MUST fail closed (cannot mix AWS SigV4 x-amz-* and x-goog-*)!
        let gcs_hmac_err = from_map(&[
            ("NANO_COLD_TIER_PROVIDER", "gcs"),
            ("NANO_COLD_TIER_BUCKET", "gcp-spool"),
            ("NANO_COLD_TIER_ACCESS_KEY_ID", "GOOG1E_HMAC"),
            ("NANO_COLD_TIER_SECRET_ACCESS_KEY", "GCS_SECRET"),
            (
                "NANO_COLD_TIER_GCS_KMS_KEY_NAME",
                "projects/p/locations/us/keyRings/r/cryptoKeys/k",
            ),
        ])
        .unwrap_err();
        assert!(
            gcs_hmac_err.to_string().contains("native GCS auth"),
            "expected native GCS auth guidance, got: {gcs_hmac_err}"
        );
        assert!(from_map(&[
            ("NANO_COLD_TIER_PROVIDER", "gcs"),
            ("NANO_COLD_TIER_BUCKET", "gcp-spool"),
            ("NANO_COLD_TIER_ACCESS_KEY_ID", "GOOG1E_HMAC"),
            ("NANO_COLD_TIER_SECRET_ACCESS_KEY", "GCS_SECRET"),
            (
                "NANO_COLD_TIER_KMS_KEY_ID",
                "projects/p/locations/us/keyRings/r/cryptoKeys/k",
            ),
        ])
        .is_err());

        // CR/LF header-injection rejected on GCS & Azure configs too (both env & direct builders!).
        assert!(from_map(&[
            ("NANO_COLD_TIER_PROVIDER", "gcs"),
            ("NANO_COLD_TIER_BUCKET", "gcp-spool"),
            ("NANO_COLD_TIER_BEARER_TOKEN", "ya29.tok"),
            ("NANO_COLD_TIER_GCS_KMS_KEY_NAME", "projects/p/k\r\nX-Bad: 1"),
        ])
        .is_err());
        assert!(from_map(&[
            ("NANO_COLD_TIER_PROVIDER", "azure"),
            ("NANO_COLD_TIER_ACCOUNT", "acmesa"),
            ("NANO_COLD_TIER_BUCKET", "spool"),
            ("AZURE_STORAGE_KEY", az_key.as_str()),
            ("NANO_COLD_TIER_AZURE_ENCRYPTION_SCOPE", "scope\x07ctrl"),
        ])
        .is_err());

        // Direct programmatic builders MUST also fail closed at `::new()` time!
        assert!(S3CompatObjectStore::new(
            S3Config::for_rustfs("http://127.0.0.1:9000", "bkt", "AK", "SK")
                .with_kms_key_id("arn:aws:kms:us-east-1:1:key/k\r\nInjected: 1")
        )
        .is_err());
        assert!(S3CompatObjectStore::new(
            S3Config::for_rustfs("http://127.0.0.1:9000", "bkt", "AK", "SK")
                .with_sse_algorithm(S3SseAlgorithm::Aes256)
                .with_kms_key_id("arn:aws:kms:us-east-1:1:key/k")
        )
        .is_err());
        assert!(S3CompatObjectStore::new(
            S3Config::for_rustfs("http://127.0.0.1:9000", "bkt", "AK", "SK")
                .with_bucket_key_enabled(true)
        )
        .is_err());
        assert!(S3CompatObjectStore::new(
            S3Config::for_rustfs("http://127.0.0.1:9000", "bkt", "AK", "SK")
                .with_tenant_kms_keys(BTreeMap::from([(
                    "t1".to_string(),
                    "arn:aws:kms:us-east-1:1:key/t1".to_string(),
                )]))
        )
        .is_err());
        assert!(S3CompatObjectStore::new(
            S3Config::for_rustfs("http://127.0.0.1:9000", "bkt", "AK", "SK")
                .with_sse_algorithm(S3SseAlgorithm::AwsKms)
                .with_tenant_kms_keys(BTreeMap::from([
                    ("Acme".to_string(), "arn:aws:kms:us-east-1:1:key/1".to_string()),
                    ("acme".to_string(), "arn:aws:kms:us-east-1:1:key/2".to_string()),
                ]))
        )
        .is_err());
        assert!(S3CompatObjectStore::new(
            S3Config::for_gcs_hmac("gcp-bkt", "GOOG1E_AK", "GCS_SK")
                .with_kms_key_id("projects/p/locations/us/keyRings/r/cryptoKeys/k")
        )
        .is_err());
        let mut gcs_hmac_custom_ep = S3Config::for_gcs_hmac("gcp-bkt", "GOOG1E_AK", "GCS_SK")
            .with_kms_key_id("projects/p/locations/us/keyRings/r/cryptoKeys/k");
        gcs_hmac_custom_ep.endpoint = "http://127.0.0.1:9000".to_string();
        assert!(S3CompatObjectStore::new(gcs_hmac_custom_ep).is_err());
        assert!(S3CompatObjectStore::new(
            S3Config::new(
                "https://storage.googleapis.com",
                "gcp-bkt",
                "auto",
                "GOOG1E_AK",
                "GCS_SK"
            )
            .with_sse_algorithm(S3SseAlgorithm::Aes256)
        )
        .is_err());
        assert!(GcsObjectStore::new(
            GcsConfig::with_bearer("bkt", "tok").with_kms_key_name("projects/p/k\n")
        )
        .is_err());
        assert!(GcsObjectStore::new(
            GcsConfig::with_bearer("bkt", "tok").with_tenant_kms_keys(BTreeMap::from([(
                "t1".to_string(),
                "projects/p/locations/us/keyRings/r/cryptoKeys/t1".to_string(),
            )]))
        )
        .is_err());
        assert!(AzureBlobObjectStore::new(
            AzureBlobConfig::bearer("acct", "cnt", "tok").with_encryption_scope("bad\0scope")
        )
        .is_err());
        assert!(AzureBlobObjectStore::new(
            AzureBlobConfig::bearer("acct", "cnt", "tok").with_tenant_encryption_scopes(
                BTreeMap::from([("t1".to_string(), "scope-t1".to_string())])
            )
        )
        .is_err());
    }

    #[test]
    fn test_layer1_sse_tenant_extraction_across_spool_key_layouts() {
        // Real & multi-layout tenant object keys
        assert_eq!(
            extract_tenant_from_object_key(
                "cold/tenant=acme/class=4001/day=2026-11-18/seg_1.parquet"
            ),
            Some("acme")
        );
        assert_eq!(
            extract_tenant_from_object_key(
                "prod/cold/tenant=tenant-a/day=2026-11-18/class=1007/cold_seg_1.parquet"
            ),
            Some("tenant-a")
        );
        assert_eq!(
            extract_tenant_from_object_key("tenants/acme/segments/fp1_l1_0.seg"),
            Some("acme")
        );
        assert_eq!(
            extract_tenant_from_object_key("cluster/tenants/tenant-b/cold/seg.parquet"),
            Some("tenant-b")
        );
        assert_eq!(
            extract_tenant_from_object_key("tenants/acme/manifest.json"),
            Some("acme")
        );
        assert_eq!(
            extract_tenant_from_object_key("cold/acme/2026-11-18/seg.parquet"),
            Some("acme")
        );
        assert_eq!(
            extract_tenant_from_object_key("segments/tenant-c/seg_1.seg"),
            Some("tenant-c")
        );
        assert_eq!(
            extract_tenant_from_object_key("packfiles/tenant-d/w48.pk2"),
            Some("tenant-d")
        );

        // Shared / non-tenant keys MUST return None (fall back to default SSE/KMS).
        for shared in [
            "manifest.json",
            "segments/node=ingest-1/day=2025-10-09/seg_n1_c1007.seg",
            "segments/compacted/l2_stale_a.seg",
            "segments/l2/seg_l2.seg",
            "segments/prevalence/snapshot.bin",
            "segments/enrichment_feeds/ioc.json",
            "segments/otel/s1.ospan",
            "segments/manifest_v2/state.json",
            "compacted/day=2026-11-18/l2_1.seg",
            "prevalence/snapshot.bin",
            "enrichment_feeds/merged/ioc_1.json",
            "otel/spans/ingest-1/live.ospan",
            "cold/seg_1.parquet",
        ] {
            assert_eq!(
                extract_tenant_from_object_key(shared),
                None,
                "shared key {shared:?} must not falsely extract a tenant"
            );
        }

        // Cross-tenant safety & seam-confusion prevention:
        // 1. Explicit tenant in `norm` MUST NEVER bleed into a different tenant in `prefix`!
        let map = BTreeMap::from([
            ("alpha".to_string(), "arn:alpha".to_string()),
            ("prevalence".to_string(), "arn:bad-seam".to_string()),
            ("Acme-Corp".to_string(), "arn:acme-corp".to_string()),
            ("Org.Beta".to_string(), "arn:org-beta".to_string()),
        ]);
        assert_eq!(
            resolve_tenant_encryption_value("tenants/beta/seg.seg", "tenants/alpha", &map),
            None
        );
        // 2. Explicit `tenants/<id>` or `tenant=<id>` in `prefix` applies when `norm` has no tenant.
        assert_eq!(
            resolve_tenant_encryption_value("manifest.json", "tenants/alpha", &map),
            Some("arn:alpha")
        );
        assert_eq!(
            resolve_tenant_encryption_value("manifest.json", "prod/tenant=alpha", &map),
            Some("arn:alpha")
        );
        // 3. NEVER run section heuristic Rule 3 across `prefix` + `/` + `norm_key` seam!
        assert_eq!(
            resolve_tenant_encryption_value("prevalence/snapshot.bin", "cold", &map),
            None,
            "prefix='cold' + norm='prevalence/snapshot.bin' must NOT match Rule 3 across seam"
        );
        assert_eq!(
            resolve_tenant_encryption_value("alpha/seg.parquet", "cold", &map),
            None,
            "prefix='cold' + norm='alpha/seg.parquet' must NOT match Rule 3 across seam"
        );
        // 4. Case-insensitive and `sanitize_key_component`-aligned lookups (matching catalog.rs cold exports)!
        assert_eq!(
            resolve_tenant_encryption_value(
                "cold/tenant=acme-corp/class=4001/day=2026-11-18/seg.parquet",
                "prod",
                &map
            ),
            Some("arn:acme-corp")
        );
        assert_eq!(
            resolve_tenant_encryption_value(
                "cold/tenant=org-beta/class=4001/day=2026-11-18/seg.parquet",
                "prod",
                &map
            ),
            Some("arn:org-beta")
        );
        assert_eq!(
            resolve_tenant_encryption_value(
                "cold/tenant=Org.Beta/class=4001/day=2026-11-18/seg.parquet",
                "prod",
                &map
            ),
            Some("arn:org-beta")
        );
    }

    #[test]
    fn test_layer1_sse_s3_wire_sigv4_multipart_and_per_tenant_byok() {
        use axum::body::Bytes;
        use axum::extract::{Path as AxumPath, Query, State};
        use axum::http::{HeaderMap, Method, StatusCode, Uri};
        use axum::response::{IntoResponse, Response};
        use axum::routing::any;
        use axum::Router;
        use std::sync::atomic::AtomicUsize;

        #[derive(Clone, Debug)]
        struct RecordedS3Req {
            method: String,
            path: String,
            query: HashMap<String, String>,
            headers: BTreeMap<String, String>,
            signed_headers: String,
        }

        #[derive(Clone)]
        struct SseMockState {
            store: Arc<InMemoryObjectStore>,
            access_key: String,
            secret_key: String,
            region: String,
            uploads: Arc<Mutex<HashMap<String, (String, BTreeMap<usize, Vec<u8>>)>>>,
            next_upload_seq: Arc<AtomicUsize>,
            recorded: Arc<Mutex<Vec<RecordedS3Req>>>,
        }

        fn verify_and_record_sigv4(
            st: &SseMockState,
            method: &Method,
            uri: &Uri,
            params: &HashMap<String, String>,
            headers: &HeaderMap,
            body: &[u8],
        ) -> std::result::Result<(), String> {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| "missing Authorization header".to_string())?;
            let amz_date = headers
                .get("x-amz-date")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| "missing x-amz-date".to_string())?;
            let date_stamp = amz_date
                .get(..8)
                .ok_or_else(|| "malformed x-amz-date".to_string())?;
            let signed_headers_csv = auth
                .split("SignedHeaders=")
                .nth(1)
                .and_then(|s| s.split(',').next())
                .ok_or_else(|| format!("missing SignedHeaders in {auth}"))?;

            // Enforce strict lexicographical lowercase ordering of SignedHeaders on the wire!
            let signed_names: Vec<&str> = signed_headers_csv.split(';').collect();
            let mut sorted_names = signed_names.clone();
            sorted_names.sort();
            if signed_names != sorted_names
                || signed_names.iter().any(|n| *n != n.to_ascii_lowercase())
            {
                return Err(format!(
                    "SignedHeaders not in strict lowercase sorted order: {signed_headers_csv}"
                ));
            }

            // Recompute SigV4 signature from exact wire signed headers & payload SHA-256.
            let mut hdr_pairs: Vec<(String, String)> = Vec::new();
            for &name in &signed_names {
                let val = headers
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| format!("signed header {name:?} missing on wire"))?;
                hdr_pairs.push((name.to_string(), val.to_string()));
            }
            let hdr_refs: Vec<(&str, &str)> = hdr_pairs
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let qparams: Vec<(&str, &str)> = params
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let payload_hash = if body.is_empty() {
                EMPTY_SHA256_HEX.to_string()
            } else {
                hex_encode(&sha256(body))
            };
            let recomputed = sign_sigv4_request(
                method.as_str(),
                uri.path(),
                &qparams,
                &hdr_refs,
                &payload_hash,
                &st.region,
                "s3",
                &st.access_key,
                &st.secret_key,
                amz_date,
                date_stamp,
            );
            if auth != recomputed.authorization {
                return Err(format!(
                    "SigV4 mismatch: wire={auth} expected={}",
                    recomputed.authorization
                ));
            }

            let mut captured_headers = BTreeMap::new();
            for (k, v) in headers {
                if let Ok(vs) = v.to_str() {
                    captured_headers.insert(k.as_str().to_ascii_lowercase(), vs.to_string());
                }
            }
            st.recorded.lock().unwrap().push(RecordedS3Req {
                method: method.as_str().to_string(),
                path: uri.path().to_string(),
                query: params.clone(),
                headers: captured_headers,
                signed_headers: signed_headers_csv.to_string(),
            });
            Ok(())
        }

        async fn handle_s3_sse_object(
            State(st): State<SseMockState>,
            AxumPath((_bucket, key)): AxumPath<(String, String)>,
            method: Method,
            uri: Uri,
            Query(params): Query<HashMap<String, String>>,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            if let Err(msg) = verify_and_record_sigv4(&st, &method, &uri, &params, &headers, &body)
            {
                return (StatusCode::FORBIDDEN, msg).into_response();
            }

            // Multipart CreateMultipartUpload
            if method == Method::POST && params.contains_key("uploads") {
                let uid = format!("mp-{}", st.next_upload_seq.fetch_add(1, Ordering::SeqCst) + 1);
                st.uploads
                    .lock()
                    .unwrap()
                    .insert(uid.clone(), (key, BTreeMap::new()));
                let xml = format!(
                    "<InitiateMultipartUploadResult><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>"
                );
                return (StatusCode::OK, [("content-type", "application/xml")], xml).into_response();
            }
            // Multipart UploadPart
            if method == Method::PUT && params.contains_key("uploadId") {
                let uid = params.get("uploadId").cloned().unwrap_or_default();
                let pn: usize = params
                    .get("partNumber")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let etag = hex_encode(&sha256(&body));
                if let Some((_, parts)) = st.uploads.lock().unwrap().get_mut(&uid) {
                    parts.insert(pn, body.to_vec());
                }
                return (StatusCode::OK, [("etag", format!("\"{etag}\""))]).into_response();
            }
            // Multipart CompleteMultipartUpload
            if method == Method::POST && params.contains_key("uploadId") {
                let uid = params.get("uploadId").cloned().unwrap_or_default();
                let Some((obj_key, parts)) = st.uploads.lock().unwrap().remove(&uid) else {
                    return (StatusCode::NOT_FOUND, "unknown upload").into_response();
                };
                let mut combined = Vec::new();
                for (_, chunk) in parts {
                    combined.extend_from_slice(&chunk);
                }
                let meta = st.store.put(&obj_key, &combined).unwrap();
                let xml = format!(
                    "<CompleteMultipartUploadResult><ETag>\"{}\"</ETag></CompleteMultipartUploadResult>",
                    meta.etag
                );
                return (StatusCode::OK, [("content-type", "application/xml")], xml).into_response();
            }

            match method {
                Method::PUT => {
                    let expected = if headers.get("if-none-match").and_then(|v| v.to_str().ok())
                        == Some("*")
                    {
                        Some(None)
                    } else if let Some(im) = headers.get("if-match").and_then(|v| v.to_str().ok()) {
                        Some(Some(normalize_etag(im)))
                    } else {
                        None
                    };
                    let res = match expected {
                        Some(exp) => st.store.put_if_match(&key, &body, exp.as_deref()),
                        None => st.store.put(&key, &body),
                    };
                    match res {
                        Ok(meta) => (StatusCode::OK, [("etag", format!("\"{}\"", meta.etag))])
                            .into_response(),
                        Err(StorageError::CasConflict { .. }) => {
                            StatusCode::PRECONDITION_FAILED.into_response()
                        }
                        Err(e) => {
                            (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()
                        }
                    }
                }
                Method::HEAD => match st.store.head(&key) {
                    Ok(meta) => (
                        StatusCode::OK,
                        [
                            ("content-length", meta.size.to_string()),
                            ("etag", format!("\"{}\"", meta.etag)),
                        ],
                    )
                        .into_response(),
                    Err(_) => StatusCode::NOT_FOUND.into_response(),
                },
                Method::GET => match st.store.get_all(&key) {
                    Ok(b) => (StatusCode::OK, b).into_response(),
                    Err(_) => StatusCode::NOT_FOUND.into_response(),
                },
                _ => StatusCode::OK.into_response(),
            }
        }

        let state = SseMockState {
            store: Arc::new(InMemoryObjectStore::new()),
            access_key: "AKIA_SSE".to_string(),
            secret_key: "SECRET_SSE_KEY".to_string(),
            region: "us-east-1".to_string(),
            uploads: Arc::new(Mutex::new(HashMap::new())),
            next_upload_seq: Arc::new(AtomicUsize::new(0)),
            recorded: Arc::new(Mutex::new(Vec::new())),
        };
        let check = state.clone();

        let (addr, shutdown_tx) = run_s3_async(async move {
            let app = Router::new()
                .route("/{bucket}/{*key}", any(handle_s3_sse_object))
                .with_state(state);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = rx.await;
                    })
                    .await;
            });
            (addr, tx)
        });
        let endpoint = format!("http://{addr}");

        // Part A: SSE-S3 (`AES256`) via ColdTierConfig -> build_object_store.
        let aes_env: HashMap<&str, String> = HashMap::from([
            ("NANO_COLD_TIER_PROVIDER", "s3".to_string()),
            ("NANO_COLD_TIER_ENDPOINT", endpoint.clone()),
            ("NANO_COLD_TIER_BUCKET", "sse-bkt".to_string()),
            ("NANO_COLD_TIER_REGION", "us-east-1".to_string()),
            ("NANO_COLD_TIER_PATH_STYLE", "true".to_string()),
            ("NANO_COLD_TIER_ACCESS_KEY_ID", "AKIA_SSE".to_string()),
            (
                "NANO_COLD_TIER_SECRET_ACCESS_KEY",
                "SECRET_SSE_KEY".to_string(),
            ),
            ("NANO_COLD_TIER_SSE", "AES256".to_string()),
        ]);
        let aes_store = ColdTierConfig::from_lookup(|k| aes_env.get(k).cloned())
            .unwrap()
            .build_object_store()
            .unwrap()
            .unwrap();
        let m1 = aes_store.put("aes/obj1.seg", b"sse-s3-body").unwrap();
        let _m2 = aes_store
            .put_if_match("aes/obj1.seg", b"sse-s3-updated", Some(&m1.etag))
            .unwrap();
        assert_eq!(aes_store.get_all("aes/obj1.seg").unwrap(), b"sse-s3-updated");

        {
            let reqs = check.recorded.lock().unwrap();
            assert_eq!(reqs.len(), 3);
            // PUT
            assert_eq!(
                reqs[0]
                    .headers
                    .get("x-amz-server-side-encryption")
                    .map(String::as_str),
                Some("AES256")
            );
            assert!(!reqs[0]
                .headers
                .contains_key("x-amz-server-side-encryption-aws-kms-key-id"));
            assert!(!reqs[0]
                .headers
                .contains_key("x-amz-server-side-encryption-bucket-key-enabled"));
            assert_eq!(
                reqs[0].signed_headers,
                "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-server-side-encryption"
            );
            // put_if_match
            assert_eq!(
                reqs[1]
                    .headers
                    .get("x-amz-server-side-encryption")
                    .map(String::as_str),
                Some("AES256")
            );
            assert_eq!(
                reqs[1].signed_headers,
                "content-type;host;if-match;x-amz-content-sha256;x-amz-date;x-amz-server-side-encryption"
            );
            // GET must NOT send SSE headers
            assert!(!reqs[2]
                .headers
                .contains_key("x-amz-server-side-encryption"));
        }
        check.recorded.lock().unwrap().clear();

        // Part B: SSE-KMS + Bucket Key + Per-Tenant BYOK + Multipart Upload!
        let default_arn = "arn:aws:kms:us-east-1:111122223333:key/default-key";
        let tenant_a_arn = "arn:aws:kms:us-east-1:111122223333:key/tenant-a-byok";
        let tenant_b_arn = "arn:aws:kms:us-east-1:111122223333:key/tenant-b-byok";
        let tenant_map = BTreeMap::from([
            ("tenant-a".to_string(), tenant_a_arn.to_string()),
            ("tenant-b".to_string(), tenant_b_arn.to_string()),
        ]);
        let kms_store = S3CompatObjectStore::new(
            S3Config::new(&endpoint, "sse-bkt", "us-east-1", "AKIA_SSE", "SECRET_SSE_KEY")
                .with_prefix("prod")
                .with_path_style(true)
                .with_kms_key_id(default_arn)
                .with_bucket_key_enabled(true)
                .with_tenant_kms_keys(tenant_map)
                .with_multipart_threshold_bytes(512)
                .with_multipart_part_size_bytes(200),
        )
        .unwrap();

        // 1. Hive cold path for tenant-a -> tenant-a BYOK ARN
        kms_store
            .put(
                "cold/tenant=tenant-a/class=4001/day=2026-11-18/s1.parquet",
                b"tenant-a-cold",
            )
            .unwrap();
        // 2. tenants/<t>/... path for tenant-b -> tenant-b BYOK ARN
        kms_store
            .put("tenants/tenant-b/segments/s2.seg", b"tenant-b-seg")
            .unwrap();
        // 3. cold/<t>/... direct path for tenant-a -> tenant-a BYOK ARN
        kms_store
            .put("cold/tenant-a/direct.parquet", b"tenant-a-direct")
            .unwrap();
        // 4. Shared manifest.json -> falls back to default KMS ARN
        kms_store
            .put_if_match("manifest.json", b"{\"v\":1}", None)
            .unwrap();
        // 5. Unmapped tenant -> falls back to default KMS ARN
        kms_store
            .put(
                "cold/tenant=tenant-unmapped/class=1007/day=2026-11-18/s3.parquet",
                b"fallback-cold",
            )
            .unwrap();

        {
            let reqs = check.recorded.lock().unwrap();
            assert_eq!(reqs.len(), 5);
            let expected_put_signed = "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-server-side-encryption;x-amz-server-side-encryption-aws-kms-key-id;x-amz-server-side-encryption-bucket-key-enabled";
            for (idx, expected_arn) in [
                (0, tenant_a_arn),
                (1, tenant_b_arn),
                (2, tenant_a_arn),
                (4, default_arn),
            ] {
                assert_eq!(
                    reqs[idx]
                        .headers
                        .get("x-amz-server-side-encryption")
                        .map(String::as_str),
                    Some("aws:kms")
                );
                assert_eq!(
                    reqs[idx]
                        .headers
                        .get("x-amz-server-side-encryption-aws-kms-key-id")
                        .map(String::as_str),
                    Some(expected_arn),
                    "request {idx} ({}) used wrong KMS key",
                    reqs[idx].path
                );
                assert_eq!(
                    reqs[idx]
                        .headers
                        .get("x-amz-server-side-encryption-bucket-key-enabled")
                        .map(String::as_str),
                    Some("true")
                );
                assert_eq!(reqs[idx].signed_headers, expected_put_signed);
            }
            // Request 3 is conditional put_if_match on shared manifest.json
            assert_eq!(
                reqs[3]
                    .headers
                    .get("x-amz-server-side-encryption-aws-kms-key-id")
                    .map(String::as_str),
                Some(default_arn)
            );
            assert_eq!(
                reqs[3].signed_headers,
                "content-type;host;if-none-match;x-amz-content-sha256;x-amz-date;x-amz-server-side-encryption;x-amz-server-side-encryption-aws-kms-key-id;x-amz-server-side-encryption-bucket-key-enabled"
            );
        }
        check.recorded.lock().unwrap().clear();

        // 6. Multipart Upload (> 512B -> 4 parts of 200+200+200+50 = 650B)
        // SSE headers MUST appear ONLY on CreateMultipartUpload, NEVER on UploadPart or CompleteMultipartUpload!
        let big_payload: Vec<u8> = (0..650).map(|i| (i % 251) as u8).collect();
        let mp_meta = kms_store
            .put(
                "cold/tenant=tenant-a/class=4001/day=2026-11-18/big.parquet",
                &big_payload,
            )
            .unwrap();
        assert_eq!(mp_meta.size, 650);
        assert_eq!(
            kms_store
                .get_all("cold/tenant=tenant-a/class=4001/day=2026-11-18/big.parquet")
                .unwrap(),
            big_payload
        );

        {
            let reqs = check.recorded.lock().unwrap();
            // 1 CreateMultipartUpload + 4 UploadPart + 1 CompleteMultipartUpload + 1 GET = 7 requests
            assert_eq!(reqs.len(), 7);
            // CreateMultipartUpload (POST ?uploads=)
            assert_eq!(reqs[0].method, "POST");
            assert!(reqs[0].query.contains_key("uploads"));
            assert_eq!(
                reqs[0]
                    .headers
                    .get("x-amz-server-side-encryption")
                    .map(String::as_str),
                Some("aws:kms")
            );
            assert_eq!(
                reqs[0]
                    .headers
                    .get("x-amz-server-side-encryption-aws-kms-key-id")
                    .map(String::as_str),
                Some(tenant_a_arn)
            );
            assert_eq!(
                reqs[0]
                    .headers
                    .get("x-amz-server-side-encryption-bucket-key-enabled")
                    .map(String::as_str),
                Some("true")
            );
            assert_eq!(
                reqs[0].signed_headers,
                "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-server-side-encryption;x-amz-server-side-encryption-aws-kms-key-id;x-amz-server-side-encryption-bucket-key-enabled"
            );

            // UploadPart 1..=4 (PUT ?partNumber=N&uploadId=...) MUST NOT have SSE headers!
            for part_req in &reqs[1..=4] {
                assert_eq!(part_req.method, "PUT");
                assert!(part_req.query.contains_key("partNumber"));
                assert!(
                    !part_req
                        .headers
                        .keys()
                        .any(|k| k.starts_with("x-amz-server-side-encryption")),
                    "UploadPart must NOT send x-amz-server-side-encryption* headers: {:?}",
                    part_req.headers
                );
            }

            // CompleteMultipartUpload (POST ?uploadId=...) MUST NOT have SSE headers!
            assert_eq!(reqs[5].method, "POST");
            assert!(reqs[5].query.contains_key("uploadId"));
            assert!(
                !reqs[5]
                    .headers
                    .keys()
                    .any(|k| k.starts_with("x-amz-server-side-encryption")),
                "CompleteMultipartUpload must NOT send x-amz-server-side-encryption* headers: {:?}",
                reqs[5].headers
            );
        }

        let _ = shutdown_tx.send(());
    }

    #[test]
    fn test_layer1_sse_gcs_and_azure_wire_headers_and_shared_key_signing() {
        use axum::body::Bytes;
        use axum::extract::{Path as AxumPath, Query, State};
        use axum::http::{HeaderMap, Method, StatusCode, Uri};
        use axum::response::{IntoResponse, Response};
        use axum::routing::any;
        use axum::Router;

        let shared_key_bytes = b"abcdef0123456789abcdef0123456789".to_vec();
        let shared_key_b64 = base64_encode(&shared_key_bytes);

        // Unit check: `sign_azure_shared_key` sorts `x-ms-encryption-scope` in CanonicalizedHeaders!
        let (_auth, sts) = sign_azure_shared_key(
            "PUT",
            "acmesa",
            &shared_key_bytes,
            "/spool/cold/tenant=acme/seg.parquet",
            &[],
            Some(12),
            "application/octet-stream",
            "",
            "",
            &[
                ("x-ms-version", AZURE_STORAGE_API_VERSION),
                ("x-ms-encryption-scope", "tenant-acme-scope"),
                ("x-ms-date", "Thu, 03 Dec 2026 12:00:00 GMT"),
                ("x-ms-blob-type", "BlockBlob"),
            ],
        );
        let expected_canon_headers = concat!(
            "x-ms-blob-type:BlockBlob\n",
            "x-ms-date:Thu, 03 Dec 2026 12:00:00 GMT\n",
            "x-ms-encryption-scope:tenant-acme-scope\n",
            "x-ms-version:2023-11-03\n"
        );
        assert!(
            sts.contains(expected_canon_headers),
            "Azure SharedKey CanonicalizedHeaders missing sorted x-ms-encryption-scope:\n{sts}"
        );

        #[derive(Clone, Debug)]
        struct CapturedReq {
            method: String,
            path: String,
            headers: BTreeMap<String, String>,
        }

        #[derive(Clone)]
        struct MultiCloudSseState {
            gcs_store: Arc<InMemoryObjectStore>,
            gcs_gens: Arc<Mutex<HashMap<String, u64>>>,
            az_store: Arc<InMemoryObjectStore>,
            az_account: String,
            az_key: Vec<u8>,
            gcs_reqs: Arc<Mutex<Vec<CapturedReq>>>,
            az_reqs: Arc<Mutex<Vec<CapturedReq>>>,
        }

        async fn handle_gcs(
            State(st): State<MultiCloudSseState>,
            AxumPath((_bucket, key)): AxumPath<(String, String)>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            let mut hmap = BTreeMap::new();
            for (k, v) in &headers {
                if let Ok(vs) = v.to_str() {
                    hmap.insert(k.as_str().to_ascii_lowercase(), vs.to_string());
                }
            }
            st.gcs_reqs.lock().unwrap().push(CapturedReq {
                method: method.as_str().to_string(),
                path: uri.path().to_string(),
                headers: hmap,
            });
            match method {
                Method::PUT => {
                    let mut gens = st.gcs_gens.lock().unwrap();
                    let cur = gens.get(&key).copied().unwrap_or(0);
                    if let Some(cond) = headers
                        .get("x-goog-if-generation-match")
                        .and_then(|v| v.to_str().ok())
                    {
                        if cond.parse::<u64>().ok() != Some(cur) {
                            return StatusCode::PRECONDITION_FAILED.into_response();
                        }
                    }
                    let next = cur + 1;
                    gens.insert(key.clone(), next);
                    let meta = st.gcs_store.put(&key, &body).unwrap();
                    (
                        StatusCode::OK,
                        [
                            ("etag", format!("\"{}\"", meta.etag)),
                            ("x-goog-generation", next.to_string()),
                        ],
                    )
                        .into_response()
                }
                Method::GET => match st.gcs_store.get_all(&key) {
                    Ok(b) => (StatusCode::OK, b).into_response(),
                    Err(_) => StatusCode::NOT_FOUND.into_response(),
                },
                _ => StatusCode::OK.into_response(),
            }
        }

        async fn handle_az(
            State(st): State<MultiCloudSseState>,
            AxumPath((_container, key)): AxumPath<(String, String)>,
            method: Method,
            uri: Uri,
            Query(params): Query<HashMap<String, String>>,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            // Cryptographically verify Azure SharedKey signature over ALL wire x-ms-* headers!
            let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
                return (StatusCode::FORBIDDEN, "missing authorization").into_response();
            };
            let mut xms: Vec<(&str, &str)> = Vec::new();
            for (k, v) in &headers {
                if k.as_str().starts_with("x-ms-") {
                    if let Ok(val) = v.to_str() {
                        xms.push((k.as_str(), val));
                    }
                }
            }
            let qparams: Vec<(&str, &str)> = params
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let clen = if method == Method::PUT {
                Some(body.len() as u64)
            } else {
                None
            };
            let ct = headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let im = headers
                .get("if-match")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let inm = headers
                .get("if-none-match")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let (expected_auth, _) = sign_azure_shared_key(
                method.as_str(),
                &st.az_account,
                &st.az_key,
                uri.path(),
                &qparams,
                clen,
                ct,
                im,
                inm,
                &xms,
            );
            if auth != expected_auth {
                return (
                    StatusCode::FORBIDDEN,
                    format!("SharedKey mismatch: wire={auth} expected={expected_auth}"),
                )
                    .into_response();
            }

            let mut hmap = BTreeMap::new();
            for (k, v) in &headers {
                if let Ok(vs) = v.to_str() {
                    hmap.insert(k.as_str().to_ascii_lowercase(), vs.to_string());
                }
            }
            st.az_reqs.lock().unwrap().push(CapturedReq {
                method: method.as_str().to_string(),
                path: uri.path().to_string(),
                headers: hmap,
            });

            match method {
                Method::PUT => {
                    let expected = if inm == "*" {
                        Some(None)
                    } else if !im.is_empty() {
                        Some(Some(normalize_etag(im)))
                    } else {
                        None
                    };
                    let res = match expected {
                        Some(exp) => st.az_store.put_if_match(&key, &body, exp.as_deref()),
                        None => st.az_store.put(&key, &body),
                    };
                    match res {
                        Ok(meta) => (StatusCode::CREATED, [("etag", format!("\"{}\"", meta.etag))])
                            .into_response(),
                        Err(StorageError::CasConflict { .. }) => {
                            StatusCode::PRECONDITION_FAILED.into_response()
                        }
                        Err(e) => {
                            (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()
                        }
                    }
                }
                Method::GET => match st.az_store.get_all(&key) {
                    Ok(b) => (StatusCode::OK, b).into_response(),
                    Err(_) => StatusCode::NOT_FOUND.into_response(),
                },
                _ => StatusCode::OK.into_response(),
            }
        }

        let state = MultiCloudSseState {
            gcs_store: Arc::new(InMemoryObjectStore::new()),
            gcs_gens: Arc::new(Mutex::new(HashMap::new())),
            az_store: Arc::new(InMemoryObjectStore::new()),
            az_account: "acmesa".to_string(),
            az_key: shared_key_bytes.clone(),
            gcs_reqs: Arc::new(Mutex::new(Vec::new())),
            az_reqs: Arc::new(Mutex::new(Vec::new())),
        };
        let check = state.clone();

        let (addr, shutdown_tx) = run_s3_async(async move {
            let app = Router::new()
                .route("/gcs/{bucket}/{*key}", any(handle_gcs))
                .route("/az/{container}/{*key}", any(handle_az))
                .with_state(state);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = rx.await;
                    })
                    .await;
            });
            (addr, tx)
        });

        // 1. GCS native CMEK on `put()` and `put_if_match()` (per-tenant + default fallback).
        let gcs_default_key = "projects/acme/locations/us/keyRings/nano/cryptoKeys/default";
        let gcs_tenant_key = "projects/acme/locations/us/keyRings/nano/cryptoKeys/tenant-a";
        let gcs_env: HashMap<&str, String> = HashMap::from([
            ("NANO_COLD_TIER_PROVIDER", "gcs".to_string()),
            ("NANO_COLD_TIER_ENDPOINT", format!("http://{addr}/gcs")),
            ("NANO_COLD_TIER_BUCKET", "gcs-bkt".to_string()),
            ("NANO_COLD_TIER_BEARER_TOKEN", "ya29.gcs-tok".to_string()),
            ("NANO_COLD_TIER_GCS_KMS_KEY_NAME", gcs_default_key.to_string()),
            (
                "NANO_COLD_TIER_TENANT_KMS_KEYS",
                format!(r#"{{"tenant-a":"{gcs_tenant_key}"}}"#),
            ),
        ]);
        let gcs_store = ColdTierConfig::from_lookup(|k| gcs_env.get(k).cloned())
            .unwrap()
            .build_object_store()
            .unwrap()
            .unwrap();
        let g1 = gcs_store
            .put("cold/tenant=tenant-a/seg.parquet", b"gcs-tenant-a")
            .unwrap();
        let _g2 = gcs_store
            .put_if_match("cold/tenant=tenant-a/seg.parquet", b"gcs-tenant-a-v2", Some(&g1.etag))
            .unwrap();
        let _g3 = gcs_store
            .put_if_match("manifest.json", b"{\"g\":1}", None)
            .unwrap();
        assert_eq!(
            gcs_store.get_all("cold/tenant=tenant-a/seg.parquet").unwrap(),
            b"gcs-tenant-a-v2"
        );

        {
            let reqs = check.gcs_reqs.lock().unwrap();
            assert_eq!(reqs.len(), 4);
            assert_eq!(reqs[0].method, "PUT");
            assert!(
                reqs[0]
                    .path
                    .ends_with("/gcs-bkt/cold/tenant%3Dtenant-a/seg.parquet"),
                "unexpected GCS path: {}",
                reqs[0].path
            );
            assert_eq!(
                reqs[0]
                    .headers
                    .get("x-goog-encryption-kms-key-name")
                    .map(String::as_str),
                Some(gcs_tenant_key)
            );
            assert_eq!(reqs[1].method, "PUT");
            assert!(
                reqs[1]
                    .path
                    .ends_with("/gcs-bkt/cold/tenant%3Dtenant-a/seg.parquet"),
                "unexpected GCS path: {}",
                reqs[1].path
            );
            assert_eq!(
                reqs[1]
                    .headers
                    .get("x-goog-encryption-kms-key-name")
                    .map(String::as_str),
                Some(gcs_tenant_key)
            );
            assert_eq!(
                reqs[1]
                    .headers
                    .get("x-goog-if-generation-match")
                    .map(String::as_str),
                Some("1")
            );
            assert_eq!(reqs[2].method, "PUT");
            assert!(reqs[2].path.ends_with("/gcs-bkt/manifest.json"));
            assert_eq!(
                reqs[2]
                    .headers
                    .get("x-goog-encryption-kms-key-name")
                    .map(String::as_str),
                Some(gcs_default_key)
            );
            assert_eq!(reqs[3].method, "GET");
            assert!(!reqs[3].headers.contains_key("x-goog-encryption-kms-key-name"));
        }
        check.gcs_reqs.lock().unwrap().clear();

        // 1b. GCS S3-interop HMAC + CMEK MUST fail closed (storage.googleapis.com rejects mixing
        // AWS SigV4 `x-amz-*` headers with `x-goog-encryption-kms-key-name`).
        let gcs_hmac_env: HashMap<&str, String> = HashMap::from([
            ("NANO_COLD_TIER_PROVIDER", "gcs".to_string()),
            ("NANO_COLD_TIER_ENDPOINT", format!("http://{addr}/gcs")),
            ("NANO_COLD_TIER_BUCKET", "gcs-bkt".to_string()),
            ("NANO_COLD_TIER_ACCESS_KEY_ID", "GOOG1E_TEST".to_string()),
            ("NANO_COLD_TIER_SECRET_ACCESS_KEY", "GCS_HMAC_SECRET".to_string()),
            ("NANO_COLD_TIER_GCS_KMS_KEY_NAME", gcs_default_key.to_string()),
        ]);
        let gcs_hmac_err = ColdTierConfig::from_lookup(|k| gcs_hmac_env.get(k).cloned())
            .expect_err("GCS S3-interop HMAC + CMEK must fail closed");
        assert!(
            gcs_hmac_err.to_string().contains("native GCS auth"),
            "unexpected GCS HMAC CMEK error: {gcs_hmac_err}"
        );
        assert!(
            check.gcs_reqs.lock().unwrap().is_empty(),
            "fail-closed GCS HMAC CMEK rejection must emit 0 HTTP requests"
        );

        // 2. Azure Blob encryption scope on `put()` and `put_if_match()` + SharedKey verification!
        let az_env: HashMap<&str, String> = HashMap::from([
            ("NANO_COLD_TIER_PROVIDER", "azure".to_string()),
            ("NANO_COLD_TIER_ENDPOINT", format!("http://{addr}/az")),
            ("NANO_COLD_TIER_ACCOUNT", "acmesa".to_string()),
            ("NANO_COLD_TIER_BUCKET", "spool".to_string()),
            ("AZURE_STORAGE_KEY", shared_key_b64),
            ("NANO_COLD_TIER_AZURE_ENCRYPTION_SCOPE", "scope-default".to_string()),
            (
                "NANO_COLD_TIER_TENANT_KMS_KEYS",
                r#"{"tenant-a":"scope-tenant-a"}"#.to_string(),
            ),
        ]);
        let az_store = ColdTierConfig::from_lookup(|k| az_env.get(k).cloned())
            .unwrap()
            .build_object_store()
            .unwrap()
            .unwrap();
        let a1 = az_store
            .put("tenants/tenant-a/seg.seg", b"azure-tenant-a")
            .unwrap();
        let _a2 = az_store
            .put_if_match("tenants/tenant-a/seg.seg", b"azure-tenant-a-v2", Some(&a1.etag))
            .unwrap();
        let _a3 = az_store
            .put_if_match("manifest.json", b"{\"az\":1}", None)
            .unwrap();
        assert_eq!(
            az_store.get_all("tenants/tenant-a/seg.seg").unwrap(),
            b"azure-tenant-a-v2"
        );

        {
            let reqs = check.az_reqs.lock().unwrap();
            assert_eq!(reqs.len(), 4);
            assert_eq!(reqs[0].method, "PUT");
            assert!(reqs[0].path.ends_with("/spool/tenants/tenant-a/seg.seg"));
            assert_eq!(
                reqs[0]
                    .headers
                    .get("x-ms-encryption-scope")
                    .map(String::as_str),
                Some("scope-tenant-a")
            );
            assert_eq!(reqs[1].method, "PUT");
            assert!(reqs[1].path.ends_with("/spool/tenants/tenant-a/seg.seg"));
            assert_eq!(
                reqs[1]
                    .headers
                    .get("x-ms-encryption-scope")
                    .map(String::as_str),
                Some("scope-tenant-a")
            );
            assert_eq!(reqs[2].method, "PUT");
            assert!(reqs[2].path.ends_with("/spool/manifest.json"));
            assert_eq!(
                reqs[2]
                    .headers
                    .get("x-ms-encryption-scope")
                    .map(String::as_str),
                Some("scope-default")
            );
            assert_eq!(reqs[3].method, "GET");
            assert!(!reqs[3].headers.contains_key("x-ms-encryption-scope"));
        }

        let _ = shutdown_tx.send(());
    }

    #[test]
    fn multicloud_workload_identity_irsa_pod_identity_imds_and_aks_wi_roundtrip() {
        use axum::{
            body::Bytes,
            extract::{Path as AxPath, State},
            http::{HeaderMap, Method, StatusCode},
            response::IntoResponse,
            routing::{any, get, post, put},
            Router,
        };

        #[derive(Clone)]
        struct IdState {
            s3_store: Arc<InMemoryObjectStore>,
            az_store: Arc<InMemoryObjectStore>,
            sts_calls: Arc<AtomicU64>,
            pod_id_calls: Arc<AtomicU64>,
            imds_calls: Arc<AtomicU64>,
            entra_calls: Arc<AtomicU64>,
            last_sts_body: Arc<Mutex<String>>,
            last_entra_body: Arc<Mutex<String>>,
            last_s3_sec_tok: Arc<Mutex<Option<String>>>,
            last_az_auth: Arc<Mutex<Option<String>>>,
            fail_s3_once: Arc<AtomicBool>,
            fail_az_once: Arc<AtomicBool>,
        }

        async fn handle_sts(State(st): State<IdState>, body: Bytes) -> impl IntoResponse {
            let n = st.sts_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let txt = String::from_utf8_lossy(&body).to_string();
            *st.last_sts_body.lock().unwrap() = txt;
            let exp = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
            let xml = format!(
                "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>\
                 <AccessKeyId>ASIAIRSA{n}</AccessKeyId>\
                 <SecretAccessKey>secret-irsa-{n}</SecretAccessKey>\
                 <SessionToken>tok-irsa-{n}</SessionToken>\
                 <Expiration>{exp}</Expiration>\
                 </Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"
            );
            (StatusCode::OK, [("content-type", "text/xml")], xml)
        }

        async fn handle_pod_id(
            State(st): State<IdState>,
            headers: HeaderMap,
        ) -> impl IntoResponse {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if auth != "pod-id-bearer-v1" && auth != "pod-id-bearer-v2" {
                return (StatusCode::FORBIDDEN, "bad pod id auth".to_string()).into_response();
            }
            let n = st.pod_id_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let exp = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
            let json = serde_json::json!({
                "AccessKeyId": format!("ASIAPODID{n}"),
                "SecretAccessKey": format!("secret-podid-{n}"),
                "Token": format!("tok-podid-{n}"),
                "Expiration": exp
            });
            (StatusCode::OK, json.to_string()).into_response()
        }

        async fn handle_imds_token(headers: HeaderMap) -> impl IntoResponse {
            if headers.get("x-aws-ec2-metadata-token-ttl-seconds").is_none() {
                return (StatusCode::BAD_REQUEST, "").into_response();
            }
            (StatusCode::OK, "imds-v2-session-tok").into_response()
        }

        async fn handle_imds_roles(headers: HeaderMap) -> impl IntoResponse {
            if headers
                .get("x-aws-ec2-metadata-token")
                .and_then(|v| v.to_str().ok())
                != Some("imds-v2-session-tok")
            {
                return (StatusCode::UNAUTHORIZED, "").into_response();
            }
            (StatusCode::OK, "nano-ec2-role\n").into_response()
        }

        async fn handle_imds_creds(
            State(st): State<IdState>,
            AxPath(role): AxPath<String>,
            headers: HeaderMap,
        ) -> impl IntoResponse {
            if role != "nano-ec2-role"
                || headers
                    .get("x-aws-ec2-metadata-token")
                    .and_then(|v| v.to_str().ok())
                    != Some("imds-v2-session-tok")
            {
                return (StatusCode::UNAUTHORIZED, "").into_response();
            }
            let n = st.imds_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let exp = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
            let json = serde_json::json!({
                "AccessKeyId": format!("ASIAIMDS{n}"),
                "SecretAccessKey": format!("secret-imds-{n}"),
                "Token": format!("tok-imds-{n}"),
                "Expiration": exp
            });
            (StatusCode::OK, json.to_string()).into_response()
        }

        async fn handle_entra_token(
            State(st): State<IdState>,
            AxPath(tenant_id): AxPath<String>,
            body: Bytes,
        ) -> impl IntoResponse {
            if tenant_id != "11111111-2222-3333-4444-555555555555" {
                return (StatusCode::NOT_FOUND, "unknown tenant").into_response();
            }
            let n = st.entra_calls.fetch_add(1, Ordering::SeqCst) + 1;
            *st.last_entra_body.lock().unwrap() = String::from_utf8_lossy(&body).to_string();
            let json = serde_json::json!({
                "token_type": "Bearer",
                "expires_in": 3600,
                "access_token": format!("entra-access-token-v{n}")
            });
            (StatusCode::OK, json.to_string()).into_response()
        }

        async fn handle_s3(
            State(st): State<IdState>,
            method: Method,
            AxPath((_bucket, key)): AxPath<(String, String)>,
            headers: HeaderMap,
            body: Bytes,
        ) -> impl IntoResponse {
            let sec_tok = headers
                .get("x-amz-security-token")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            *st.last_s3_sec_tok.lock().unwrap() = sec_tok.clone();
            if st.fail_s3_once.swap(false, Ordering::SeqCst) {
                if method == Method::HEAD {
                    return StatusCode::FORBIDDEN.into_response();
                }
                return (
                    StatusCode::FORBIDDEN,
                    "<Error><Code>ExpiredToken</Code><Message>expired</Message></Error>",
                )
                    .into_response();
            }
            match method {
                Method::PUT => {
                    let meta = st.s3_store.put(&key, &body).unwrap();
                    (StatusCode::OK, [("etag", format!("\"{}\"", meta.etag))]).into_response()
                }
                Method::GET => match st.s3_store.get_all(&key) {
                    Ok(b) => (StatusCode::OK, b).into_response(),
                    Err(_) => StatusCode::NOT_FOUND.into_response(),
                },
                Method::HEAD => match st.s3_store.head(&key) {
                    Ok(m) => (
                        StatusCode::OK,
                        [
                            ("content-length", m.size.to_string()),
                            ("etag", format!("\"{}\"", m.etag)),
                        ],
                    )
                        .into_response(),
                    Err(_) => StatusCode::NOT_FOUND.into_response(),
                },
                _ => StatusCode::OK.into_response(),
            }
        }

        async fn handle_az(
            State(st): State<IdState>,
            method: Method,
            AxPath((_container, key)): AxPath<(String, String)>,
            headers: HeaderMap,
            body: Bytes,
        ) -> impl IntoResponse {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            *st.last_az_auth.lock().unwrap() = auth;
            if st.fail_az_once.swap(false, Ordering::SeqCst) {
                return (StatusCode::UNAUTHORIZED, "token expired").into_response();
            }
            match method {
                Method::PUT => {
                    let meta = st.az_store.put(&key, &body).unwrap();
                    (StatusCode::CREATED, [("etag", format!("\"{}\"", meta.etag))]).into_response()
                }
                Method::GET => match st.az_store.get_all(&key) {
                    Ok(b) => (StatusCode::OK, b).into_response(),
                    Err(_) => StatusCode::NOT_FOUND.into_response(),
                },
                _ => StatusCode::OK.into_response(),
            }
        }

        let state = IdState {
            s3_store: Arc::new(InMemoryObjectStore::new()),
            az_store: Arc::new(InMemoryObjectStore::new()),
            sts_calls: Arc::new(AtomicU64::new(0)),
            pod_id_calls: Arc::new(AtomicU64::new(0)),
            imds_calls: Arc::new(AtomicU64::new(0)),
            entra_calls: Arc::new(AtomicU64::new(0)),
            last_sts_body: Arc::new(Mutex::new(String::new())),
            last_entra_body: Arc::new(Mutex::new(String::new())),
            last_s3_sec_tok: Arc::new(Mutex::new(None)),
            last_az_auth: Arc::new(Mutex::new(None)),
            fail_s3_once: Arc::new(AtomicBool::new(false)),
            fail_az_once: Arc::new(AtomicBool::new(false)),
        };
        let check = state.clone();

        let (addr, shutdown_tx) = run_s3_async(async move {
            let app = Router::new()
                .route("/sts", post(handle_sts))
                .route("/pod-id", get(handle_pod_id))
                .route("/latest/api/token", put(handle_imds_token))
                .route("/latest/meta-data/iam/security-credentials/", get(handle_imds_roles))
                .route(
                    "/latest/meta-data/iam/security-credentials/{role}",
                    get(handle_imds_creds),
                )
                .route("/{tenant_id}/oauth2/v2.0/token", post(handle_entra_token))
                .route("/s3/{bucket}/{*key}", any(handle_s3))
                .route("/az/{container}/{*key}", any(handle_az))
                .with_state(state);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = rx.await;
                    })
                    .await;
            });
            (addr, tx)
        });

        let tmp = tempfile::tempdir().unwrap();
        let irsa_jwt_file = tmp.path().join("aws-jwt");
        fs::write(&irsa_jwt_file, "eyJhbGciOiJSUzI1NiJ9.irsa-v1.sig\n").unwrap();
        let pod_id_tok_file = tmp.path().join("pod-id-tok");
        fs::write(&pod_id_tok_file, "pod-id-bearer-v1").unwrap();
        let az_jwt_file = tmp.path().join("azure-jwt");
        fs::write(&az_jwt_file, "eyJhbGciOiJSUzI1NiJ9.azure-v1.sig\n").unwrap();

        // 1. EKS IRSA (including AWS_REGION fallback + ExpiredToken single-retry token rotation)
        let irsa_env: HashMap<&str, String> = HashMap::from([
            ("NANO_COLD_TIER_PROVIDER", "s3".to_string()),
            ("NANO_COLD_TIER_ENDPOINT", format!("http://{addr}/s3")),
            ("NANO_COLD_TIER_BUCKET", "eks-bkt".to_string()),
            ("NANO_COLD_TIER_PATH_STYLE", "true".to_string()),
            ("NANO_COLD_TIER_USE_MANAGED_IDENTITY", "true".to_string()),
            ("NANO_COLD_TIER_TOKEN_URL", format!("http://{addr}/sts")),
            ("AWS_REGION", "us-west-2".to_string()),
            (
                "AWS_ROLE_ARN",
                "arn:aws:iam::123456789012:role/nano-spool-irsa".to_string(),
            ),
            (
                "AWS_WEB_IDENTITY_TOKEN_FILE",
                irsa_jwt_file.to_string_lossy().into_owned(),
            ),
        ]);
        let irsa_cfg = ColdTierConfig::from_lookup(|k| irsa_env.get(k).cloned()).unwrap();
        assert_eq!(irsa_cfg.region, "us-west-2");
        let irsa_store = irsa_cfg.build_object_store().unwrap().unwrap();
        irsa_store.put("irsa/seg.seg", b"irsa-payload").unwrap();
        assert_eq!(check.sts_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            check.last_s3_sec_tok.lock().unwrap().as_deref(),
            Some("tok-irsa-1")
        );
        assert!(check.last_sts_body.lock().unwrap().contains("irsa-v1"));

        // Rotate projected SA JWT and force a single 403 ExpiredToken to prove seamless refresh.
        fs::write(&irsa_jwt_file, "eyJhbGciOiJSUzI1NiJ9.irsa-v2.sig").unwrap();
        check.fail_s3_once.store(true, Ordering::SeqCst);
        assert_eq!(irsa_store.get_all("irsa/seg.seg").unwrap(), b"irsa-payload");
        assert_eq!(check.sts_calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            check.last_s3_sec_tok.lock().unwrap().as_deref(),
            Some("tok-irsa-2")
        );
        assert!(check.last_sts_body.lock().unwrap().contains("irsa-v2"));

        // 2. EKS Pod Identity (`AWS_CONTAINER_CREDENTIALS_FULL_URI` + auth token file)
        let pod_id_env: HashMap<&str, String> = HashMap::from([
            ("NANO_COLD_TIER_PROVIDER", "s3".to_string()),
            ("NANO_COLD_TIER_ENDPOINT", format!("http://{addr}/s3")),
            ("NANO_COLD_TIER_BUCKET", "eks-bkt".to_string()),
            ("NANO_COLD_TIER_REGION", "us-east-1".to_string()),
            ("NANO_COLD_TIER_PATH_STYLE", "true".to_string()),
            (
                "AWS_CONTAINER_CREDENTIALS_FULL_URI",
                format!("http://{addr}/pod-id"),
            ),
            (
                "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
                pod_id_tok_file.to_string_lossy().into_owned(),
            ),
        ]);
        let pod_id_store = ColdTierConfig::from_lookup(|k| pod_id_env.get(k).cloned())
            .unwrap()
            .build_object_store()
            .unwrap()
            .unwrap();
        pod_id_store.put("podid/seg.seg", b"podid-payload").unwrap();
        assert_eq!(pod_id_store.get_all("podid/seg.seg").unwrap(), b"podid-payload");
        assert_eq!(check.pod_id_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            check.last_s3_sec_tok.lock().unwrap().as_deref(),
            Some("tok-podid-1")
        );

        // 3. EC2 IMDSv2 fallback
        let imds_env: HashMap<&str, String> = HashMap::from([
            ("NANO_COLD_TIER_PROVIDER", "s3".to_string()),
            ("NANO_COLD_TIER_ENDPOINT", format!("http://{addr}/s3")),
            ("NANO_COLD_TIER_BUCKET", "eks-bkt".to_string()),
            ("NANO_COLD_TIER_REGION", "us-east-1".to_string()),
            ("NANO_COLD_TIER_PATH_STYLE", "true".to_string()),
            ("NANO_COLD_TIER_USE_MANAGED_IDENTITY", "true".to_string()),
            ("NANO_COLD_TIER_TOKEN_URL", format!("http://{addr}")),
        ]);
        let imds_store = ColdTierConfig::from_lookup(|k| imds_env.get(k).cloned())
            .unwrap()
            .build_object_store()
            .unwrap()
            .unwrap();
        imds_store.put("imds/seg.seg", b"imds-payload").unwrap();
        assert_eq!(imds_store.get_all("imds/seg.seg").unwrap(), b"imds-payload");
        assert_eq!(check.imds_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            check.last_s3_sec_tok.lock().unwrap().as_deref(),
            Some("tok-imds-1")
        );

        // 4. Azure AKS Workload Identity (OIDC JWT exchange + 401 single-retry rotation)
        let az_wi_env: HashMap<&str, String> = HashMap::from([
            ("NANO_COLD_TIER_PROVIDER", "azure".to_string()),
            ("NANO_COLD_TIER_ENDPOINT", format!("http://{addr}/az")),
            ("NANO_COLD_TIER_ACCOUNT", "aksacct".to_string()),
            ("NANO_COLD_TIER_BUCKET", "spool".to_string()),
            ("NANO_COLD_TIER_USE_MANAGED_IDENTITY", "true".to_string()),
            (
                "AZURE_TENANT_ID",
                "11111111-2222-3333-4444-555555555555".to_string(),
            ),
            (
                "AZURE_CLIENT_ID",
                "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string(),
            ),
            (
                "AZURE_FEDERATED_TOKEN_FILE",
                az_jwt_file.to_string_lossy().into_owned(),
            ),
            ("AZURE_AUTHORITY_HOST", format!("http://{addr}")),
        ]);
        let az_wi_store = ColdTierConfig::from_lookup(|k| az_wi_env.get(k).cloned())
            .unwrap()
            .build_object_store()
            .unwrap()
            .unwrap();
        az_wi_store.put("aks/seg.seg", b"aks-payload").unwrap();
        assert_eq!(check.entra_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            check.last_az_auth.lock().unwrap().as_deref(),
            Some("Bearer entra-access-token-v1")
        );
        assert!(check.last_entra_body.lock().unwrap().contains("azure-v1"));

        // Rotate federated JWT and force a single 401 Unauthorized to prove seamless refresh.
        fs::write(&az_jwt_file, "eyJhbGciOiJSUzI1NiJ9.azure-v2.sig").unwrap();
        check.fail_az_once.store(true, Ordering::SeqCst);
        assert_eq!(az_wi_store.get_all("aks/seg.seg").unwrap(), b"aks-payload");
        assert_eq!(check.entra_calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            check.last_az_auth.lock().unwrap().as_deref(),
            Some("Bearer entra-access-token-v2")
        );
        assert!(check.last_entra_body.lock().unwrap().contains("azure-v2"));

        // 5. Security fail-closed guards (SSRF, tenant traversal, Debug redaction)
        let bad_pod_id: HashMap<&str, String> = HashMap::from([
            ("NANO_COLD_TIER_PROVIDER", "s3".to_string()),
            ("NANO_COLD_TIER_BUCKET", "bkt".to_string()),
            (
                "AWS_CONTAINER_CREDENTIALS_FULL_URI",
                "http://evil.example.com/creds".to_string(),
            ),
        ]);
        assert!(ColdTierConfig::from_lookup(|k| bad_pod_id.get(k).cloned()).is_err());

        let bad_az_tenant: HashMap<&str, String> = HashMap::from([
            ("NANO_COLD_TIER_PROVIDER", "azure".to_string()),
            ("NANO_COLD_TIER_ACCOUNT", "aksacct".to_string()),
            ("NANO_COLD_TIER_BUCKET", "spool".to_string()),
            ("AZURE_TENANT_ID", "../evil".to_string()),
            ("AZURE_CLIENT_ID", "cid".to_string()),
            (
                "AZURE_FEDERATED_TOKEN_FILE",
                az_jwt_file.to_string_lossy().into_owned(),
            ),
        ]);
        assert!(ColdTierConfig::from_lookup(|k| bad_az_tenant.get(k).cloned()).is_err());

        let bad_az_auth: HashMap<&str, String> = HashMap::from([
            ("NANO_COLD_TIER_PROVIDER", "azure".to_string()),
            ("NANO_COLD_TIER_ACCOUNT", "aksacct".to_string()),
            ("NANO_COLD_TIER_BUCKET", "spool".to_string()),
            ("AZURE_TENANT_ID", "tenant-ok".to_string()),
            ("AZURE_CLIENT_ID", "cid".to_string()),
            (
                "AZURE_FEDERATED_TOKEN_FILE",
                az_jwt_file.to_string_lossy().into_owned(),
            ),
            (
                "AZURE_AUTHORITY_HOST",
                "http://login.microsoftonline.com".to_string(),
            ),
        ]);
        assert!(ColdTierConfig::from_lookup(|k| bad_az_auth.get(k).cloned()).is_err());

        let redaction_env: HashMap<&str, String> = HashMap::from([
            ("NANO_COLD_TIER_PROVIDER", "s3".to_string()),
            ("NANO_COLD_TIER_BUCKET", "bkt".to_string()),
            (
                "AWS_CONTAINER_CREDENTIALS_FULL_URI",
                "http://169.254.170.23/v2/credentials/secret-capability-uuid-12345".to_string(),
            ),
            (
                "AWS_CONTAINER_AUTHORIZATION_TOKEN",
                "super-secret-pod-id-token".to_string(),
            ),
        ]);
        let redaction_cfg = ColdTierConfig::from_lookup(|k| redaction_env.get(k).cloned()).unwrap();
        let dbg_str = format!("{redaction_cfg:?}");
        assert!(!dbg_str.contains("super-secret-pod-id-token"));
        assert!(!dbg_str.contains("secret-capability-uuid-12345"));
        let redaction_provider = redaction_cfg.resolve_s3_credentials_provider().unwrap();
        let provider_dbg = format!("{redaction_provider:?}");
        assert!(!provider_dbg.contains("secret-capability-uuid-12345"));
        assert!(!provider_dbg.contains("super-secret-pod-id-token"));

        // 6. Carbon P0-1 / P1-1 / P1-3 / P2-1 / P2-4 / P2-5 regression proofs:
        // (a) S3 HEAD 403 empty-body refresh (must refresh credentials once and succeed)
        check.fail_s3_once.store(true, Ordering::SeqCst);
        let head_meta = irsa_store.head("irsa/seg.seg").unwrap();
        assert_eq!(head_meta.size, b"irsa-payload".len() as u64);
        assert_eq!(check.sts_calls.load(Ordering::SeqCst), 3);

        // (b) Userinfo `@` SSRF bypasses rejected across ALL 4 credential URL validators
        for bad_pod_uri in [
            "http://169.254.170.23:80@evil.com/creds",
            "http://[::1]@evil.com/creds",
            "http://localhost/creds",
            "https://user:pass@sts.example.com/creds",
            "http://169.254.170.23/creds#frag",
        ] {
            let env: HashMap<&str, String> = HashMap::from([
                ("NANO_COLD_TIER_PROVIDER", "s3".to_string()),
                ("NANO_COLD_TIER_BUCKET", "bkt".to_string()),
                ("AWS_CONTAINER_CREDENTIALS_FULL_URI", bad_pod_uri.to_string()),
            ]);
            assert!(
                ColdTierConfig::from_lookup(|k| env.get(k).cloned()).is_err(),
                "must reject AWS_CONTAINER_CREDENTIALS_FULL_URI={bad_pod_uri}"
            );
        }

        for bad_sts in [
            "http://127.0.0.1:80@evil.com/sts",
            "http://[::1]@evil.com/sts",
            "http://localhost:8080/sts",
        ] {
            let env: HashMap<&str, String> = HashMap::from([
                ("NANO_COLD_TIER_PROVIDER", "s3".to_string()),
                ("NANO_COLD_TIER_BUCKET", "bkt".to_string()),
                ("NANO_COLD_TIER_TOKEN_URL", bad_sts.to_string()),
                ("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/r".to_string()),
                (
                    "AWS_WEB_IDENTITY_TOKEN_FILE",
                    irsa_jwt_file.to_string_lossy().into_owned(),
                ),
            ]);
            assert!(
                ColdTierConfig::from_lookup(|k| env.get(k).cloned()).is_err(),
                "must reject STS URL={bad_sts}"
            );
        }

        for bad_imds in [
            "http://169.254.169.254:80@evil.com",
            "http://169.254.169.254?x=1",
            "http://169.254.169.254/evil",
        ] {
            let env: HashMap<&str, String> = HashMap::from([
                ("NANO_COLD_TIER_PROVIDER", "s3".to_string()),
                ("NANO_COLD_TIER_BUCKET", "bkt".to_string()),
                ("NANO_COLD_TIER_USE_MANAGED_IDENTITY", "true".to_string()),
                ("NANO_COLD_TIER_TOKEN_URL", bad_imds.to_string()),
            ]);
            assert!(
                ColdTierConfig::from_lookup(|k| env.get(k).cloned()).is_err(),
                "must reject IMDS base URL={bad_imds}"
            );
        }

        for bad_auth_host in [
            "http://127.0.0.1:80@evil.com",
            "http://[::1]@evil.com",
            "https://login.microsoftonline.com?foo=1",
            "https://login.microsoftonline.com#frag",
            "https://login.microsoftonline.com/evil",
        ] {
            let env: HashMap<&str, String> = HashMap::from([
                ("NANO_COLD_TIER_PROVIDER", "azure".to_string()),
                ("NANO_COLD_TIER_ACCOUNT", "aksacct".to_string()),
                ("NANO_COLD_TIER_BUCKET", "spool".to_string()),
                ("AZURE_TENANT_ID", "tenant-ok".to_string()),
                ("AZURE_CLIENT_ID", "cid".to_string()),
                (
                    "AZURE_FEDERATED_TOKEN_FILE",
                    az_jwt_file.to_string_lossy().into_owned(),
                ),
                ("AZURE_AUTHORITY_HOST", bad_auth_host.to_string()),
            ]);
            assert!(
                ColdTierConfig::from_lookup(|k| env.get(k).cloned()).is_err(),
                "must reject AZURE_AUTHORITY_HOST={bad_auth_host}"
            );
        }

        // (c) Single-dot tenant ID rejected
        let dot_tenant: HashMap<&str, String> = HashMap::from([
            ("NANO_COLD_TIER_PROVIDER", "azure".to_string()),
            ("NANO_COLD_TIER_ACCOUNT", "aksacct".to_string()),
            ("NANO_COLD_TIER_BUCKET", "spool".to_string()),
            ("AZURE_TENANT_ID", ".".to_string()),
            ("AZURE_CLIENT_ID", "cid".to_string()),
            (
                "AZURE_FEDERATED_TOKEN_FILE",
                az_jwt_file.to_string_lossy().into_owned(),
            ),
        ]);
        assert!(ColdTierConfig::from_lookup(|k| dot_tenant.get(k).cloned()).is_err());

        // (d) Inline AWS_CONTAINER_AUTHORIZATION_TOKEN CRLF rejected
        let crlf_tok: HashMap<&str, String> = HashMap::from([
            ("NANO_COLD_TIER_PROVIDER", "s3".to_string()),
            ("NANO_COLD_TIER_BUCKET", "bkt".to_string()),
            (
                "AWS_CONTAINER_CREDENTIALS_FULL_URI",
                "http://169.254.170.23/v1/credentials".to_string(),
            ),
            (
                "AWS_CONTAINER_AUTHORIZATION_TOKEN",
                "tok\r\nX-Injected: evil".to_string(),
            ),
        ]);
        assert!(ColdTierConfig::from_lookup(|k| crlf_tok.get(k).cloned()).is_err());

        // (e) Huge OAuth expires_in clamps safely without Instant overflow panic
        let (_, clamped_ttl) = parse_oauth_token_response(
            "Test",
            br#"{"access_token":"t","expires_in":18446744073709551615}"#,
        )
        .unwrap();
        assert_eq!(clamped_ttl, Duration::from_secs(21_600));

        // (f) AWS China partition uses amazonaws.com.cn for default S3 endpoint
        let cn_env: HashMap<&str, String> = HashMap::from([
            ("NANO_COLD_TIER_PROVIDER", "s3".to_string()),
            ("NANO_COLD_TIER_BUCKET", "cn-bkt".to_string()),
            ("NANO_COLD_TIER_REGION", "cn-north-1".to_string()),
            ("NANO_COLD_TIER_USE_MANAGED_IDENTITY", "true".to_string()),
        ]);
        let cn_cfg = ColdTierConfig::from_lookup(|k| cn_env.get(k).cloned()).unwrap();
        assert_eq!(
            cn_cfg.effective_endpoint().as_deref(),
            Some("https://s3.cn-north-1.amazonaws.com.cn")
        );

        let _ = shutdown_tx.send(());
    }

    #[test]
    fn ws3_p0_4_cached_object_source_read_range_survives_nvme_cache_write_failure() {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let payload: Vec<u8> = (0..4096u32).map(|i| ((i * 13) % 251) as u8).collect();
        let meta = store.put("segments/ws3_cache_fail.seg", &payload).unwrap();

        let parent = tempfile::tempdir().unwrap();
        let cache_root = parent.path().join("nvme_cache");
        let cache = Arc::new(NvmeRangeCache::open(&cache_root, 1024 * 1024).unwrap());

        // Replace cache_root directory with a regular file so every subsequent `put_range`
        // (mkdir / atomic tmp write) fails with ENOTDIR/EEXIST — even when running as root!
        std::fs::remove_dir_all(&cache_root).unwrap();
        std::fs::write(&cache_root, b"blocker-file").unwrap();

        let src = CachedObjectSource::from_meta(Arc::clone(&store), Some(cache), meta);
        let got = src
            .read_range(128, 512)
            .expect("CachedObjectSource::read_range must still return healthy S3 bytes when put_range fails");
        assert_eq!(got, payload[128..640]);
    }

    #[test]
    fn ws3_p1_4_object_store_circuit_breaker_trips_ignores_404_and_recovers_half_open() {
        let cb = ObjectStoreCircuitBreaker::new(3, Duration::from_millis(60));
        // Normal requests succeed; non-outage conditions (like 404) do not call record_outage_failure.
        assert!(cb.allow_request("S3").is_ok());
        cb.record_outage_failure();
        cb.record_outage_failure();
        assert!(cb.allow_request("S3").is_ok(), "below threshold (2/3) must stay closed");

        // 3rd consecutive failure opens the circuit!
        cb.record_outage_failure();
        let err = cb
            .allow_request("S3")
            .expect_err("circuit must open after reaching failure threshold");
        assert!(
            err.to_string().contains("circuit breaker open"),
            "unexpected error: {err}"
        );

        // Wait for cooldown -> exactly ONE half-open probe is admitted; concurrent caller fast-fails!
        std::thread::sleep(Duration::from_millis(75));
        assert!(
            cb.allow_request("S3").is_ok(),
            "first request after cooldown must enter half-open probe"
        );
        assert!(
            cb.allow_request("S3").is_err(),
            "second concurrent request while half-open probe is in flight must fast-fail"
        );

        // Probe failure re-opens circuit; after another cooldown, probe success closes it!
        cb.record_outage_failure();
        assert!(cb.allow_request("S3").is_err());
        std::thread::sleep(Duration::from_millis(75));
        assert!(cb.allow_request("S3").is_ok());
        cb.record_success();
        assert!(cb.allow_request("S3").is_ok(), "circuit must be closed after successful probe");
        assert!(cb.allow_request("S3").is_ok());
    }

    #[test]
    fn cf2_download_to_path_streaming_and_sha256_local_memory_and_http() {
        use axum::extract::{Path as AxPath, State};
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        use axum::routing::get;
        use axum::Router;

        // >200 KiB deterministic payload (>3x the 64 KiB streaming chunk size).
        let payload: Vec<u8> = (0..(210 * 1024usize))
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF) as u8)
            .collect();
        let expected_sha = hex_encode(&sha256(&payload));

        let tmp = tempfile::tempdir().unwrap();

        // 1. InMemoryObjectStore::download_to_path
        let mem = InMemoryObjectStore::new();
        mem.put("blobs/stream.seg", &payload).unwrap();
        let dest_mem = tmp.path().join("mem_out.seg");
        let (n_mem, sha_mem) = mem.download_to_path("blobs/stream.seg", &dest_mem).unwrap();
        assert_eq!(n_mem, payload.len() as u64);
        assert_eq!(sha_mem, expected_sha);
        assert_eq!(fs::read(&dest_mem).unwrap(), payload);

        // 2. LocalFsObjectStore::download_to_path
        let fs_root = tempfile::tempdir().unwrap();
        let local = LocalFsObjectStore::new(fs_root.path()).unwrap();
        local.put("blobs/stream.seg", &payload).unwrap();
        let dest_fs = tmp.path().join("fs_out.seg");
        let (n_fs, sha_fs) = local.download_to_path("blobs/stream.seg", &dest_fs).unwrap();
        assert_eq!(n_fs, payload.len() as u64);
        assert_eq!(sha_fs, expected_sha);
        assert_eq!(fs::read(&dest_fs).unwrap(), payload);

        // 3. S3CompatObjectStore::download_to_path over real HTTP streaming response
        let http_store = Arc::new(InMemoryObjectStore::new());
        http_store.put("lake/blobs/stream.seg", &payload).unwrap();
        let handler_store = Arc::clone(&http_store);
        async fn serve_get(
            State(st): State<Arc<InMemoryObjectStore>>,
            AxPath((_bucket, key)): AxPath<(String, String)>,
        ) -> axum::response::Response {
            match st.get_all(&key) {
                Ok(bytes) => (StatusCode::OK, bytes).into_response(),
                Err(_) => StatusCode::NOT_FOUND.into_response(),
            }
        }
        let (addr, shutdown_tx) = run_s3_async(async move {
            let app = Router::new()
                .route("/{bucket}/{*key}", get(serve_get))
                .with_state(handler_store);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = rx.await;
                    })
                    .await;
            });
            (addr, tx)
        });

        let s3 = S3CompatObjectStore::new(
            S3Config::new(
                format!("http://{addr}"),
                "test-bucket",
                "us-east-1",
                "AKIA_STREAM",
                "SECRET_STREAM",
            )
            .with_prefix("lake")
            .with_path_style(true),
        )
        .unwrap();
        let dest_s3 = tmp.path().join("s3_out.seg");
        let (n_s3, sha_s3) = s3.download_to_path("blobs/stream.seg", &dest_s3).unwrap();
        assert_eq!(n_s3, payload.len() as u64);
        assert_eq!(sha_s3, expected_sha);
        assert_eq!(fs::read(&dest_s3).unwrap(), payload);
        let _ = shutdown_tx.send(());
    }

    #[test]
    fn cf2_nvme_cache_index_eviction_ram_order_cleanup_and_cgroup_scaling() {
        // 1. Unified `nano-budget` RAM range cache & index RAM scaling (6% RAM 32M..8G; 2% RAM 16M..2G).
        assert_eq!(
            auto_ram_range_cache_bytes_for_mem(512 * 1024 * 1024),
            32 * 1024 * 1024
        );
        assert_eq!(
            auto_ram_range_cache_bytes_for_mem(4 * 1024 * 1024 * 1024),
            (4u64 * 1024 * 1024 * 1024 * 6) / 100
        );
        assert_eq!(
            auto_ram_range_cache_bytes_for_mem(16 * 1024 * 1024 * 1024),
            (16u64 * 1024 * 1024 * 1024 * 6) / 100
        );
        assert_eq!(
            auto_ram_range_cache_bytes_for_mem(256 * 1024 * 1024 * 1024),
            8 * 1024 * 1024 * 1024
        );
        assert_eq!(
            auto_max_index_ram_bytes_for_mem(512 * 1024 * 1024),
            16 * 1024 * 1024
        );
        assert_eq!(
            auto_max_index_ram_bytes_for_mem(256 * 1024 * 1024 * 1024),
            2 * 1024 * 1024 * 1024
        );

        // 2. NvmeCacheIndex max_entries cap evicts LRU entries cleanly even with large disk budget.
        let dir1 = tempfile::tempdir().unwrap();
        let cache = NvmeRangeCache::open_with_index_limits(
            dir1.path(),
            100 * 1024 * 1024,
            5,                // max_entries = 5
            10 * 1024 * 1024, // generous index RAM cap
        )
        .unwrap();
        let chunk = vec![0x5Au8; 512];
        for i in 0..12u64 {
            cache
                .put_range(&format!("seg_{i:02}.seg"), "etag1", 0, &chunk)
                .unwrap();
        }
        let m = cache.metrics();
        assert!(
            m.entry_count <= 5,
            "entry_count {} exceeded max_entries=5",
            m.entry_count
        );
        assert!(m.evictions >= 7, "expected >=7 evictions, got {}", m.evictions);
        // Oldest entries evicted; newest entry hits!
        assert!(cache.get_range("seg_00.seg", "etag1", 0, 512).unwrap().is_none());
        assert_eq!(
            cache.get_range("seg_11.seg", "etag1", 0, 512).unwrap().unwrap(),
            chunk
        );

        // 3. NvmeCacheIndex max_index_ram_bytes eviction bound + interned key release.
        let dir2 = tempfile::tempdir().unwrap();
        let ram_capped = NvmeRangeCache::open_with_index_limits(
            dir2.path(),
            100 * 1024 * 1024,
            10_000,
            2_048, // tight 2 KiB index RAM cap!
        )
        .unwrap();
        let long_prefix = "segments/tenant=acme/class=4001/day=2026-12-06/".repeat(4);
        for i in 0..40u64 {
            ram_capped
                .put_range(&format!("{long_prefix}seg_{i:03}.seg"), "etag-x", 0, &chunk)
                .unwrap();
        }
        assert!(
            ram_capped.estimated_index_ram_bytes() <= 2_048,
            "index RAM {} exceeded 2048B cap",
            ram_capped.estimated_index_ram_bytes()
        );
        assert!(ram_capped.metrics().entry_count < 40);

        // 4. RamRangeShard.order stays strictly bounded with zero stale queue growth across overwrites/evictions.
        let dir3 = tempfile::tempdir().unwrap();
        let ram_cache = NvmeRangeCache::open(dir3.path(), 64 * 1024 * 1024).unwrap();
        assert!(ram_cache.ram_cache_max_bytes() > 0);
        let blk = vec![0x33u8; 512];
        for i in 0..64u64 {
            ram_cache
                .put_range("hot.seg", "e1", i * 512, &blk)
                .unwrap();
            // Overwrite same range to verify deduplication in RamRangeShard.order.
            ram_cache
                .put_range("hot.seg", "e1", i * 512, &blk)
                .unwrap();
        }
        let total_order_len: usize = ram_cache
            .ram_shards
            .iter()
            .map(|s| s.lock().unwrap().order.len())
            .sum();
        let total_entries_len: usize = ram_cache
            .ram_shards
            .iter()
            .map(|s| s.lock().unwrap().entries.len())
            .sum();
        assert!(
            total_order_len <= total_entries_len.saturating_mul(2).max(16),
            "RamRangeShard.order leaked stale entries: order={total_order_len} entries={total_entries_len}"
        );
    }

    #[test]
    fn rc9_rustfs_auto_creates_bucket_on_404_nosuchbucket_and_retries_put() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let spawn_mock_s3 = |expected_reqs: usize| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let bucket_exists = Arc::new(AtomicBool::new(false));
            let create_calls = Arc::new(AtomicUsize::new(0));
            let put_calls = Arc::new(AtomicUsize::new(0));
            let b_flag = Arc::clone(&bucket_exists);
            let c_cnt = Arc::clone(&create_calls);
            let p_cnt = Arc::clone(&put_calls);

            let handle = std::thread::spawn(move || {
                for _ in 0..expected_reqs {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut buf = [0u8; 8192];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("PUT /nanostore-test ") {
                        c_cnt.fetch_add(1, Ordering::SeqCst);
                        b_flag.store(true, Ordering::SeqCst);
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    } else if first_line.starts_with("POST /nanostore-test/")
                        && first_line.contains("uploads=")
                    {
                        p_cnt.fetch_add(1, Ordering::SeqCst);
                        if b_flag.load(Ordering::SeqCst) {
                            let xml = r#"<InitiateMultipartUploadResult><UploadId>up-1</UploadId></InitiateMultipartUploadResult>"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                xml.len(),
                                xml
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        } else {
                            let body = r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>"#;
                            let resp = format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        }
                    } else if first_line.starts_with("POST /nanostore-test/")
                        && first_line.contains("uploadId=up-1")
                    {
                        let xml = r#"<CompleteMultipartUploadResult><ETag>"mp-etag"</ETag></CompleteMultipartUploadResult>"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            xml.len(),
                            xml
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    } else if first_line.starts_with("PUT /nanostore-test/") {
                        p_cnt.fetch_add(1, Ordering::SeqCst);
                        if first_line.contains("NoSuchBucket-key") {
                            let body = r#"<Error><Code>NoSuchKey</Code><Key>NoSuchBucket-key</Key></Error>"#;
                            let resp = format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        } else if b_flag.load(Ordering::SeqCst) {
                            let _ = stream.write_all(
                                b"HTTP/1.1 200 OK\r\nETag: \"abc123\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        } else {
                            let body = r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>"#;
                            let resp = format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        }
                    } else {
                        let _ = stream.write_all(
                            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                    let _ = stream.flush();
                }
            });
            (addr, bucket_exists, create_calls, put_calls, handle)
        };

        // 1. Default (`auto_create_bucket = false`, e.g. AWS S3 / R2): 404 NoSuchBucket fails
        //    loudly and NEVER issues `PUT /<bucket>`.
        let (addr1, _, creates1, puts1, h1) = spawn_mock_s3(1);
        let s3_store = S3CompatObjectStore::new(
            S3Config::new(format!("http://{addr1}"), "nanostore-test", "us-east-1", "ak", "sk")
                .with_path_style(true)
                .with_retry_config(1, Duration::from_millis(1)),
        )
        .unwrap();
        let err = s3_store.put("segments/a.seg", b"hello").unwrap_err();
        assert!(err.to_string().contains("NoSuchBucket"), "got: {err}");
        assert_eq!(creates1.load(Ordering::SeqCst), 0);
        assert_eq!(puts1.load(Ordering::SeqCst), 1);
        h1.join().unwrap();

        // 2. RustFS (`auto_create_bucket = true`): `put` retries after `ensure_bucket`, and
        //    `NoSuchKey` XML whose `<Key>` contains `"NoSuchBucket"` does NOT spuriously trigger
        //    `ensure_bucket`.
        let (addr2, exists2, creates2, puts2, h2) = spawn_mock_s3(4);
        let rfs_store = S3CompatObjectStore::new(
            S3Config::new(format!("http://{addr2}"), "nanostore-test", "us-east-1", "ak", "sk")
                .with_path_style(true)
                .with_auto_create_bucket(true)
                .with_retry_config(1, Duration::from_millis(1)),
        )
        .unwrap();
        let key_err = rfs_store.put("NoSuchBucket-key", b"x").unwrap_err();
        assert!(key_err.to_string().contains("NoSuchKey"), "got: {key_err}");
        assert_eq!(creates2.load(Ordering::SeqCst), 0);
        let meta = rfs_store.put("segments/a.seg", b"hello").unwrap();
        assert_eq!(meta.etag, "abc123");
        assert!(exists2.load(Ordering::SeqCst));
        assert_eq!(creates2.load(Ordering::SeqCst), 1);
        assert_eq!(puts2.load(Ordering::SeqCst), 3);
        h2.join().unwrap();

        // 3. `put_if_match`: `expected_etag = Some(...)` MUST fail loudly on `404 NoSuchBucket`
        //    (never masking bucket deletion as `CasConflict`), whereas `None` (`If-None-Match: *`)
        //    auto-creates and succeeds.
        let (addr3, exists3, creates3, puts3, h3) = spawn_mock_s3(4);
        let rfs_cas = S3CompatObjectStore::new(
            S3Config::new(format!("http://{addr3}"), "nanostore-test", "us-east-1", "ak", "sk")
                .with_path_style(true)
                .with_auto_create_bucket(true)
                .with_retry_config(1, Duration::from_millis(1)),
        )
        .unwrap();
        let cas_err = rfs_cas
            .put_if_match("catalog/state.json", b"v2", Some("prev-etag"))
            .unwrap_err();
        assert!(cas_err.to_string().contains("NoSuchBucket"), "got: {cas_err}");
        assert_eq!(creates3.load(Ordering::SeqCst), 0);
        let cas_meta = rfs_cas
            .put_if_match("catalog/state.json", b"v1", None)
            .unwrap();
        assert_eq!(cas_meta.etag, "abc123");
        assert!(exists3.load(Ordering::SeqCst));
        assert_eq!(creates3.load(Ordering::SeqCst), 1);
        assert_eq!(puts3.load(Ordering::SeqCst), 3);
        h3.join().unwrap();

        // 4. `put_multipart`: `CreateMultipartUpload` 404 NoSuchBucket auto-creates and completes.
        let (addr4, exists4, creates4, _, h4) = spawn_mock_s3(5);
        let mut mp_cfg = S3Config::new(
            format!("http://{addr4}"),
            "nanostore-test",
            "us-east-1",
            "ak",
            "sk",
        )
        .with_path_style(true)
        .with_auto_create_bucket(true)
        .with_retry_config(1, Duration::from_millis(1));
        mp_cfg.multipart_threshold_bytes = 4;
        mp_cfg.multipart_part_size_bytes = 16;
        let rfs_mp = S3CompatObjectStore::new(mp_cfg).unwrap();
        let mp_meta = rfs_mp.put("segments/big.seg", b"0123456789").unwrap();
        assert_eq!(mp_meta.etag, "mp-etag");
        assert!(exists4.load(Ordering::SeqCst));
        assert_eq!(creates4.load(Ordering::SeqCst), 1);
        h4.join().unwrap();

        // 5. Fail-closed endpoint guard: `auto_create_bucket = true` is refused on managed cloud
        //    endpoints (AWS S3, GCS, R2, Azure).
        for cloud_ep in [
            "https://s3.us-east-1.amazonaws.com",
            "https://storage.googleapis.com",
            "https://acct123.r2.cloudflarestorage.com",
            "https://acct123.blob.core.windows.net",
        ] {
            let err = S3CompatObjectStore::new(
                S3Config::new(cloud_ep, "nanostore-test", "us-east-1", "ak", "sk")
                    .with_auto_create_bucket(true),
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("auto_create_bucket"),
                "expected cloud endpoint {cloud_ep} rejected, got: {err}"
            );
        }

        // 6. `ColdTierConfig::build_object_store()` enables `auto_create_bucket` ONLY for RustFS
        //    (and NOT for S3 / R2).
        let (addr_rfs, exists_rfs, creates_rfs, _, h_rfs) = spawn_mock_s3(3);
        let rfs_ct = ColdTierConfig::rustfs(
            format!("http://{addr_rfs}"),
            "nanostore-test",
            "ak",
            "sk",
        );
        let rfs_built = rfs_ct.build_object_store().unwrap().unwrap();
        assert_eq!(rfs_built.put("segments/rfs.seg", b"ok").unwrap().etag, "abc123");
        assert!(exists_rfs.load(Ordering::SeqCst));
        assert_eq!(creates_rfs.load(Ordering::SeqCst), 1);
        h_rfs.join().unwrap();

        let (addr_s3, _, creates_s3, _, h_s3) = spawn_mock_s3(1);
        let mut s3_ct = ColdTierConfig::rustfs(
            format!("http://{addr_s3}"),
            "nanostore-test",
            "ak",
            "sk",
        );
        s3_ct.provider = ColdTierProvider::S3;
        let s3_built = s3_ct.build_object_store().unwrap().unwrap();
        assert!(s3_built.put("segments/s3.seg", b"ok").is_err());
        assert_eq!(creates_s3.load(Ordering::SeqCst), 0);
        h_s3.join().unwrap();

        let (addr_r2, _, creates_r2, _, h_r2) = spawn_mock_s3(1);
        let r2_ct = ColdTierConfig::r2(
            format!("http://{addr_r2}"),
            "nanostore-test",
            "ak",
            "sk",
        );
        let r2_built = r2_ct.build_object_store().unwrap().unwrap();
        assert!(r2_built.put("segments/r2.seg", b"ok").is_err());
        assert_eq!(creates_r2.load(Ordering::SeqCst), 0);
        h_r2.join().unwrap();
    }

    #[test]
    fn rc12_cold_tier_format_parsing_defaults_and_invalid_rejection() {
        // Default ColdTierFormat is native `.seg`.
        assert_eq!(ColdTierFormat::default(), ColdTierFormat::Seg);
        assert_eq!(ColdTierFormat::Seg.as_str(), "seg");
        assert_eq!(ColdTierFormat::Seg.extension(), "seg");
        assert!(ColdTierFormat::Seg.is_seg());
        assert!(!ColdTierFormat::Seg.is_parquet());
        assert_eq!(ColdTierFormat::Parquet.as_str(), "parquet");
        assert_eq!(ColdTierFormat::Parquet.extension(), "parquet");
        assert!(ColdTierFormat::Parquet.is_parquet());
        assert!(!ColdTierFormat::Parquet.is_seg());

        // Direct parser cases
        assert_eq!(ColdTierFormat::parse("").unwrap(), ColdTierFormat::Seg);
        assert_eq!(ColdTierFormat::parse("   ").unwrap(), ColdTierFormat::Seg);
        assert_eq!(ColdTierFormat::parse("seg").unwrap(), ColdTierFormat::Seg);
        assert_eq!(ColdTierFormat::parse("SEG").unwrap(), ColdTierFormat::Seg);
        assert_eq!(ColdTierFormat::parse("native").unwrap(), ColdTierFormat::Seg);
        assert_eq!(ColdTierFormat::parse("Native").unwrap(), ColdTierFormat::Seg);
        assert_eq!(
            ColdTierFormat::parse("parquet").unwrap(),
            ColdTierFormat::Parquet
        );
        assert_eq!(
            ColdTierFormat::parse(" PARQUET ").unwrap(),
            ColdTierFormat::Parquet
        );
        let bad = ColdTierFormat::parse("orc").unwrap_err();
        assert!(
            bad.to_string().contains("NANO_COLD_TIER_FORMAT"),
            "invalid format error should name NANO_COLD_TIER_FORMAT: {bad}"
        );

        // `ColdTierConfig::from_lookup` integration
        let unset_cfg = ColdTierConfig::from_lookup(|_| None).unwrap();
        assert_eq!(unset_cfg.format, ColdTierFormat::Seg);
        assert!(!unset_cfg.format_explicit);
        assert_eq!(
            unset_cfg.resolve_effective_format(false),
            (ColdTierFormat::Seg, false)
        );
        assert_eq!(
            unset_cfg.resolve_effective_format(true),
            (ColdTierFormat::Parquet, true)
        );

        let local_default = ColdTierConfig::from_lookup(|k| match k {
            "NANO_COLD_TIER_PROVIDER" => Some("local".into()),
            "NANO_COLD_TIER_URI" => Some("/tmp/nano-cold-fmt-test".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(local_default.format, ColdTierFormat::Seg);
        assert!(!local_default.format_explicit);
        assert_eq!(
            local_default.resolve_effective_format(true),
            (ColdTierFormat::Parquet, true)
        );

        let local_native = ColdTierConfig::from_lookup(|k| match k {
            "NANO_COLD_TIER_PROVIDER" => Some("local".into()),
            "NANO_COLD_TIER_URI" => Some("/tmp/nano-cold-fmt-test".into()),
            "NANO_COLD_TIER_FORMAT" => Some("native".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(local_native.format, ColdTierFormat::Seg);
        assert!(local_native.format_explicit);
        assert_eq!(
            local_native.resolve_effective_format(true),
            (ColdTierFormat::Seg, false)
        );

        let local_pq = ColdTierConfig::from_lookup(|k| match k {
            "NANO_COLD_TIER_PROVIDER" => Some("local".into()),
            "NANO_COLD_TIER_URI" => Some("/tmp/nano-cold-fmt-test".into()),
            "NANO_COLD_TIER_FORMAT" => Some("parquet".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(local_pq.format, ColdTierFormat::Parquet);
        assert!(local_pq.format_explicit);

        let explicit_builder =
            ColdTierConfig::local("/tmp/nano-cold-fmt-test", 7, 90).with_format(ColdTierFormat::Seg);
        assert!(explicit_builder.format_explicit);
        assert_eq!(
            explicit_builder.resolve_effective_format(true),
            (ColdTierFormat::Seg, false)
        );

        // Invalid `NANO_COLD_TIER_FORMAT` fails loudly even when provider=none!
        let err = ColdTierConfig::from_lookup(|k| match k {
            "NANO_COLD_TIER_FORMAT" => Some("avro".into()),
            _ => None,
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("NANO_COLD_TIER_FORMAT"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rc13_put_range_background_hits_ram_immediately_persists_to_disk_and_respects_invalidation() {
        let dir = tempfile::tempdir().unwrap();
        // >= MIN_DISK_BYTES_FOR_RAM_TIER (`16 MiB`) activates RAM tier + background write-behind.
        let cache = Arc::new(NvmeRangeCache::open(dir.path(), 32 * 1024 * 1024).unwrap());
        assert!(cache.ram_cache_max_bytes() > 0);

        let payload = b"rc13-bg-range-payload-1234567890";
        cache.put_range_background("seg/bg.seg", "etag-bg", 64, payload);

        // Immediately readable from RAM with zero disk wait!
        assert_eq!(
            cache.get_ram_range("seg/bg.seg", "etag-bg", 64, payload.len()),
            Some(payload.to_vec())
        );

        // Wait briefly for the bounded background writer to persist the entry AND automatically
        // flush `index.log` on idle (NO manual `flush_index_log()` call needed!).
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let mut persisted_on_reopen = false;
        while std::time::Instant::now() < deadline {
            if cache.metrics().entry_count == 1 {
                if let Ok(reopened) = NvmeRangeCache::open(dir.path(), 32 * 1024 * 1024) {
                    if reopened
                        .get_range("seg/bg.seg", "etag-bg", 64, payload.len())
                        .ok()
                        .flatten()
                        .as_deref()
                        == Some(payload.as_slice())
                    {
                        persisted_on_reopen = true;
                        break;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        assert!(
            persisted_on_reopen,
            "background writer must persist queued range AND auto-flush index.log on idle"
        );

        // Invalidation epoch check: a stale background write (or RAM insert) whose `enqueued_epoch`
        // precedes `invalidate_object` MUST NOT resurrect GDPR-erased bytes in RAM or on disk!
        let stale_epoch = cache.invalidation_epoch.load(Ordering::Acquire);
        cache.invalidate_object("seg/bg.seg");
        assert!(cache
            .get_ram_range("seg/bg.seg", "etag-bg", 64, payload.len())
            .is_none());
        assert!(
            !cache.ram_put_checked("seg/bg.seg", "etag-bg", 64, payload, Some(stale_epoch)),
            "stale RAM insert from prior invalidation epoch must be rejected inside shard lock"
        );
        assert!(cache
            .get_ram_range("seg/bg.seg", "etag-bg", 64, payload.len())
            .is_none());
        cache
            .insert_entry_checked(
                CACHE_KIND_RANGE,
                "seg/bg.seg",
                "etag-bg",
                64,
                payload,
                Some(stale_epoch),
                true,
            )
            .unwrap();
        assert_eq!(
            cache
                .get_range("seg/bg.seg", "etag-bg", 64, payload.len())
                .unwrap(),
            None,
            "stale background write from prior invalidation epoch must never resurrect invalidated data"
        );
    }

    #[test]
    fn astra_p1_17_foreground_fetch_held_across_invalidation_never_repopulates_cache() {
        use std::sync::Condvar;

        struct GateObjectStore {
            inner: InMemoryObjectStore,
            gate_key: String,
            entered: Arc<(Mutex<bool>, Condvar)>,
            release: Arc<(Mutex<bool>, Condvar)>,
        }

        impl ObjectStore for GateObjectStore {
            fn head(&self, key: &str) -> Result<ObjectMeta> {
                self.inner.head(key)
            }
            fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
                if key == self.gate_key {
                    {
                        let (lock, cvar) = &*self.entered;
                        *lock.lock().unwrap() = true;
                        cvar.notify_all();
                    }
                    let (lock, cvar) = &*self.release;
                    let mut g = lock.lock().unwrap();
                    while !*g {
                        g = cvar.wait(g).unwrap();
                    }
                }
                self.inner.get_range(key, offset, len)
            }
            fn get_all(&self, key: &str) -> Result<Vec<u8>> {
                self.inner.get_all(key)
            }
            fn put(&self, key: &str, data: &[u8]) -> Result<ObjectMeta> {
                self.inner.put(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> Result<ObjectMeta> {
                self.inner.put_if_match(key, data, expected_etag)
            }
            fn delete(&self, key: &str) -> Result<()> {
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
                self.inner.list_prefix(prefix)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(NvmeRangeCache::open(dir.path(), 32 * 1024 * 1024).unwrap());
        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let store = Arc::new(GateObjectStore {
            inner: InMemoryObjectStore::default(),
            gate_key: "seg/erased.seg".to_string(),
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        });
        let erased_payload = b"sensitive-gdpr-subject-bytes-0123456789abcdef";
        let live_payload = b"healthy-active-segment-bytes-0123456789abcdef";
        let erased_meta = store.put("seg/erased.seg", erased_payload).unwrap();
        let live_meta = store.put("seg/live.seg", live_payload).unwrap();

        // Open BOTH sources BEFORE invalidation occurs.
        let erased_src = CachedObjectSource::from_meta(
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            Some(Arc::clone(&cache)),
            erased_meta.clone(),
        );
        let erased_full_src = CachedObjectSource::from_meta(
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            Some(Arc::clone(&cache)),
            erased_meta.clone(),
        );
        let live_src = CachedObjectSource::from_meta(
            Arc::clone(&store) as Arc<dyn ObjectStore>,
            Some(Arc::clone(&cache)),
            live_meta.clone(),
        );

        // 1. Hold a foreground `read_range` fetch across `invalidate_object("seg/erased.seg")`.
        let handle = std::thread::spawn(move || erased_src.read_range(0, 16).unwrap());
        {
            let (lock, cvar) = &*entered;
            let mut g = lock.lock().unwrap();
            while !*g {
                g = cvar.wait(g).unwrap();
            }
        }
        // Invalidation completes while the foreground GET is still in flight!
        cache.invalidate_object("seg/erased.seg");
        {
            let (lock, cvar) = &*release;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        let fetched = handle.join().unwrap();
        assert_eq!(fetched.as_slice(), &erased_payload[..16]);

        // Neither RAM nor NVMe cache may have been repopulated by the completing foreground fetch!
        assert!(
            cache
                .get_ram_range("seg/erased.seg", &erased_meta.etag, 0, 16)
                .is_none(),
            "stale foreground range fetch must NOT repopulate RAM cache"
        );
        assert!(
            cache
                .get_range("seg/erased.seg", &erased_meta.etag, 0, 16)
                .unwrap()
                .is_none(),
            "stale foreground range fetch must NOT repopulate NVMe disk cache"
        );

        // 2. A preexisting handle opened BEFORE invalidation calling `read_full_segment_cached`
        //    AFTER invalidation completes must ALSO never repopulate the cache!
        let full_bytes = erased_full_src.read_full_segment_cached().unwrap();
        assert_eq!(full_bytes.as_slice(), erased_payload);
        assert!(
            !cache.has_full_segment("seg/erased.seg", &erased_meta.etag),
            "preexisting source handle must NOT cache full segment after key invalidation"
        );
        assert!(
            cache
                .get_range("seg/erased.seg", &erased_meta.etag, 0, erased_payload.len())
                .unwrap()
                .is_none(),
            "preexisting source handle must NOT leave erased bytes on NVMe"
        );

        // 3. Unrelated active segment opened before invalidation STILL caches normally!
        let live_bytes = live_src.read_range(0, 16).unwrap();
        assert_eq!(live_bytes.as_slice(), &live_payload[..16]);
        assert_eq!(
            cache
                .get_range("seg/live.seg", &live_meta.etag, 0, 16)
                .unwrap()
                .as_deref(),
            Some(&live_payload[..16]),
            "unrelated active segment must still cache normally"
        );

        // 4. Reopen cache from disk and verify ZERO erased bytes persist across restart!
        cache.flush_index_log();
        drop(cache);
        let reopened = NvmeRangeCache::open(dir.path(), 32 * 1024 * 1024).unwrap();
        assert!(
            reopened
                .get_range("seg/erased.seg", &erased_meta.etag, 0, 16)
                .unwrap()
                .is_none(),
            "reopened NVMe cache must contain zero invalidated bytes"
        );
        assert!(
            !reopened.has_full_segment("seg/erased.seg", &erased_meta.etag),
            "reopened NVMe cache must not contain invalidated full segment"
        );
        assert_eq!(
            reopened
                .get_range("seg/live.seg", &live_meta.etag, 0, 16)
                .unwrap()
                .as_deref(),
            Some(&live_payload[..16])
        );
    }

    #[test]
    fn s3_http_runtime_and_pool_sizing_respect_cpu_and_ram_bounds() {
        // Worker threads bounded by BOTH effective CPUs and cgroup memory
        assert_eq!(s3_http_runtime_worker_threads(0, 16_384), 4);
        assert_eq!(s3_http_runtime_worker_threads(1, 16_384), 4);
        assert_eq!(s3_http_runtime_worker_threads(4, 16_384), 4);
        assert_eq!(s3_http_runtime_worker_threads(8, 16_384), 8);
        assert_eq!(s3_http_runtime_worker_threads(16, 16_384), 16);
        assert_eq!(s3_http_runtime_worker_threads(64, 16_384), 16);
        // Small pods on large hosts stay bounded even without CPU limits
        assert_eq!(s3_http_runtime_worker_threads(64, 2_048), 4);
        assert_eq!(s3_http_runtime_worker_threads(64, 4_096), 6);
        assert_eq!(s3_http_runtime_worker_threads(64, 8_192), 8);
        // Idle socket pool scales cleanly by cgroup RAM
        assert_eq!(object_store_pool_max_idle_per_host(1_024), 32);
        assert_eq!(object_store_pool_max_idle_per_host(4_096), 32);
        assert_eq!(object_store_pool_max_idle_per_host(8_192), 64);
        assert_eq!(object_store_pool_max_idle_per_host(16_384), 128);
        // Idle timeout stays strictly under 60s cloud/NAT close windows
        assert!(OBJECT_STORE_POOL_IDLE_TIMEOUT < Duration::from_secs(60));
        assert!(OBJECT_STORE_TCP_KEEPALIVE < OBJECT_STORE_POOL_IDLE_TIMEOUT);
    }

    #[test]
    fn astra_r2_p0_10_cold_tier_config_distinguishes_omitted_vs_explicit_zero() {
        let dir = tempfile::tempdir().unwrap();
        let path_str = dir.path().to_string_lossy().to_string();

        // 1. Enabled local cold tier with `NANO_COLD_TIER_RETENTION_DAYS` OMITTED:
        //    `retention_days_explicit` MUST be `false` and `explicit_retention_days()` MUST be
        //    `None` (InheritHot), NEVER `Some(0)` (Forever)!
        let omitted = ColdTierConfig::from_lookup(|k| match k {
            "NANO_COLD_TIER_PROVIDER" => Some("local".to_string()),
            "NANO_COLD_TIER_URI" => Some(path_str.clone()),
            "NANO_COLD_TIER_HOT_DAYS" => Some("7".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(omitted.is_enabled());
        assert_eq!(omitted.retention_days, 0);
        assert!(!omitted.retention_days_explicit);
        assert_eq!(omitted.explicit_retention_days(), None);

        // 2. Enabled local cold tier with explicit `NANO_COLD_TIER_RETENTION_DAYS=0`:
        //    `retention_days_explicit` MUST be `true` and `explicit_retention_days()` MUST be
        //    `Some(0)` (Forever)!
        let explicit_zero = ColdTierConfig::from_lookup(|k| match k {
            "NANO_COLD_TIER_PROVIDER" => Some("local".to_string()),
            "NANO_COLD_TIER_URI" => Some(path_str.clone()),
            "NANO_COLD_TIER_HOT_DAYS" => Some("7".to_string()),
            "NANO_COLD_TIER_RETENTION_DAYS" => Some("0".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(explicit_zero.is_enabled());
        assert_eq!(explicit_zero.retention_days, 0);
        assert!(explicit_zero.retention_days_explicit);
        assert_eq!(explicit_zero.explicit_retention_days(), Some(0));

        // 3. Explicit finite `NANO_COLD_TIER_RETENTION_DAYS=365`:
        let explicit_365 = ColdTierConfig::from_lookup(|k| match k {
            "NANO_COLD_TIER_PROVIDER" => Some("local".to_string()),
            "NANO_COLD_TIER_URI" => Some(path_str.clone()),
            "NANO_COLD_TIER_RETENTION_DAYS" => Some("365".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(explicit_365.retention_days_explicit);
        assert_eq!(explicit_365.explicit_retention_days(), Some(365));

        // 4. `.with_retention_days(0)` marks explicit zero cleanly.
        let via_builder = ColdTierConfig::local(dir.path(), 7, 0).with_retention_days(0);
        assert!(via_builder.retention_days_explicit);
        assert_eq!(via_builder.explicit_retention_days(), Some(0));
    }

    #[test]
    fn astra_r2_p0_07_s3_gcs_azure_short_read_and_416_return_object_store_error_not_corrupt() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        // Tiny loopback HTTP server returning controlled responses based on URL path:
        // - `/short206` -> HTTP 206 with only 4 bytes instead of requested 64 bytes
        // - `/short200` -> HTTP 200 with only 4 bytes instead of requested 64 bytes
        // - `/range416` -> HTTP 416 Range Not Satisfiable
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            while !stop_srv.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first_line = req.lines().next().unwrap_or("");
                        let resp = if first_line.contains("short206") {
                            "HTTP/1.1 206 Partial Content\r\nContent-Length: 4\r\nContent-Range: bytes 0-3/64\r\nConnection: close\r\n\r\nabcd"
                        } else if first_line.contains("short200") {
                            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd"
                        } else {
                            "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        };
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let endpoint = format!("http://{addr}");
        let s3 = S3CompatObjectStore::new(
            S3Config::new(endpoint.clone(), "us-east-1", "bkt", "ak", "sk").with_path_style(true),
        )
        .unwrap();
        let gcs = GcsObjectStore::new(
            GcsConfig::with_bearer("bkt", "tok").with_endpoint(endpoint.clone()),
        )
        .unwrap();
        let azure = AzureBlobObjectStore::new(
            AzureBlobConfig::bearer("acct", "cnt", "tok").with_endpoint(endpoint),
        )
        .unwrap();

        let stores: [(&str, &dyn ObjectStore); 3] = [
            ("s3", &s3),
            ("gcs", &gcs),
            ("azure", &azure),
        ];
        for (name, store) in stores {
            for key in ["short206.seg", "short200.seg", "range416.seg"] {
                let err = store
                    .get_range(key, 0, 64)
                    .expect_err("short read / 416 must return Err");
                assert!(
                    matches!(err, StorageError::ObjectStore { .. }),
                    "{name} get_range({key}) MUST return StorageError::ObjectStore (never Corrupt!), got: {err:?}"
                );
            }
        }

        stop.store(true, Ordering::Release);
        let _ = srv.join();
    }

    #[test]
    fn test_md5_and_hkdf_vectors_and_sse_c_key_derivation() {
        // RFC 1321 official test vectors for pure-Rust MD5 (used for SSE-C key-MD5 header).
        assert_eq!(hex_encode(&md5_digest(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex_encode(&md5_digest(b"a")), "0cc175b9c0f1b6a831c399e269772661");
        assert_eq!(hex_encode(&md5_digest(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex_encode(&md5_digest(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            hex_encode(&md5_digest(b"abcdefghijklmnopqrstuvwxyz")),
            "c3fcd3d76192e4007dfb496cca67e13b"
        );

        // RFC 5869 Appendix A.1 (first 32 bytes of OKM for SHA-256).
        let ikm = [0x0bu8; 22];
        let salt = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c];
        let info = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        assert_eq!(
            hex_encode(&hkdf_sha256_32(&salt, &ikm, &info)),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        );

        // Hex & base64 parsing produce identical SSE-C keys and NEVER leak key bytes in Debug.
        let raw = [0x42u8; 32];
        let k_hex = S3SseCustomerKey::parse_encoded(&hex_encode(&raw)).unwrap();
        let k_b64 = S3SseCustomerKey::parse_encoded(&base64_encode(&raw)).unwrap();
        assert_eq!(k_hex, k_b64);
        assert_eq!(k_hex.key_md5_b64(), base64_encode(&md5_digest(&raw)));
        let dbg = format!("{k_hex:?}");
        assert!(dbg.contains("REDACTED"), "Debug must redact SSE-C key: {dbg}");
        assert!(!dbg.contains(&base64_encode(&raw)));

        // Reject wrong length / control characters fail-closed.
        assert!(S3SseCustomerKey::parse_encoded("short").is_err());
        assert!(S3SseCustomerKey::parse_encoded(&base64_encode(&[1u8; 16])).is_err());
        assert!(S3SseCustomerKey::parse_encoded(&format!("{}\n", hex_encode(&raw))).is_err());

        // Per-enclave HKDF isolation: different enclaves derive distinct keys even with same master key.
        let master = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let e1 = S3SseCustomerKey::derive_enclave_hkdf(master, "enclave-1").unwrap();
        let e2 = S3SseCustomerKey::derive_enclave_hkdf(master, "enclave-2").unwrap();
        assert_ne!(e1, e2);
        assert_eq!(
            e1,
            S3SseCustomerKey::derive_enclave_hkdf(master, "enclave-1").unwrap()
        );
        assert!(S3SseCustomerKey::derive_enclave_hkdf("too-short", "enclave-1").is_err());
    }

    #[test]
    fn test_s3_sse_c_config_validation_fail_closed() {
        let master = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6a7b8c9d0e1f2a3b4c5d6a7b8c9d0e1f2";
        // Valid R2 + enclave_hkdf over HTTPS.
        let env_ok: HashMap<&str, String> = HashMap::from([
            ("NANO_COLD_TIER_PROVIDER", "r2".to_string()),
            ("NANO_COLD_TIER_ENDPOINT", "https://acct.r2.cloudflarestorage.com".to_string()),
            ("NANO_COLD_TIER_BUCKET", "nano-mssp-us-east-01-acme".to_string()),
            ("NANO_COLD_TIER_ACCESS_KEY_ID", "ak".to_string()),
            ("NANO_COLD_TIER_SECRET_ACCESS_KEY", "sk".to_string()),
            ("NANO_COLD_TIER_SSE_C_MODE", "enclave_hkdf".to_string()),
            ("NANO_COLD_TIER_SSE_C_ALLOW_LEGACY_UNENCRYPTED_READS", "true".to_string()),
            ("NANOSIEM_ENCRYPTION_KEY", master.to_string()),
            ("NANO_ENCLAVE_ID", "01950000-0000-7000-8000-000000000001".to_string()),
        ]);
        let cfg = ColdTierConfig::from_lookup(|k| env_ok.get(k).cloned()).unwrap();
        assert!(cfg.sse_c_key.is_some());
        assert!(cfg.sse_c_allow_legacy_unencrypted_reads);
        assert!(format!("{cfg:?}").contains("has_sse_c_key: true"));
        assert!(!format!("{cfg:?}").contains(master));

        // Reject plaintext non-loopback HTTP endpoints (including 127.* domain spoofs) with SSE-C.
        for bad_http in ["http://r2.example.com", "http://127.evil.com"] {
            let mut env_http = env_ok.clone();
            env_http.insert("NANO_COLD_TIER_ENDPOINT", bad_http.to_string());
            assert!(
                ColdTierConfig::from_lookup(|k| env_http.get(k).cloned()).is_err(),
                "expected plaintext endpoint {bad_http} to be rejected for SSE-C"
            );
        }
        // Localhost/IPv4/IPv6 loopback remains allowed for local integration tests.
        for loopback_http in ["http://127.0.0.1:9000", "http://[::1]:9000"] {
            let mut env_lb = env_ok.clone();
            env_lb.insert("NANO_COLD_TIER_ENDPOINT", loopback_http.to_string());
            assert!(
                ColdTierConfig::from_lookup(|k| env_lb.get(k).cloned()).is_ok(),
                "expected loopback endpoint {loopback_http} to be accepted for SSE-C"
            );
        }

        // Reject mixing SSE-C with SSE-S3 / SSE-KMS.
        let mut env_mix = env_ok.clone();
        env_mix.insert("NANO_COLD_TIER_SSE", "AES256".to_string());
        assert!(ColdTierConfig::from_lookup(|k| env_mix.get(k).cloned()).is_err());

        // Reject enclave_hkdf without NANOSIEM_ENCRYPTION_KEY or NANO_ENCLAVE_ID.
        let mut env_missing_mk = env_ok.clone();
        env_missing_mk.remove("NANOSIEM_ENCRYPTION_KEY");
        assert!(ColdTierConfig::from_lookup(|k| env_missing_mk.get(k).cloned()).is_err());
        let mut env_missing_eid = env_ok.clone();
        env_missing_eid.remove("NANO_ENCLAVE_ID");
        assert!(ColdTierConfig::from_lookup(|k| env_missing_eid.get(k).cloned()).is_err());

        // Reject SSE-C on GCS HMAC preset and Local provider.
        let gcs_hmac_ssec = S3Config::for_gcs_hmac("bkt", "ak", "sk")
            .with_sse_c_key(S3SseCustomerKey::from_raw_bytes([7u8; 32]));
        assert!(S3CompatObjectStore::new(gcs_hmac_ssec).is_err());
        let local_ssec = ColdTierConfig::local("/tmp/nano-local-ssec", 7, 30)
            .with_sse_c_key(S3SseCustomerKey::from_raw_bytes([7u8; 32]));
        assert!(local_ssec.validate().is_err());
    }

    #[test]
    fn test_s3_sse_c_wire_headers_multipart_wrong_key_and_legacy_fallback() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Mutex;

        // Stateful in-memory mock S3/R2 server enforcing real Cloudflare R2 SSE-C semantics:
        // - PUT / CreateMultipartUpload / UploadPart record SSE-C key MD5 on object
        // - GET / HEAD on SSE-C object with matching key -> 200/206
        // - GET / HEAD on SSE-C object with wrong key -> 403 AccessDenied
        // - GET / HEAD on SSE-C object with NO key -> 400 InvalidRequest ("stored using a form of Server Side Encryption")
        // - GET / HEAD on legacy unencrypted object WITH SSE-C headers -> 400 InvalidRequest ("not applicable to this object")
        #[derive(Clone)]
        struct Obj {
            body: Vec<u8>,
            sse_c_md5: Option<String>,
        }
        let objects: Arc<Mutex<HashMap<String, Obj>>> = Arc::new(Mutex::new(HashMap::new()));
        let uploads: Arc<Mutex<HashMap<String, (String, Option<String>, Vec<(usize, Vec<u8>)>)>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let recorded_headers: Arc<Mutex<Vec<(String, String, HashMap<String, String>)>>> =
            Arc::new(Mutex::new(Vec::new()));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let obj_bg = Arc::clone(&objects);
        let up_bg = Arc::clone(&uploads);
        let rec_bg = Arc::clone(&recorded_headers);

        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut raw = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let Ok(n) = stream.read(&mut chunk) else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let head_str = String::from_utf8_lossy(&raw[..pos]);
                            for line in head_str.lines().skip(1) {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(he) = header_end {
                        if raw.len() >= he + content_len {
                            break;
                        }
                    }
                }
                let Some(he) = header_end else { continue };
                let head_str = String::from_utf8_lossy(&raw[..he - 4]).to_string();
                let req_body = raw[he..raw.len().min(he + content_len)].to_vec();
                let mut lines = head_str.lines();
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let target = parts.next().unwrap_or("").to_string();
                let mut hdrs = HashMap::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let (path, query) = target.split_once('?').unwrap_or((&target, ""));
                rec_bg
                    .lock()
                    .unwrap()
                    .push((method.clone(), target.clone(), hdrs.clone()));
                let req_md5 = hdrs
                    .get("x-amz-server-side-encryption-customer-key-md5")
                    .cloned();

                let (status, reason, extra_hdrs, resp_body): (u16, &str, Vec<String>, Vec<u8>) =
                    if method == "POST" && query.contains("uploads") {
                        let uid = "up-ssec-1".to_string();
                        up_bg
                            .lock()
                            .unwrap()
                            .insert(uid.clone(), (path.to_string(), req_md5, Vec::new()));
                        (
                            200,
                            "OK",
                            vec![],
                            format!("<InitiateMultipartUploadResult><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>").into_bytes(),
                        )
                    } else if method == "PUT" && query.contains("uploadId=") {
                        let mut ups = up_bg.lock().unwrap();
                        let entry = ups.get_mut("up-ssec-1").unwrap();
                        if entry.1 != req_md5 {
                            (
                                400,
                                "Bad Request",
                                vec![],
                                b"<Error><Code>InvalidArgument</Code><Message>UploadPart missing matching SSE-C key</Message></Error>".to_vec(),
                            )
                        } else {
                            let pn = entry.2.len() + 1;
                            entry.2.push((pn, req_body));
                            (200, "OK", vec![format!("ETag: \"part-{pn}\"")], Vec::new())
                        }
                    } else if method == "POST" && query.contains("uploadId=") {
                        let entry = up_bg.lock().unwrap().remove("up-ssec-1").unwrap();
                        let mut combined = Vec::new();
                        for (_, part_bytes) in entry.2 {
                            combined.extend_from_slice(&part_bytes);
                        }
                        obj_bg.lock().unwrap().insert(
                            entry.0,
                            Obj {
                                body: combined,
                                sse_c_md5: entry.1,
                            },
                        );
                        (
                            200,
                            "OK",
                            vec![],
                            b"<CompleteMultipartUploadResult><ETag>\"mp-etag\"</ETag></CompleteMultipartUploadResult>".to_vec(),
                        )
                    } else if method == "PUT" {
                        obj_bg.lock().unwrap().insert(
                            path.to_string(),
                            Obj {
                                body: req_body,
                                sse_c_md5: req_md5,
                            },
                        );
                        (200, "OK", vec!["ETag: \"put-etag\"".to_string()], Vec::new())
                    } else if method == "GET" || method == "HEAD" {
                        let map = obj_bg.lock().unwrap();
                        match map.get(path) {
                            None => (404, "Not Found", vec![], Vec::new()),
                            Some(obj) => match (&obj.sse_c_md5, &req_md5) {
                                (Some(exp), Some(got)) if exp == got => {
                                    if method == "HEAD" {
                                        (
                                            200,
                                            "OK",
                                            vec![
                                                format!("Content-Length: {}", obj.body.len()),
                                                "ETag: \"e\"".to_string(),
                                            ],
                                            Vec::new(),
                                        )
                                    } else if let Some(range) = hdrs.get("range") {
                                        let r = range.trim_start_matches("bytes=");
                                        let (s, e) = r.split_once('-').unwrap();
                                        let s: usize = s.parse().unwrap();
                                        let e: usize = e.parse().unwrap();
                                        (206, "Partial Content", vec![], obj.body[s..=e].to_vec())
                                    } else {
                                        (200, "OK", vec![], obj.body.clone())
                                    }
                                }
                                (Some(_), Some(_)) => (
                                    403,
                                    "Forbidden",
                                    vec![],
                                    if method == "HEAD" {
                                        Vec::new()
                                    } else {
                                        b"<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>".to_vec()
                                    },
                                ),
                                (Some(_), None) => (
                                    400,
                                    "Bad Request",
                                    vec![],
                                    if method == "HEAD" {
                                        Vec::new()
                                    } else {
                                        b"<Error><Code>InvalidRequest</Code><Message>The object was stored using a form of Server Side Encryption. The correct parameters must be provided to retrieve the object.</Message></Error>".to_vec()
                                    },
                                ),
                                (None, Some(_)) => (
                                    400,
                                    "Bad Request",
                                    vec![],
                                    if method == "HEAD" {
                                        Vec::new()
                                    } else {
                                        b"<Error><Code>InvalidRequest</Code><Message>The encryption parameters are not applicable to this object.</Message></Error>".to_vec()
                                    },
                                ),
                                (None, None) => {
                                    if method == "HEAD" {
                                        (
                                            200,
                                            "OK",
                                            vec![
                                                format!("Content-Length: {}", obj.body.len()),
                                                "ETag: \"legacy\"".to_string(),
                                            ],
                                            Vec::new(),
                                        )
                                    } else if let Some(range) = hdrs.get("range") {
                                        let r = range.trim_start_matches("bytes=");
                                        let (s, e) = r.split_once('-').unwrap();
                                        let s: usize = s.parse().unwrap();
                                        let e: usize = e.parse().unwrap();
                                        (206, "Partial Content", vec![], obj.body[s..=e].to_vec())
                                    } else {
                                        (200, "OK", vec![], obj.body.clone())
                                    }
                                }
                            },
                        }
                    } else {
                        (200, "OK", vec![], Vec::new())
                    };

                let mut resp = format!("HTTP/1.1 {status} {reason}\r\n");
                let has_cl = extra_hdrs
                    .iter()
                    .any(|h| h.to_ascii_lowercase().starts_with("content-length:"));
                if !has_cl {
                    resp.push_str(&format!("Content-Length: {}\r\n", resp_body.len()));
                }
                for h in extra_hdrs {
                    resp.push_str(&h);
                    resp.push_str("\r\n");
                }
                resp.push_str("Connection: close\r\n\r\n");
                let _ = stream.write_all(resp.as_bytes());
                if method != "HEAD" {
                    let _ = stream.write_all(&resp_body);
                }
            }
        });

        let endpoint = format!("http://{addr}");
        let key1 = S3SseCustomerKey::derive_enclave_hkdf(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "enclave-a",
        )
        .unwrap();
        let key2 = S3SseCustomerKey::derive_enclave_hkdf(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "enclave-b",
        )
        .unwrap();

        let plain_store = S3CompatObjectStore::new(
            S3Config::new(&endpoint, "bkt", "auto", "ak", "sk").with_path_style(true),
        )
        .unwrap();
        let ssec_strict = S3CompatObjectStore::new(
            S3Config::new(&endpoint, "bkt", "auto", "ak", "sk")
                .with_path_style(true)
                .with_sse_c_key(key1.clone())
                .with_multipart_threshold_bytes(16)
                .with_multipart_part_size_bytes(8),
        )
        .unwrap();
        let ssec_compat = S3CompatObjectStore::new(
            S3Config::new(&endpoint, "bkt", "auto", "ak", "sk")
                .with_path_style(true)
                .with_sse_c_key(key1.clone())
                .with_sse_c_allow_legacy_unencrypted_reads(true),
        )
        .unwrap();
        let ssec_wrong_key = S3CompatObjectStore::new(
            S3Config::new(&endpoint, "bkt", "auto", "ak", "sk")
                .with_path_style(true)
                .with_sse_c_key(key2)
                .with_sse_c_allow_legacy_unencrypted_reads(true),
        )
        .unwrap();

        // 1. Pre-existing legacy unencrypted object
        plain_store.put("legacy.seg", b"legacy-payload-12345").unwrap();

        // 2. New SSE-C single-part + multipart objects
        ssec_strict.put("enc.seg", b"secret-0123").unwrap();
        ssec_strict
            .put("mp.seg", b"multipart-encrypted-segment-bytes!")
            .unwrap();

        // 3. Matching key reads HEAD, get_all, get_range, download_to_path cleanly
        assert_eq!(ssec_strict.head("enc.seg").unwrap().size, 11);
        assert_eq!(ssec_strict.get_all("enc.seg").unwrap(), b"secret-0123");
        assert_eq!(ssec_strict.get_range("enc.seg", 7, 4).unwrap(), b"0123");
        assert_eq!(
            ssec_strict.get_all("mp.seg").unwrap(),
            b"multipart-encrypted-segment-bytes!"
        );
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let (dl_bytes, _) = ssec_strict.download_to_path("enc.seg", tmp.path()).unwrap();
        assert_eq!(dl_bytes, 11);
        assert_eq!(std::fs::read(tmp.path()).unwrap(), b"secret-0123");

        // 4. Stolen R2 key WITHOUT enclave SSE-C key cannot read encrypted objects!
        assert!(plain_store.get_all("enc.seg").is_err());
        assert!(plain_store.head("enc.seg").is_err());
        assert!(plain_store.get_range("enc.seg", 0, 4).is_err());

        // 5. Wrong enclave key gets 403 and NEVER falls back even with legacy fallback enabled!
        assert!(ssec_wrong_key.get_all("enc.seg").is_err());
        assert!(ssec_wrong_key.head("enc.seg").is_err());
        assert!(ssec_wrong_key.get_range("enc.seg", 0, 4).is_err());
        assert!(ssec_wrong_key.download_to_path("enc.seg", tmp.path()).is_err());

        // 6. Strict mode refuses legacy unencrypted objects; compat mode reads them seamlessly!
        assert!(ssec_strict.get_all("legacy.seg").is_err());
        assert!(ssec_strict.head("legacy.seg").is_err());
        assert_eq!(ssec_compat.head("legacy.seg").unwrap().size, 20);
        assert_eq!(ssec_compat.get_all("legacy.seg").unwrap(), b"legacy-payload-12345");
        assert_eq!(ssec_compat.get_range("legacy.seg", 7, 7).unwrap(), b"payload");
        let (legacy_dl, _) = ssec_compat
            .download_to_path("legacy.seg", tmp.path())
            .unwrap();
        assert_eq!(legacy_dl, 20);
        assert_eq!(std::fs::read(tmp.path()).unwrap(), b"legacy-payload-12345");

        // 7. Verify CompleteMultipartUpload did NOT carry SSE-C headers while UploadPart DID
        let recs = recorded_headers.lock().unwrap();
        let complete_req = recs
            .iter()
            .find(|(m, t, _)| m == "POST" && t.contains("uploadId="))
            .expect("CompleteMultipartUpload recorded");
        assert!(!complete_req
            .2
            .contains_key("x-amz-server-side-encryption-customer-key"));

        stop.store(true, Ordering::Release);
        let _ = srv.join();
    }

    #[test]
    #[ignore = "requires live NANO_LIVE_R2_* credentials (endpoint, bucket, access_key_id, secret_access_key)"]
    fn test_s3_sse_c_live_cloudflare_r2_roundtrip() {
        let endpoint = std::env::var("NANO_LIVE_R2_ENDPOINT").expect("NANO_LIVE_R2_ENDPOINT");
        let bucket = std::env::var("NANO_LIVE_R2_BUCKET").expect("NANO_LIVE_R2_BUCKET");
        let ak = std::env::var("NANO_LIVE_R2_ACCESS_KEY_ID").expect("NANO_LIVE_R2_ACCESS_KEY_ID");
        let sk = std::env::var("NANO_LIVE_R2_SECRET_ACCESS_KEY")
            .expect("NANO_LIVE_R2_SECRET_ACCESS_KEY");

        let master = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let key_a = S3SseCustomerKey::derive_enclave_hkdf(master, "live-enclave-a").unwrap();
        let key_b = S3SseCustomerKey::derive_enclave_hkdf(master, "live-enclave-b").unwrap();

        let plain = S3CompatObjectStore::new(
            S3Config::new(&endpoint, &bucket, "auto", &ak, &sk).with_path_style(true),
        )
        .unwrap();
        let ssec_a = S3CompatObjectStore::new(
            S3Config::new(&endpoint, &bucket, "auto", &ak, &sk)
                .with_path_style(true)
                .with_sse_c_key(key_a.clone())
                .with_multipart_threshold_bytes(5 * 1024 * 1024)
                .with_multipart_part_size_bytes(5 * 1024 * 1024),
        )
        .unwrap();
        let ssec_a_compat = S3CompatObjectStore::new(
            S3Config::new(&endpoint, &bucket, "auto", &ak, &sk)
                .with_path_style(true)
                .with_sse_c_key(key_a)
                .with_sse_c_allow_legacy_unencrypted_reads(true),
        )
        .unwrap();
        let ssec_b_compat = S3CompatObjectStore::new(
            S3Config::new(&endpoint, &bucket, "auto", &ak, &sk)
                .with_path_style(true)
                .with_sse_c_key(key_b)
                .with_sse_c_allow_legacy_unencrypted_reads(true),
        )
        .unwrap();

        // 1. Pre-upgrade legacy unencrypted object
        let legacy_payload = b"live-r2-legacy-unencrypted-segment-v271";
        plain.put("live/legacy.seg", legacy_payload).unwrap();

        // 2. Single-part SSE-C object
        let enc_payload = b"live-r2-ssec-encrypted-segment-v272";
        ssec_a.put("live/enc.seg", enc_payload).unwrap();

        // 3. Multipart (>5 MiB) SSE-C object (2 real R2 parts: 5 MiB + 512 KiB)
        let mp_len = 5 * 1024 * 1024 + 512 * 1024;
        let mp_payload: Vec<u8> = (0..mp_len).map(|i| (i % 251) as u8).collect();
        ssec_a.put("live/mp.seg", &mp_payload).unwrap();

        // 4. Matching enclave key reads single-part, range, download_to_path, and multipart
        assert_eq!(ssec_a.head("live/enc.seg").unwrap().size, enc_payload.len() as u64);
        assert_eq!(ssec_a.get_all("live/enc.seg").unwrap(), enc_payload);
        assert_eq!(ssec_a.get_range("live/enc.seg", 8, 4).unwrap(), b"ssec");
        assert_eq!(ssec_a.head("live/mp.seg").unwrap().size, mp_len as u64);
        assert_eq!(
            ssec_a.get_range("live/mp.seg", 5 * 1024 * 1024 - 8, 16).unwrap(),
            &mp_payload[5 * 1024 * 1024 - 8..5 * 1024 * 1024 + 8]
        );
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let (dl_bytes, _) = ssec_a.download_to_path("live/enc.seg", tmp.path()).unwrap();
        assert_eq!(dl_bytes, enc_payload.len() as u64);
        assert_eq!(std::fs::read(tmp.path()).unwrap(), enc_payload);

        // 5. Stolen R2 token WITHOUT SSE-C key CANNOT read encrypted objects!
        assert!(plain.head("live/enc.seg").is_err());
        assert!(plain.get_all("live/enc.seg").is_err());
        assert!(plain.get_range("live/enc.seg", 0, 8).is_err());
        assert!(plain.get_range("live/mp.seg", 0, 8).is_err());

        // 6. Wrong enclave key gets 403 and NEVER falls back even with legacy fallback enabled!
        assert!(ssec_b_compat.head("live/enc.seg").is_err());
        assert!(ssec_b_compat.get_all("live/enc.seg").is_err());
        assert!(ssec_b_compat.get_range("live/enc.seg", 0, 8).is_err());
        assert!(ssec_b_compat.download_to_path("live/enc.seg", tmp.path()).is_err());

        // 7. Strict SSE-C refuses legacy unencrypted object; compat mode reads it seamlessly!
        assert!(ssec_a.head("live/legacy.seg").is_err());
        assert!(ssec_a.get_all("live/legacy.seg").is_err());
        assert_eq!(
            ssec_a_compat.head("live/legacy.seg").unwrap().size,
            legacy_payload.len() as u64
        );
        assert_eq!(ssec_a_compat.get_all("live/legacy.seg").unwrap(), legacy_payload);
        assert_eq!(ssec_a_compat.get_range("live/legacy.seg", 8, 6).unwrap(), b"legacy");
        let (legacy_dl, _) = ssec_a_compat
            .download_to_path("live/legacy.seg", tmp.path())
            .unwrap();
        assert_eq!(legacy_dl, legacy_payload.len() as u64);
        assert_eq!(std::fs::read(tmp.path()).unwrap(), legacy_payload);

        // 8. Cleanup all test objects
        ssec_a.delete("live/enc.seg").unwrap();
        ssec_a.delete("live/mp.seg").unwrap();
        plain.delete("live/legacy.seg").unwrap();
    }
}
