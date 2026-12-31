// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bounded archive decompression for lookup table uploads and scheduled feeds.
//!
//! Transparently detects and safely extracts `.zip` and `.gz` payloads while
//! passing uncompressed data through untouched with zero copies.
//!
//! Security invariants:
//! - O(1) ZIP EOCD / ZIP64 EOCD preflight checks entry count (`<= 64`) and
//!   central-directory size (`<= 1 MiB`) BEFORE `ZipArchive::new` allocates any
//!   central-directory structures.
//! - Rejects duplicate entry names, overlapping entries, encrypted entries,
//!   Unix non-regular/non-directory file modes (symlinks, FIFOs, devices, sockets),
//!   non-UTF-8 names, absolute paths, Windows drive letters / colons, backslashes,
//!   NUL / ASCII control characters, `..` components, and `enclosed_name().is_none()`.
//! - Opens selected entries with `ZipReadOptions::new().enforce_header_consistency(true)`.
//! - Enforces hard streaming byte cap (`max_decompressed_bytes`) without trusting
//!   declared header sizes alone, plus a distinct `SuspiciousCompressionRatio` guard
//!   above `MIN_RATIO_CHECK_BYTES`.
//! - Ignores directories, `__MACOSX/*`, and dotfiles (`.DS_Store`, `._*`).
//! - Prefers the first regular entry matching `expected_format`, falling back
//!   to the sole regular non-hidden file; rejects ambiguous multi-file archives.

use std::borrow::Cow;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::Component;

use flate2::read::MultiGzDecoder;
use thiserror::Error;
use zip::read::ZipReadOptions;

use super::parser::FileFormat;
use super::service::MAX_FILE_SIZE;

/// Maximum number of central-directory entries accepted in a ZIP archive
/// (anti-zip-bomb directory flood).
pub const MAX_ZIP_ENTRIES: usize = 64;

/// Maximum central-directory size accepted during O(1) EOCD preflight (`1 MiB`).
pub const MAX_ZIP_CENTRAL_DIR_BYTES: u64 = 1024 * 1024;

/// Decompression ratio guard threshold (bytes). Only checked once output
/// reaches this size so small repetitive CSV/JSON test fixtures are never
/// falsely rejected while multi-megabyte zero-bombs fail early.
const MIN_RATIO_CHECK_BYTES: usize = 4 * 1024 * 1024;

/// Maximum allowed decompressed-to-compressed ratio above `MIN_RATIO_CHECK_BYTES`.
const MAX_DECOMPRESSION_RATIO: u64 = 200;

const ZIP_MAGIC_LOCAL_FILE: &[u8; 4] = b"PK\x03\x04";
const ZIP_MAGIC_EMPTY: &[u8; 4] = b"PK\x05\x06";
const ZIP_MAGIC_SPANNED: &[u8; 4] = b"PK\x07\x08";
const ZIP_CDFH_SIG: &[u8; 4] = b"PK\x01\x02";
const ZIP_EOCD_SIG: &[u8; 4] = b"PK\x05\x06";
const ZIP64_EOCD_LOCATOR_SIG: &[u8; 4] = b"PK\x06\x07";
const ZIP64_EOCD_SIG: &[u8; 4] = b"PK\x06\x06";
const GZIP_MAGIC: &[u8; 2] = &[0x1f, 0x8b];

#[derive(Error, Debug)]
pub enum ArchiveError {
    #[error("Decompressed payload exceeds maximum allowed size of {limit} bytes")]
    DecompressedTooLarge { limit: usize },

    #[error("Archive decompression ratio ({decompressed} bytes from {compressed} compressed bytes) exceeds maximum allowed ratio ({max_ratio}:1)")]
    SuspiciousCompressionRatio {
        compressed: u64,
        decompressed: usize,
        max_ratio: u64,
    },

    #[error("Archive contains no extractable regular files")]
    EmptyArchive,

    #[error("ZIP archive contains {count} entries, exceeding maximum of {max}")]
    TooManyEntries { count: usize, max: usize },

    #[error("Encrypted ZIP entry '{0}' is not supported")]
    EncryptedEntry(String),

    #[error("ZIP entry '{0}' contains an unsafe path")]
    PathTraversal(String),

    #[error("ZIP entry '{0}' is a symlink, which is not allowed")]
    SymlinkEntry(String),

    #[error("ZIP archive contains {count} regular files with no entry matching expected {expected} format")]
    AmbiguousArchive { count: usize, expected: &'static str },

    #[error("Invalid archive: {0}")]
    InvalidArchive(String),
}

/// Returns `true` when `content` starts with ZIP magic bytes (`PK\x03\x04`,
/// empty archive `PK\x05\x06`, or spanned `PK\x07\x08`).
pub fn is_zip(content: &[u8]) -> bool {
    content.len() >= 4
        && (content.starts_with(ZIP_MAGIC_LOCAL_FILE)
            || content.starts_with(ZIP_MAGIC_EMPTY)
            || content.starts_with(ZIP_MAGIC_SPANNED))
}

/// Returns `true` when `content` starts with GZIP magic bytes (`\x1f\x8b`).
pub fn is_gzip(content: &[u8]) -> bool {
    content.len() >= 2 && content.starts_with(GZIP_MAGIC)
}

/// Returns `true` when `content` starts with supported ZIP or GZIP magic bytes.
pub fn is_archive(content: &[u8]) -> bool {
    is_zip(content) || is_gzip(content)
}

/// Expected lowercase file extensions for a [`FileFormat`].
pub fn extensions_for_file_format(format: FileFormat) -> &'static [&'static str] {
    match format {
        FileFormat::Csv => &["csv", "tsv", "txt"],
        FileFormat::Json => &["json"],
        FileFormat::Ndjson => &["ndjson", "jsonl"],
    }
}

/// O(1) ZIP EOCD / ZIP64 EOCD preflight check run BEFORE [`open_zip_archive_strict`]
/// allocates any central-directory vectors.
///
/// Mirrors `zip-9.5.1`'s `may_be_zip64()` and abutting-central-directory invariants so
/// the downstream `ZipArchive` (opened with `ArchiveOffset::Known(0)`) is locked to the
/// exact EOCD/CDFH validated here and cannot fall back to an earlier flooded EOCD or
/// ignore a decoy ZIP64 locator. Rewinds `reader` to byte 0 on success.
pub fn preflight_zip_reader<R: Read + Seek>(reader: &mut R) -> Result<(), ArchiveError> {
    let file_len = reader
        .seek(SeekFrom::End(0))
        .map_err(|e| ArchiveError::InvalidArchive(format!("seek ZIP end: {e}")))?;
    if file_len < 22 {
        return Err(ArchiveError::InvalidArchive(
            "truncated ZIP archive (smaller than 22-byte EOCD)".to_string(),
        ));
    }

    // Standard EOCD is 22 bytes + up to 65,535-byte trailing comment.
    let tail_len = file_len.min(65_557) as usize;
    let tail_start = file_len - tail_len as u64;
    reader
        .seek(SeekFrom::Start(tail_start))
        .map_err(|e| ArchiveError::InvalidArchive(format!("seek ZIP tail: {e}")))?;
    let mut tail = vec![0u8; tail_len];
    reader
        .read_exact(&mut tail)
        .map_err(|e| ArchiveError::InvalidArchive(format!("read ZIP tail: {e}")))?;

    // Locate the right-most valid EOCD (`PK\x05\x06`) whose comment reaches EOF.
    let mut eocd_rel: Option<usize> = None;
    for pos in (0..=tail.len().saturating_sub(22)).rev() {
        if &tail[pos..pos + 4] == ZIP_EOCD_SIG {
            let comment_len = u16::from_le_bytes([tail[pos + 20], tail[pos + 21]]) as usize;
            if pos + 22 + comment_len == tail.len() {
                eocd_rel = Some(pos);
                break;
            }
        }
    }
    let eocd_rel = eocd_rel.ok_or_else(|| {
        ArchiveError::InvalidArchive("missing ZIP end-of-central-directory record".to_string())
    })?;
    // Reject any trailing `PK\x05\x06` signature embedded inside the EOCD comment so
    // `zip`'s relaxed (`<= file_len`) backwards scan always selects this exact EOCD first.
    if tail[eocd_rel + 4..]
        .windows(4)
        .any(|w| w == ZIP_EOCD_SIG)
    {
        return Err(ArchiveError::InvalidArchive(
            "ambiguous EOCD signature inside ZIP comment".to_string(),
        ));
    }
    let eocd = &tail[eocd_rel..eocd_rel + 22];
    let eocd_abs = tail_start + eocd_rel as u64;

    let disk_num = u16::from_le_bytes([eocd[4], eocd[5]]);
    let cd_disk = u16::from_le_bytes([eocd[6], eocd[7]]);
    let entries_disk = u16::from_le_bytes([eocd[8], eocd[9]]);
    let entries_total = u16::from_le_bytes([eocd[10], eocd[11]]);
    let cd_size = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]) as u64;
    let cd_offset = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]) as u64;

    // Match `zip-9.5.1` `Zip32CentralDirectoryEnd::may_be_zip64()` exactly:
    // ZIP64 metadata is ONLY consulted when `entries_total`, `cd_size`, or `cd_offset`
    // holds a ZIP64 sentinel value.
    let zip32_may_be_zip64 =
        entries_total == u16::MAX || cd_size == u32::MAX as u64 || cd_offset == u32::MAX as u64;
    let has_any_zip64_sentinel =
        zip32_may_be_zip64 || disk_num == u16::MAX || cd_disk == u16::MAX || entries_disk == u16::MAX;

    if zip32_may_be_zip64 {
        // Require an immediately preceding 20-byte ZIP64 EOCD locator (`PK\x06\x07`).
        if eocd_abs < 20 {
            return Err(ArchiveError::InvalidArchive(
                "ZIP64 sentinel present without valid ZIP64 EOCD locator".to_string(),
            ));
        }
        let loc_abs = eocd_abs - 20;
        let mut loc = [0u8; 20];
        if loc_abs >= tail_start {
            let rel = (loc_abs - tail_start) as usize;
            loc.copy_from_slice(&tail[rel..rel + 20]);
        } else {
            reader
                .seek(SeekFrom::Start(loc_abs))
                .map_err(|e| ArchiveError::InvalidArchive(format!("seek ZIP64 locator: {e}")))?;
            reader
                .read_exact(&mut loc)
                .map_err(|e| ArchiveError::InvalidArchive(format!("read ZIP64 locator: {e}")))?;
        }
        if &loc[0..4] != ZIP64_EOCD_LOCATOR_SIG {
            return Err(ArchiveError::InvalidArchive(
                "ZIP64 sentinel present without valid ZIP64 EOCD locator".to_string(),
            ));
        }

        let loc_disk = u32::from_le_bytes([loc[4], loc[5], loc[6], loc[7]]);
        let z64_offset = u64::from_le_bytes(loc[8..16].try_into().unwrap());
        let total_disks = u32::from_le_bytes([loc[16], loc[17], loc[18], loc[19]]);
        if loc_disk != 0 || total_disks > 1 {
            return Err(ArchiveError::InvalidArchive(
                "multi-disk ZIP64 archives are not supported".to_string(),
            ));
        }
        if z64_offset >= loc_abs || z64_offset.checked_add(56).is_none_or(|end| end > loc_abs) {
            return Err(ArchiveError::InvalidArchive(
                "invalid ZIP64 EOCD offset".to_string(),
            ));
        }
        reader
            .seek(SeekFrom::Start(z64_offset))
            .map_err(|e| ArchiveError::InvalidArchive(format!("seek ZIP64 EOCD: {e}")))?;
        let mut z64 = [0u8; 56];
        reader
            .read_exact(&mut z64)
            .map_err(|e| ArchiveError::InvalidArchive(format!("read ZIP64 EOCD: {e}")))?;
        if &z64[0..4] != ZIP64_EOCD_SIG {
            return Err(ArchiveError::InvalidArchive(
                "invalid ZIP64 EOCD signature".to_string(),
            ));
        }
        let z64_record_size = u64::from_le_bytes(z64[4..12].try_into().unwrap());
        // Matches `zip-9.5.1` `find_central_directory.rs:348`:
        // `z64.record_size + RECORD_OVERHEAD (12) == expected_length (loc_abs - z64_offset)`.
        if z64_record_size.checked_add(12) != Some(loc_abs - z64_offset) {
            return Err(ArchiveError::InvalidArchive(
                "inconsistent ZIP64 EOCD record size".to_string(),
            ));
        }
        let z64_disk = u32::from_le_bytes([z64[16], z64[17], z64[18], z64[19]]);
        let z64_cd_disk = u32::from_le_bytes([z64[20], z64[21], z64[22], z64[23]]);
        if z64_disk != 0 || z64_cd_disk != 0 {
            return Err(ArchiveError::InvalidArchive(
                "multi-disk ZIP64 archives are not supported".to_string(),
            ));
        }
        let z64_entries_disk = u64::from_le_bytes(z64[24..32].try_into().unwrap());
        let z64_entries_total = u64::from_le_bytes(z64[32..40].try_into().unwrap());
        if z64_entries_disk != z64_entries_total {
            return Err(ArchiveError::InvalidArchive(
                "multi-disk ZIP64 archives are not supported".to_string(),
            ));
        }
        if z64_entries_total > MAX_ZIP_ENTRIES as u64 {
            return Err(ArchiveError::TooManyEntries {
                count: usize::try_from(z64_entries_total).unwrap_or(usize::MAX),
                max: MAX_ZIP_ENTRIES,
            });
        }
        let z64_cd_size = u64::from_le_bytes(z64[40..48].try_into().unwrap());
        let z64_cd_offset = u64::from_le_bytes(z64[48..56].try_into().unwrap());
        if z64_cd_size > MAX_ZIP_CENTRAL_DIR_BYTES {
            return Err(ArchiveError::InvalidArchive(format!(
                "ZIP64 central directory ({z64_cd_size} bytes) exceeds maximum of {MAX_ZIP_CENTRAL_DIR_BYTES} bytes"
            )));
        }
        if z64_cd_offset.checked_add(z64_cd_size) != Some(z64_offset) {
            return Err(ArchiveError::InvalidArchive(
                "ZIP64 central directory does not abut ZIP64 EOCD".to_string(),
            ));
        }
        if z64_entries_total == 0 {
            if z64_cd_size != 0 {
                return Err(ArchiveError::InvalidArchive(
                    "empty ZIP64 archive has non-zero central directory size".to_string(),
                ));
            }
        } else {
            if z64_cd_size < z64_entries_total.saturating_mul(46) {
                return Err(ArchiveError::InvalidArchive(
                    "ZIP64 central directory is too small for declared entry count".to_string(),
                ));
            }
            verify_cdfh_magic_at(reader, z64_cd_offset)?;
        }
    } else if has_any_zip64_sentinel {
        // E.g. `disk_num == u16::MAX` or `cd_disk == u16::MAX` without `may_be_zip64()`.
        return Err(ArchiveError::InvalidArchive(
            "invalid ZIP64 sentinel in ZIP32 EOCD".to_string(),
        ));
    } else {
        if disk_num != 0 || cd_disk != 0 || entries_disk != entries_total {
            return Err(ArchiveError::InvalidArchive(
                "multi-disk ZIP archives are not supported".to_string(),
            ));
        }
        let count = entries_total as usize;
        if count > MAX_ZIP_ENTRIES {
            return Err(ArchiveError::TooManyEntries {
                count,
                max: MAX_ZIP_ENTRIES,
            });
        }
        if cd_size > MAX_ZIP_CENTRAL_DIR_BYTES {
            return Err(ArchiveError::InvalidArchive(format!(
                "ZIP central directory ({cd_size} bytes) exceeds maximum of {MAX_ZIP_CENTRAL_DIR_BYTES} bytes"
            )));
        }
        if entries_total == 0 {
            if cd_offset > eocd_abs || cd_size != 0 {
                return Err(ArchiveError::InvalidArchive(
                    "empty ZIP archive has invalid central directory bounds".to_string(),
                ));
            }
        } else {
            if cd_size < (entries_total as u64).saturating_mul(46) {
                return Err(ArchiveError::InvalidArchive(
                    "ZIP central directory is too small for declared entry count".to_string(),
                ));
            }
            // Enforce abutting central directory (`central_directory_abuts_end() == true`)
            // so `zip` will NEVER fall back past this EOCD to an earlier flooded EOCD.
            if cd_offset.checked_add(cd_size) != Some(eocd_abs) {
                return Err(ArchiveError::InvalidArchive(
                    "ZIP central directory does not abut EOCD".to_string(),
                ));
            }
            verify_cdfh_magic_at(reader, cd_offset)?;
        }
    }

    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| ArchiveError::InvalidArchive(format!("rewind ZIP archive: {e}")))?;
    Ok(())
}

fn verify_cdfh_magic_at<R: Read + Seek>(reader: &mut R, offset: u64) -> Result<(), ArchiveError> {
    reader
        .seek(SeekFrom::Start(offset))
        .map_err(|e| ArchiveError::InvalidArchive(format!("seek ZIP central directory: {e}")))?;
    let mut sig = [0u8; 4];
    reader
        .read_exact(&mut sig)
        .map_err(|e| ArchiveError::InvalidArchive(format!("read ZIP central directory magic: {e}")))?;
    if &sig != ZIP_CDFH_SIG {
        return Err(ArchiveError::InvalidArchive(
            "missing central directory file header signature at declared offset".to_string(),
        ));
    }
    Ok(())
}

/// Open a preflight-validated ZIP archive pinned at `ArchiveOffset::Known(0)` so
/// `zip` cannot auto-detect a shifted prefix offset or bypass [`preflight_zip_reader`].
pub fn open_zip_archive_strict<R: Read + Seek>(
    reader: R,
) -> Result<zip::ZipArchive<R>, ArchiveError> {
    zip::ZipArchive::with_config(
        zip::read::Config {
            archive_offset: zip::read::ArchiveOffset::Known(0),
        },
        reader,
    )
    .map_err(|e| ArchiveError::InvalidArchive(e.to_string()))
}

/// Convenience wrapper for [`preflight_zip_reader`] on an in-memory slice.
pub fn preflight_zip_bytes(content: &[u8]) -> Result<(), ArchiveError> {
    let mut cursor = Cursor::new(content);
    preflight_zip_reader(&mut cursor)
}

/// Validate a raw ZIP entry name against every traversal/escape class, including
/// absolute paths and Windows drive prefixes that `zip::ZipFile::enclosed_name`
/// may silently strip at depth 0.
fn validate_zip_entry_name(raw_name: &str) -> Result<(), ArchiveError> {
    if raw_name.is_empty()
        || raw_name.starts_with('/')
        || raw_name.contains('\\')
        || raw_name.contains('\0')
        || raw_name.contains(':')
        || raw_name.bytes().any(|b| b < 0x20 || b == 0x7f)
        || raw_name.split('/').any(|seg| seg == "..")
    {
        return Err(ArchiveError::PathTraversal(raw_name.to_string()));
    }
    Ok(())
}

/// Validate every entry in `archive` and select the single regular file index
/// to extract.
///
/// Shared by both [`decompress_bounded`] (lookup uploads / scheduled fetches)
/// and the declarative `BulkFeed` engine (`compression: zip`) so security
/// invariants never drift.
pub fn select_zip_entry<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    expected_extensions: &[&str],
    expected_label: &'static str,
) -> Result<usize, ArchiveError> {
    let total = archive.len();
    if total == 0 {
        return Err(ArchiveError::EmptyArchive);
    }
    if total > MAX_ZIP_ENTRIES {
        return Err(ArchiveError::TooManyEntries {
            count: total,
            max: MAX_ZIP_ENTRIES,
        });
    }
    if archive.has_duplicate_names() {
        return Err(ArchiveError::InvalidArchive(
            "ZIP archive contains duplicate entry names".to_string(),
        ));
    }
    if archive.has_overlapping_entries().unwrap_or(true) {
        return Err(ArchiveError::InvalidArchive(
            "ZIP archive contains overlapping entries".to_string(),
        ));
    }

    let mut candidates: Vec<(usize, Option<String>)> = Vec::new();

    for idx in 0..total {
        // `by_index_raw` inspects central-directory & local metadata even for
        // encrypted entries so we can surface `EncryptedEntry` explicitly.
        let file = archive
            .by_index_raw(idx)
            .map_err(|e| ArchiveError::InvalidArchive(e.to_string()))?;

        let raw_name = file
            .name()
            .map(Cow::into_owned)
            .map_err(|_| ArchiveError::PathTraversal("<non-utf8 entry name>".to_string()))?;

        if file.encrypted() {
            return Err(ArchiveError::EncryptedEntry(raw_name));
        }

        if file.is_symlink() {
            return Err(ArchiveError::SymlinkEntry(raw_name));
        }

        // Enforce Unix file-type bits when present in external file attributes:
        // reject symlinks (`0o120000`), FIFOs, device nodes, and sockets.
        if let Some(mode) = file.unix_mode() {
            let file_type = mode & 0o170000;
            if file_type != 0 {
                if file.is_dir() {
                    if file_type != 0o040000 {
                        return Err(ArchiveError::InvalidArchive(format!(
                            "ZIP directory entry '{raw_name}' has invalid Unix mode 0o{mode:o}"
                        )));
                    }
                } else if file_type == 0o120000 {
                    return Err(ArchiveError::SymlinkEntry(raw_name));
                } else if file_type != 0o100000 {
                    return Err(ArchiveError::InvalidArchive(format!(
                        "ZIP entry '{raw_name}' is not a regular file (Unix mode 0o{mode:o})"
                    )));
                }
            }
        }

        validate_zip_entry_name(&raw_name)?;

        let Some(enclosed) = file.enclosed_name() else {
            return Err(ArchiveError::PathTraversal(raw_name));
        };

        if file.is_dir() {
            continue;
        }

        // Skip macOS archive metadata (`__MACOSX/*`) and hidden dotfiles (`.DS_Store`, `._*`).
        let is_macosx = enclosed
            .components()
            .any(|c| matches!(c, Component::Normal(part) if part == "__MACOSX"));
        if is_macosx {
            continue;
        }
        let is_dotfile = enclosed
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with('.'));
        if is_dotfile {
            continue;
        }

        let ext = enclosed
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        candidates.push((idx, ext));
    }

    if candidates.is_empty() {
        return Err(ArchiveError::EmptyArchive);
    }

    if !expected_extensions.is_empty() {
        if let Some((idx, _)) = candidates.iter().find(|(_, ext)| {
            ext.as_deref()
                .is_some_and(|e| expected_extensions.contains(&e))
        }) {
            return Ok(*idx);
        }
    }

    if candidates.len() == 1 {
        return Ok(candidates[0].0);
    }

    Err(ArchiveError::AmbiguousArchive {
        count: candidates.len(),
        expected: expected_label,
    })
}

/// Open a validated ZIP entry enforcing local-header / central-directory consistency.
pub fn open_zip_entry_strict<'a, R: Read + Seek>(
    archive: &'a mut zip::ZipArchive<R>,
    idx: usize,
) -> Result<zip::read::ZipFile<'a, R>, ArchiveError> {
    archive
        .by_index_with_options(idx, ZipReadOptions::new().enforce_header_consistency(true))
        .map_err(|e| match e {
            zip::result::ZipError::UnsupportedArchive(msg)
                if msg.to_ascii_lowercase().contains("password")
                    || msg.to_ascii_lowercase().contains("encrypt") =>
            {
                ArchiveError::EncryptedEntry(format!("entry #{idx}"))
            }
            other => ArchiveError::InvalidArchive(other.to_string()),
        })
}

/// Transparently decompress a ZIP or GZIP payload with strict bounded reads,
/// or borrow uncompressed content untouched with zero copies.
pub fn decompress_bounded<'a>(
    content: &'a [u8],
    expected_format: FileFormat,
    max_decompressed_bytes: usize,
) -> Result<Cow<'a, [u8]>, ArchiveError> {
    decompress_bounded_with_extensions(
        content,
        extensions_for_file_format(expected_format),
        expected_format.as_str(),
        max_decompressed_bytes,
    )
}

/// Variant of [`decompress_bounded`] for upload paths where the caller may omit
/// an explicit `FileFormat` and rely on content auto-detection after extraction.
pub fn decompress_bounded_auto<'a>(
    content: &'a [u8],
    expected_format: Option<FileFormat>,
    max_decompressed_bytes: usize,
) -> Result<Cow<'a, [u8]>, ArchiveError> {
    match expected_format {
        Some(fmt) => decompress_bounded(content, fmt, max_decompressed_bytes),
        None => decompress_bounded_with_extensions(
            content,
            &["csv", "tsv", "txt", "json", "ndjson", "jsonl"],
            "data",
            max_decompressed_bytes,
        ),
    }
}

/// Stream-extract up to `max_preview_bytes` of a `.zip` or `.gz` payload for
/// upload preview without materializing the full uncompressed file in memory.
///
/// When `allow_truncated_gzip_eof` is `false` (i.e. the caller buffered the full
/// compressed `.gz` upload without hitting the preview archive cap), unexpected EOF
/// in a corrupt `.gz` stream fails closed with [`ArchiveError::InvalidArchive`]
/// instead of silently returning partial bytes.
///
/// Returns `Ok(None)` when `content` is not a supported archive (plain text).
/// Returns `Ok(Some((prefix_bytes, estimated_uncompressed_total_bytes, was_truncated)))`
/// for ZIP/GZIP archives, with any split trailing UTF-8 sequence trimmed when truncated.
pub fn decompress_preview_prefix(
    content: &[u8],
    expected_format: Option<FileFormat>,
    max_preview_bytes: usize,
    allow_truncated_gzip_eof: bool,
) -> Result<Option<(Vec<u8>, usize, bool)>, ArchiveError> {
    if !is_archive(content) {
        return Ok(None);
    }
    let (exts, label) = match expected_format {
        Some(fmt) => (extensions_for_file_format(fmt), fmt.as_str()),
        None => (&["csv", "tsv", "txt", "json", "ndjson", "jsonl"][..], "data"),
    };

    if is_zip(content) {
        preflight_zip_bytes(content)?;
        let mut archive = open_zip_archive_strict(Cursor::new(content))?;
        let idx = select_zip_entry(&mut archive, exts, label)?;
        let mut entry = open_zip_entry_strict(&mut archive, idx)?;
        if entry.size() > MAX_FILE_SIZE as u64 {
            return Err(ArchiveError::DecompressedTooLarge {
                limit: MAX_FILE_SIZE,
            });
        }
        let compressed_basis = if entry.compressed_size() > 0 {
            entry.compressed_size()
        } else {
            content.len() as u64
        }
        .max(1);
        let (mut buf, was_truncated) =
            read_preview_bounded(&mut entry, max_preview_bytes, compressed_basis, false)?;
        if was_truncated {
            trim_incomplete_utf8_tail(&mut buf);
        }
        let estimated_total = if was_truncated {
            usize::try_from(entry.size())
                .unwrap_or(MAX_FILE_SIZE)
                .max(buf.len())
        } else {
            buf.len()
        };
        Ok(Some((buf, estimated_total, was_truncated)))
    } else {
        // GZIP is streamable from byte 0; allow truncated EOF ONLY when the caller
        // actually truncated the compressed stream at the preview archive cap.
        let mut decoder = MultiGzDecoder::new(Cursor::new(content));
        let compressed_basis = (content.len() as u64).max(1);
        let (mut buf, was_truncated) = read_preview_bounded(
            &mut decoder,
            max_preview_bytes,
            compressed_basis,
            allow_truncated_gzip_eof,
        )?;
        if was_truncated {
            trim_incomplete_utf8_tail(&mut buf);
        }
        let estimated_total = if was_truncated {
            buf.len().max(content.len())
        } else {
            buf.len()
        };
        Ok(Some((buf, estimated_total, was_truncated)))
    }
}

fn trim_incomplete_utf8_tail(buf: &mut Vec<u8>) {
    if let Err(err) = std::str::from_utf8(buf) {
        if err.error_len().is_none() {
            buf.truncate(err.valid_up_to());
        }
    }
}

fn read_preview_bounded<R: Read>(
    reader: &mut R,
    max_preview_bytes: usize,
    compressed_basis_bytes: u64,
    allow_truncated_eof: bool,
) -> Result<(Vec<u8>, bool), ArchiveError> {
    if max_preview_bytes == 0 {
        return Err(ArchiveError::DecompressedTooLarge { limit: 0 });
    }
    let mut out = Vec::with_capacity(max_preview_bytes.min(64 * 1024));
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let n = match reader.read(&mut chunk) {
            Ok(0) => return Ok((out, false)),
            Ok(n) => n,
            Err(e)
                if allow_truncated_eof
                    && e.kind() == std::io::ErrorKind::UnexpectedEof
                    && !out.is_empty() =>
            {
                return Ok((out, true));
            }
            Err(e) => return Err(ArchiveError::InvalidArchive(e.to_string())),
        };

        let next_total = out.len().saturating_add(n);
        if next_total >= MIN_RATIO_CHECK_BYTES
            && (next_total as u64) > compressed_basis_bytes.saturating_mul(MAX_DECOMPRESSION_RATIO)
        {
            return Err(ArchiveError::SuspiciousCompressionRatio {
                compressed: compressed_basis_bytes,
                decompressed: next_total,
                max_ratio: MAX_DECOMPRESSION_RATIO,
            });
        }

        if next_total > max_preview_bytes {
            let remaining = max_preview_bytes.saturating_sub(out.len());
            out.extend_from_slice(&chunk[..remaining]);
            return Ok((out, true));
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

fn decompress_bounded_with_extensions<'a>(
    content: &'a [u8],
    expected_extensions: &[&str],
    expected_label: &'static str,
    max_decompressed_bytes: usize,
) -> Result<Cow<'a, [u8]>, ArchiveError> {
    if is_zip(content) {
        preflight_zip_bytes(content)?;
        let mut archive = open_zip_archive_strict(Cursor::new(content))?;
        let idx = select_zip_entry(&mut archive, expected_extensions, expected_label)?;
        let mut entry = open_zip_entry_strict(&mut archive, idx)?;

        // Fast reject on honest oversized headers, but NEVER trust `entry.size()`
        // alone — `read_bounded_with_ratio` enforces the hard byte cap on every chunk.
        if entry.size() > max_decompressed_bytes as u64 {
            return Err(ArchiveError::DecompressedTooLarge {
                limit: max_decompressed_bytes,
            });
        }
        let compressed_basis = if entry.compressed_size() > 0 {
            entry.compressed_size()
        } else {
            content.len() as u64
        }
        .max(1);
        let out = read_bounded_with_ratio(&mut entry, max_decompressed_bytes, compressed_basis)?;
        Ok(Cow::Owned(out))
    } else if is_gzip(content) {
        let mut decoder = MultiGzDecoder::new(Cursor::new(content));
        let compressed_basis = (content.len() as u64).max(1);
        let out = read_bounded_with_ratio(&mut decoder, max_decompressed_bytes, compressed_basis)?;
        Ok(Cow::Owned(out))
    } else {
        Ok(Cow::Borrowed(content))
    }
}

fn read_bounded_with_ratio<R: Read>(
    reader: &mut R,
    max_decompressed_bytes: usize,
    compressed_basis_bytes: u64,
) -> Result<Vec<u8>, ArchiveError> {
    if max_decompressed_bytes == 0 {
        return Err(ArchiveError::DecompressedTooLarge { limit: 0 });
    }
    let mut out = Vec::with_capacity(max_decompressed_bytes.min(64 * 1024));
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|e| ArchiveError::InvalidArchive(e.to_string()))?;
        if n == 0 {
            break;
        }
        let new_len = out.len().saturating_add(n);
        if new_len > max_decompressed_bytes {
            return Err(ArchiveError::DecompressedTooLarge {
                limit: max_decompressed_bytes,
            });
        }
        if new_len >= MIN_RATIO_CHECK_BYTES
            && (new_len as u64) > compressed_basis_bytes.saturating_mul(MAX_DECOMPRESSION_RATIO)
        {
            return Err(ArchiveError::SuspiciousCompressionRatio {
                compressed: compressed_basis_bytes,
                decompressed: new_len,
                max_ratio: MAX_DECOMPRESSION_RATIO,
            });
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            for (name, data) in entries {
                if name.ends_with('/') {
                    writer.add_directory(*name, opts).unwrap();
                } else {
                    writer.start_file(*name, opts).unwrap();
                    writer.write_all(data).unwrap();
                }
            }
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    fn make_gzip(data: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn plain_passthrough_borrows_without_copy() {
        let raw = b"1,google.com\n2,microsoft.com\n";
        let out = decompress_bounded(raw, FileFormat::Csv, 1024).unwrap();
        assert!(matches!(out, Cow::Borrowed(_)));
        assert_eq!(out.as_ref(), raw);
    }

    #[test]
    fn extracts_valid_zip_with_tranco_headerless_csv() {
        let csv = b"1,google.com\n2,microsoft.com\n3,cloudflare.com\n";
        let zip_bytes = make_zip(&[("top-1m.csv", csv)]);
        let out = decompress_bounded(&zip_bytes, FileFormat::Csv, 4096).unwrap();
        assert!(matches!(out, Cow::Owned(_)));
        assert_eq!(out.as_ref(), csv);

        // Tight-cap boundary: exact byte length succeeds, len - 1 fails closed.
        let exact = decompress_bounded(&zip_bytes, FileFormat::Csv, csv.len()).unwrap();
        assert_eq!(exact.as_ref(), csv);
        let too_small = decompress_bounded(&zip_bytes, FileFormat::Csv, csv.len() - 1)
            .expect_err("cap below exact decompressed size must fail");
        assert!(matches!(
            too_small,
            ArchiveError::DecompressedTooLarge { limit } if limit == csv.len() - 1
        ));
    }

    #[test]
    fn extracts_valid_gzip_including_multi_member() {
        let part1 = b"1,google.com\n";
        let part2 = b"2,microsoft.com\n";
        let mut gz = make_gzip(part1);
        gz.extend_from_slice(&make_gzip(part2));

        let expected = b"1,google.com\n2,microsoft.com\n";
        let out = decompress_bounded(&gz, FileFormat::Csv, expected.len()).unwrap();
        assert_eq!(out.as_ref(), expected);

        let err = decompress_bounded(&gz, FileFormat::Csv, expected.len() - 1)
            .expect_err("gzip exceeding tight byte cap must fail");
        assert!(matches!(err, ArchiveError::DecompressedTooLarge { .. }));
    }

    #[test]
    fn rejects_zip_bomb_exceeding_max_decompressed_bytes() {
        let payload = "1,example.com\n".repeat(5_000);
        let zip_bytes = make_zip(&[("bomb.csv", payload.as_bytes())]);
        assert!(zip_bytes.len() < 2048);

        let err = decompress_bounded(&zip_bytes, FileFormat::Csv, 4096)
            .expect_err("zip bomb must fail closed");
        assert!(matches!(
            err,
            ArchiveError::DecompressedTooLarge { limit: 4096 }
        ));
    }

    #[test]
    fn rejects_zip_bomb_even_with_forged_zero_header_size_and_ratio_bomb() {
        let payload = "A".repeat(16_384);
        let mut zip_bytes = make_zip(&[("forged.csv", payload.as_bytes())]);
        let real_len_le = (payload.len() as u32).to_le_bytes();
        let mut patched = 0usize;
        for i in 0..zip_bytes.len().saturating_sub(4) {
            if zip_bytes[i..i + 4] == real_len_le {
                zip_bytes[i..i + 4].copy_from_slice(&1u32.to_le_bytes());
                patched += 1;
            }
        }
        assert!(patched >= 2, "expected local + central uncompressed size fields");

        let err = decompress_bounded(&zip_bytes, FileFormat::Csv, 1024)
            .expect_err("forged small header size must fail closed");
        assert!(
            match &err {
                ArchiveError::DecompressedTooLarge { limit: 1024 } => true,
                ArchiveError::InvalidArchive(msg) => msg.contains("uncompressed size"),
                _ => false,
            },
            "expected DecompressedTooLarge or zip uncompressed-size mismatch, got {err:?}"
        );

        // Verify streaming reader enforces tight cap directly even without any header check.
        let mut big = Cursor::new(vec![b'x'; 2048]);
        let direct_err = read_bounded_with_ratio(&mut big, 1024, 2048)
            .expect_err("streaming reader must fail closed above cap");
        assert!(matches!(
            direct_err,
            ArchiveError::DecompressedTooLarge { limit: 1024 }
        ));

        // P2-6: Verify decompression ratio guard emits distinct `SuspiciousCompressionRatio`
        // for a 5 MiB all-zero gzip bomb even under a 64 MiB byte cap.
        let zero_bomb = make_gzip(&vec![0u8; 5 * 1024 * 1024]);
        assert!(zero_bomb.len() < 16 * 1024);
        let ratio_err = decompress_bounded(&zero_bomb, FileFormat::Csv, 64 * 1024 * 1024)
            .expect_err("5 MiB zero gzip bomb must trip decompression ratio cap");
        assert!(
            matches!(
                ratio_err,
                ArchiveError::SuspiciousCompressionRatio {
                    max_ratio: MAX_DECOMPRESSION_RATIO,
                    ..
                }
            ),
            "expected SuspiciousCompressionRatio, got {ratio_err:?}"
        );
    }

    #[test]
    fn rejects_gzip_bomb_exceeding_max_decompressed_bytes() {
        let payload = vec![b'a'; 64 * 1024];
        let gz = make_gzip(&payload);
        assert!(gz.len() < 1024);

        let err = decompress_bounded(&gz, FileFormat::Csv, 4096)
            .expect_err("gzip bomb must fail closed");
        assert!(matches!(
            err,
            ArchiveError::DecompressedTooLarge { limit: 4096 }
        ));
    }

    #[test]
    fn rejects_path_traversal_absolute_drive_and_mid_path_dotdot_entries() {
        for bad_name in [
            "../../etc/passwd",
            "/etc/passwd",
            "C:/evil.csv",
            "c:evil.csv",
            "a/../b.csv",
            "dir\\evil.csv",
            "bad\x01name.csv",
        ] {
            let zip_bytes = make_zip(&[(bad_name, b"1,evil.com\n")]);
            let err = decompress_bounded(&zip_bytes, FileFormat::Csv, 4096)
                .expect_err(&format!("unsafe ZIP entry '{bad_name}' must be rejected"));
            assert!(
                matches!(err, ArchiveError::PathTraversal(_)),
                "expected PathTraversal for '{bad_name}', got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_unix_symlink_fifo_and_duplicate_name_zips() {
        // Real Unix symlink entry (mode `0o120777`) must be rejected.
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            zw.add_symlink("link.csv", "/etc/passwd", SimpleFileOptions::default())
                .unwrap();
            zw.finish().unwrap();
        }
        let symlink_zip = cursor.into_inner();
        let err = decompress_bounded(&symlink_zip, FileFormat::Csv, 4096)
            .expect_err("Unix symlink ZIP entry must be rejected");
        assert!(
            matches!(err, ArchiveError::SymlinkEntry(_)),
            "expected SymlinkEntry, got {err:?}"
        );

        // Unix FIFO mode `0o010644` in CDFH external_attributes (with System::Unix = 3) must be rejected.
        let mut fifo_zip = make_zip(&[("pipe.csv", b"1,a.com\n")]);
        let cd_pos = fifo_zip
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
            .expect("central directory header");
        fifo_zip[cd_pos + 5] = 3; // version_made_by host OS = Unix
        fifo_zip[cd_pos + 38..cd_pos + 42]
            .copy_from_slice(&(0o010644u32 << 16).to_le_bytes());
        let fifo_err = decompress_bounded(&fifo_zip, FileFormat::Csv, 4096)
            .expect_err("Unix FIFO ZIP entry must be rejected");
        assert!(
            matches!(fifo_err, ArchiveError::InvalidArchive(ref m) if m.contains("not a regular file")),
            "expected non-regular-file InvalidArchive, got {fifo_err:?}"
        );

        // Duplicate entry names must be rejected (patch second entry name in-place to bypass ZipWriter's guard).
        let mut dup_zip = make_zip(&[("top1.csv", b"1,a.com\n"), ("top2.csv", b"2,b.com\n")]);
        let mut patched = 0usize;
        let mut pos = 0usize;
        while let Some(rel) = dup_zip[pos..].windows(8).position(|w| w == b"top2.csv") {
            let abs = pos + rel;
            dup_zip[abs..abs + 8].copy_from_slice(b"top1.csv");
            pos = abs + 8;
            patched += 1;
        }
        assert_eq!(patched, 2, "must patch both LFH and CDFH entry names");
        let dup_err = decompress_bounded(&dup_zip, FileFormat::Csv, 4096)
            .expect_err("duplicate-name ZIP must be rejected");
        assert!(
            matches!(dup_err, ArchiveError::InvalidArchive(ref m) if m.contains("duplicate")),
            "expected duplicate-name InvalidArchive, got {dup_err:?}"
        );
    }

    #[test]
    fn rejects_encrypted_zip_entry() {
        let mut zip_bytes = make_zip(&[("secret.csv", b"a,b\n1,2\n")]);
        assert_eq!(&zip_bytes[0..4], b"PK\x03\x04");
        zip_bytes[6] |= 0x01;
        let cd_pos = zip_bytes
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
            .expect("central directory header");
        zip_bytes[cd_pos + 8] |= 0x01;

        let err = decompress_bounded(&zip_bytes, FileFormat::Csv, 4096)
            .expect_err("encrypted ZIP entry must be rejected");
        assert!(
            matches!(err, ArchiveError::EncryptedEntry(_)),
            "expected EncryptedEntry, got {err:?}"
        );
    }

    #[test]
    fn ignores_macosx_directories_and_dotfiles() {
        let csv = b"domain\nexample.com\n";
        let zip_bytes = make_zip(&[
            ("__MACOSX/", b""),
            ("__MACOSX/._domains.csv", b"mac-junk"),
            (".DS_Store", b"finder-junk"),
            ("nested/", b""),
            ("nested/domains.csv", csv),
        ]);
        let out = decompress_bounded(&zip_bytes, FileFormat::Csv, 4096).unwrap();
        assert_eq!(out.as_ref(), csv);
    }

    #[test]
    fn rejects_ambiguous_multi_file_zip_with_no_matching_extension() {
        let zip_bytes = make_zip(&[
            ("notes.md", b"# readme"),
            ("payload.bin", b"1,2,3\n"),
        ]);
        let err = decompress_bounded(&zip_bytes, FileFormat::Csv, 4096)
            .expect_err("ambiguous multi-file zip with no csv extension must fail");
        assert!(
            matches!(
                err,
                ArchiveError::AmbiguousArchive {
                    count: 2,
                    expected: "csv"
                }
            ),
            "got {err:?}"
        );

        let single = make_zip(&[("payload.dat", b"1,google.com\n")]);
        let out = decompress_bounded(&single, FileFormat::Csv, 4096).unwrap();
        assert_eq!(out.as_ref(), b"1,google.com\n");

        let with_readme = make_zip(&[
            ("README.md", b"docs"),
            ("top-1m.csv", b"1,google.com\n"),
        ]);
        let out = decompress_bounded(&with_readme, FileFormat::Csv, 4096).unwrap();
        assert_eq!(out.as_ref(), b"1,google.com\n");
    }

    #[test]
    fn rejects_empty_too_many_entries_and_eocd_preflight_floods() {
        let empty = make_zip(&[]);
        assert!(matches!(
            decompress_bounded(&empty, FileFormat::Csv, 4096),
            Err(ArchiveError::EmptyArchive)
        ));

        let entries: Vec<(String, Vec<u8>)> = (0..=MAX_ZIP_ENTRIES)
            .map(|i| (format!("f{i}.csv"), b"a\n1\n".to_vec()))
            .collect();
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let flooded = make_zip(&refs);
        assert!(matches!(
            decompress_bounded(&flooded, FileFormat::Csv, 4096),
            Err(ArchiveError::TooManyEntries { count, max })
                if count == MAX_ZIP_ENTRIES + 1 && max == MAX_ZIP_ENTRIES
        ));

        // Craft a minimal 22-byte EOCD advertising 50,000 entries and 2 MiB CD
        // so O(1) preflight rejects BEFORE ZipArchive::new allocates anything.
        let mut crafted_eocd = [0u8; 22];
        crafted_eocd[0..4].copy_from_slice(ZIP_EOCD_SIG);
        crafted_eocd[8..10].copy_from_slice(&50_000u16.to_le_bytes());
        crafted_eocd[10..12].copy_from_slice(&50_000u16.to_le_bytes());
        crafted_eocd[12..16].copy_from_slice(&(2 * 1024 * 1024u32).to_le_bytes());
        assert!(matches!(
            preflight_zip_bytes(&crafted_eocd),
            Err(ArchiveError::TooManyEntries { count: 50_000, max: MAX_ZIP_ENTRIES })
        ));
    }

    #[test]
    fn rejects_zip_preflight_parser_differential_bypasses() {
        // Bypass A1: Flooded 65-entry ZIP with a benign fake 22-byte EOCD placed inside the
        // outer EOCD's comment so `preflight_zip_bytes` cannot be tricked into accepting an
        // inner decoy EOCD that `zip` would reject and fall back past.
        let entries: Vec<(String, Vec<u8>)> = (0..=MAX_ZIP_ENTRIES)
            .map(|i| (format!("f{i}.csv"), b"a\n1\n".to_vec()))
            .collect();
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let mut bypass_a = make_zip(&refs);
        let outer_eocd_pos = bypass_a.len() - 22;
        assert_eq!(&bypass_a[outer_eocd_pos..outer_eocd_pos + 4], ZIP_EOCD_SIG);
        bypass_a[outer_eocd_pos + 20..outer_eocd_pos + 22].copy_from_slice(&22u16.to_le_bytes());
        let mut decoy_eocd = [0u8; 22];
        decoy_eocd[0..4].copy_from_slice(ZIP_EOCD_SIG);
        decoy_eocd[8..10].copy_from_slice(&1u16.to_le_bytes());
        decoy_eocd[10..12].copy_from_slice(&1u16.to_le_bytes());
        decoy_eocd[12..16].copy_from_slice(&50u32.to_le_bytes());
        decoy_eocd[16..20].copy_from_slice(&0u32.to_le_bytes());
        bypass_a.extend_from_slice(&decoy_eocd);
        assert!(
            preflight_zip_bytes(&bypass_a).is_err(),
            "Bypass A (benign decoy EOCD inside outer flooded EOCD comment) MUST be rejected"
        );

        // Bypass A2: Valid 1-entry ZIP whose comment contains an inner EOCD + trailing bytes
        // (`comment_len` reaches EOF for the outer EOCD, while inner EOCD has `<= file_len`).
        let mut bypass_a2 = make_zip(&[("ok.csv", b"a\n1\n")]);
        let outer_pos = bypass_a2.len() - 22;
        bypass_a2[outer_pos + 20..outer_pos + 22].copy_from_slice(&24u16.to_le_bytes());
        bypass_a2.extend_from_slice(&decoy_eocd);
        bypass_a2.extend_from_slice(b"XX");
        assert!(
            matches!(
                preflight_zip_bytes(&bypass_a2),
                Err(ArchiveError::InvalidArchive(ref m)) if m.contains("ambiguous EOCD")
            ),
            "Bypass A2 (inner EOCD hidden in outer EOCD comment with trailing bytes) MUST be rejected"
        );

        // Bypass B: 65,534-entry ZIP32 (`may_be_zip64() == false`) with a decoy benign ZIP64
        // EOCD + `PK\x06\x07` locator immediately before it. `preflight_zip_bytes` MUST follow
        // `may_be_zip64()` and reject the 65,534-entry ZIP32 instead of trusting the decoy ZIP64.
        let mut bypass_b = Vec::new();
        bypass_b.extend_from_slice(ZIP_CDFH_SIG);
        bypass_b.resize(46, 0);
        let z64_offset = bypass_b.len() as u64;
        let mut decoy_z64 = [0u8; 56];
        decoy_z64[0..4].copy_from_slice(ZIP64_EOCD_SIG);
        decoy_z64[4..12].copy_from_slice(&44u64.to_le_bytes());
        decoy_z64[24..32].copy_from_slice(&1u64.to_le_bytes());
        decoy_z64[32..40].copy_from_slice(&1u64.to_le_bytes());
        decoy_z64[40..48].copy_from_slice(&46u64.to_le_bytes());
        decoy_z64[48..56].copy_from_slice(&0u64.to_le_bytes());
        bypass_b.extend_from_slice(&decoy_z64);
        let mut decoy_loc = [0u8; 20];
        decoy_loc[0..4].copy_from_slice(ZIP64_EOCD_LOCATOR_SIG);
        decoy_loc[8..16].copy_from_slice(&z64_offset.to_le_bytes());
        decoy_loc[16..20].copy_from_slice(&1u32.to_le_bytes());
        bypass_b.extend_from_slice(&decoy_loc);
        let mut z32_eocd = [0u8; 22];
        z32_eocd[0..4].copy_from_slice(ZIP_EOCD_SIG);
        z32_eocd[8..10].copy_from_slice(&65_534u16.to_le_bytes());
        z32_eocd[10..12].copy_from_slice(&65_534u16.to_le_bytes());
        z32_eocd[12..16].copy_from_slice(&46u32.to_le_bytes());
        z32_eocd[16..20].copy_from_slice(&0u32.to_le_bytes());
        bypass_b.extend_from_slice(&z32_eocd);

        assert!(
            matches!(
                preflight_zip_bytes(&bypass_b),
                Err(ArchiveError::TooManyEntries {
                    count: 65_534,
                    max: MAX_ZIP_ENTRIES
                })
            ),
            "Bypass B (65,534-entry ZIP32 preceded by decoy ZIP64 locator) MUST fail closed on ZIP32 count"
        );
    }

    #[test]
    fn decompress_preview_prefix_streams_bounded_prefix_for_zip_and_gzip() {
        let mut big_csv = String::new();
        for i in 1..=500 {
            big_csv.push_str(&format!("{i},domain-{i:04}.example.com\n"));
        }
        let zip_bytes = make_zip(&[("top-1m.csv", big_csv.as_bytes())]);
        let (prefix, est_total, truncated) =
            decompress_preview_prefix(&zip_bytes, None, 256, false)
                .unwrap()
                .expect("zip archive detected");
        assert!(truncated);
        assert!(prefix.len() <= 256);
        assert_eq!(est_total, big_csv.len());
        assert!(std::str::from_utf8(&prefix).unwrap().starts_with("1,domain-0001.example.com\n"));

        let gz_bytes = make_gzip(big_csv.as_bytes());
        let (gz_prefix, _gz_est, gz_trunc) =
            decompress_preview_prefix(&gz_bytes, None, 256, false)
                .unwrap()
                .expect("gzip archive detected");
        assert!(gz_trunc);
        assert!(gz_prefix.len() <= 256);
        assert!(std::str::from_utf8(&gz_prefix).unwrap().starts_with("1,domain-0001.example.com\n"));

        // Corrupt/truncated small `.gz`: MUST fail closed when `allow_truncated_gzip_eof == false`,
        // and only allow truncated EOF when the caller actually truncated a huge upload (`true`).
        let small_gz = make_gzip(b"rank,domain\n1,google.com\n2,microsoft.com\n");
        let truncated_gz = &small_gz[..small_gz.len() - 6];
        assert!(
            matches!(
                decompress_preview_prefix(truncated_gz, None, 4096, false),
                Err(ArchiveError::InvalidArchive(_))
            ),
            "corrupt non-truncated gzip MUST fail closed on preview"
        );
        let (partial, _est, trunc_flag) =
            decompress_preview_prefix(truncated_gz, None, 4096, true)
                .expect("caller-truncated gzip stream must allow partial preview")
                .expect("gzip detected");
        assert!(trunc_flag);
        assert!(std::str::from_utf8(&partial).unwrap().starts_with("rank,domain\n"));

        // Plain payload returns None so caller keeps plain streaming path.
        assert!(decompress_preview_prefix(b"a,b\n1,2\n", None, 256, false)
            .unwrap()
            .is_none());
    }
}
