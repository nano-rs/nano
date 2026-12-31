// SPDX-License-Identifier: AGPL-3.0-or-later

//! Upload Module
//!
//! Provides file upload capabilities for log ingestion and lookup table creation.
//! Supports CSV, JSON, and NDJSON file formats.
//!
//! Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 5.1, 5.2, 7.4

pub mod archive;
pub mod parser;
pub mod repository;
pub mod service;
pub mod types;

pub use archive::{
    decompress_bounded, decompress_bounded_auto, decompress_preview_prefix, is_archive, is_gzip,
    is_zip, open_zip_archive_strict, open_zip_entry_strict, preflight_zip_bytes,
    preflight_zip_reader, select_zip_entry, ArchiveError, MAX_ZIP_CENTRAL_DIR_BYTES,
    MAX_ZIP_ENTRIES,
};
pub use parser::{FileFormat, FileParser, ParseError, ParseResult, ParsedRecord, ParserConfig};
pub use repository::{
    normalize_upload_history_pagination, UploadRepository, UploadRepositoryError,
    DEFAULT_UPLOAD_HISTORY_LIMIT, MAX_UPLOAD_HISTORY_LIMIT,
};
pub use service::{UploadError, UploadService, DEFAULT_PREVIEW_ROWS, MAX_FILE_SIZE};
pub use types::{
    ColumnInfo, ColumnType, LookupMode, PreviewResult, UploadDestination, UploadFilter,
    UploadRecord, UploadRequest, UploadResult, UploadStatus,
};
