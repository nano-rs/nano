// SPDX-License-Identifier: AGPL-3.0-or-later

//! Upload API handlers
//!
//! Provides REST API endpoints for file upload operations including
//! file preview, upload history, and lookup table creation.
//!
//! Requirements: 1.1, 1.2, 1.3, 5.1, 5.2, 7.4

use axum::{
    extract::{
        multipart::{Field, MultipartError},
        Multipart, Query, State,
    },
    http::StatusCode,
    Extension, Json,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

/// Maximum bytes buffered from an uploaded file for `/api/upload/preview` (4 MiB).
/// Preview only displays up to `MAX_PREVIEW_ROWS` (100) sample rows, so streaming
/// at most 4 MiB prevents 105 MiB uploads from spiking API replica memory.
const MAX_PREVIEW_UPLOAD_BYTES: usize = 4 * 1024 * 1024;

/// Maximum compressed archive bytes buffered for `/api/upload/preview` (16 MiB).
/// Large enough for real-world zipped lookup feeds (e.g. ~10 MiB Tranco ZIP)
/// while keeping preview memory bounded; only the first `MAX_PREVIEW_UPLOAD_BYTES`
/// (4 MiB) of the decompressed member is materialized.
const MAX_PREVIEW_ARCHIVE_BYTES: usize = 16 * 1024 * 1024;

/// Process-global concurrency gate limiting simultaneous `/api/upload/preview`
/// requests so preview buffers + parser state stay bounded on 4 GiB containers.
static UPLOAD_PREVIEW_SEMAPHORE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

/// Trim up to 3 trailing bytes of a split multi-byte UTF-8 sequence when a
/// streaming preview stopped mid-file at the byte cap.
fn trim_incomplete_utf8_tail(buf: &mut Vec<u8>) {
    if let Err(err) = std::str::from_utf8(buf) {
        if err.error_len().is_none() {
            buf.truncate(err.valid_up_to());
        }
    }
}

/// Stream a multipart file field into a prefix buffer capped at `max_prefix_bytes`
/// (or up to `max_archive_bytes` when ZIP/GZIP magic bytes are detected), then
/// drain remaining chunks to compute `total_file_bytes` without materializing a
/// 100 MiB upload into memory.
///
/// Enforces `max_total_bytes` while draining so callers cannot stream unbounded
/// bodies through `/api/upload/preview`. Raw binary archives skip UTF-8 tail
/// trimming so compressed streams stay intact for bounded decompression.
/// Returns `(prefix_bytes, total_file_bytes, was_truncated)`.
async fn read_preview_file_field_with_archive_cap(
    field: &mut Field<'_>,
    max_prefix_bytes: usize,
    max_archive_bytes: usize,
    max_total_bytes: usize,
) -> Result<(Vec<u8>, usize, bool), ApiError> {
    let mut buf = Vec::new();
    let mut total_bytes: usize = 0;
    let mut truncated = false;
    let mut is_archive_upload = false;
    let mut archive_checked = false;
    let mut effective_cap = max_prefix_bytes;

    while let Some(chunk) = field.chunk().await.map_err(map_multipart_error)? {
        total_bytes = total_bytes.saturating_add(chunk.len());
        if total_bytes > max_total_bytes {
            return Err(ApiError::PayloadTooLarge(format!(
                "Upload exceeds maximum allowed size of {max_total_bytes} bytes"
            )));
        }

        // Detect ZIP / GZIP magic bytes once we have the first 4 bytes (or 2 for GZIP).
        if !archive_checked && !chunk.is_empty() {
            let mut probe = Vec::with_capacity(4);
            probe.extend_from_slice(&buf[..buf.len().min(4)]);
            let need = 4usize.saturating_sub(probe.len());
            probe.extend_from_slice(&chunk[..chunk.len().min(need)]);
            if nanosiem_core::upload::is_archive(&probe) {
                is_archive_upload = true;
                archive_checked = true;
                effective_cap = max_archive_bytes.max(max_prefix_bytes).min(max_total_bytes);
            } else if probe.len() >= 4 {
                archive_checked = true;
            }
        }

        if buf.len() < effective_cap {
            let remaining = effective_cap - buf.len();
            let take = chunk.len().min(remaining);
            buf.extend_from_slice(&chunk[..take]);
            if take < chunk.len() {
                truncated = true;
            }
        } else if !chunk.is_empty() {
            truncated = true;
        }
    }

    if truncated && !is_archive_upload {
        trim_incomplete_utf8_tail(&mut buf);
    }
    Ok((buf, total_bytes, truncated))
}

/// Convenience wrapper for plain preview reads (used by unit tests).
#[cfg(test)]
async fn read_preview_file_field(
    field: &mut Field<'_>,
    max_prefix_bytes: usize,
    max_total_bytes: usize,
) -> Result<(Vec<u8>, usize, bool), ApiError> {
    read_preview_file_field_with_archive_cap(
        field,
        max_prefix_bytes,
        max_prefix_bytes,
        max_total_bytes,
    )
    .await
}

/// Prepare a buffered preview payload, transparently extracting a bounded prefix
/// (`<= max_decompressed_prefix_bytes`) when the upload is a `.zip` or `.gz` archive.
fn prepare_preview_bytes(
    raw_bytes: Vec<u8>,
    total_file_bytes: usize,
    was_truncated: bool,
    explicit_format: Option<FileFormat>,
    max_decompressed_prefix_bytes: usize,
) -> Result<(Vec<u8>, usize, bool), ApiError> {
    if !nanosiem_core::upload::is_archive(&raw_bytes) {
        return Ok((raw_bytes, total_file_bytes, was_truncated));
    }

    if nanosiem_core::upload::is_zip(&raw_bytes) && was_truncated {
        return Err(ApiError::PayloadTooLarge(format!(
            "Compressed ZIP archive exceeds maximum preview size of {} bytes; upload directly to ingest",
            raw_bytes.len()
        )));
    }

    let Some((decompressed, est_total, archive_truncated)) =
        nanosiem_core::upload::decompress_preview_prefix(
            &raw_bytes,
            explicit_format,
            max_decompressed_prefix_bytes,
            was_truncated,
        )
        .map_err(|e| match e {
            nanosiem_core::upload::ArchiveError::DecompressedTooLarge { limit } => {
                ApiError::PayloadTooLarge(format!(
                    "Decompressed archive exceeds maximum allowed size of {limit} bytes"
                ))
            }
            other => ApiError::BadRequest(format!("Failed to decompress archive preview: {other}")),
        })?
    else {
        return Ok((raw_bytes, total_file_bytes, was_truncated));
    };
    drop(raw_bytes);

    if decompressed.is_empty() {
        return Err(ApiError::BadRequest("Archive entry is empty".to_string()));
    }
    if nanosiem_core::upload::is_archive(&decompressed) {
        return Err(ApiError::BadRequest(
            "Nested compressed archives are not supported".to_string(),
        ));
    }

    let effective_truncated = archive_truncated || was_truncated;
    let effective_total = if was_truncated {
        est_total.max(total_file_bytes)
    } else {
        est_total
    };
    Ok((decompressed, effective_total, effective_truncated))
}

use nanosiem_core::auth::permissions;
use nanosiem_core::upload::service::MAX_PREVIEW_ROWS;
use nanosiem_core::upload::{
    normalize_upload_history_pagination, DEFAULT_PREVIEW_ROWS, MAX_FILE_SIZE,
    MAX_UPLOAD_HISTORY_LIMIT,
};
use nanosiem_core::{
    FileFormat, FileParser, PreviewResult, UploadFilter, UploadParserConfig, UploadRecord,
    UploadResult, UploadService,
};

/// Detect file format from a preview buffer, recognizing truncated >4 MiB JSON
/// arrays whose closing `]` was cut off by `MAX_PREVIEW_UPLOAD_BYTES`.
fn detect_preview_format(content: &[u8], was_truncated: bool) -> FileFormat {
    if was_truncated && FileParser::is_truncated_json_array_prefix(content) {
        return FileFormat::Json;
    }
    FileParser::detect_format(content).unwrap_or(FileFormat::Csv)
}

/// Scale a sampled row count from `sample_bytes` to `total_file_bytes` using
/// saturating 128-bit arithmetic.
fn estimate_total_rows(sample_rows: usize, sample_bytes: usize, total_file_bytes: usize) -> usize {
    if sample_rows == 0 || sample_bytes == 0 || total_file_bytes == 0 {
        return sample_rows;
    }
    let scaled = (sample_rows as u128).saturating_mul(total_file_bytes as u128)
        / (sample_bytes as u128);
    usize::try_from(scaled).unwrap_or(usize::MAX).max(sample_rows)
}

/// Estimate total rows in a truncated CSV or NDJSON upload from complete lines
/// observed in the buffered prefix scaled to `total_file_bytes`.
fn estimate_truncated_delimited_rows(
    prefix: &[u8],
    parser_config: &UploadParserConfig,
    fallback_rows: usize,
    total_file_bytes: usize,
) -> usize {
    if fallback_rows == 0 {
        return 0;
    }
    if let Some(last_nl) = prefix.iter().rposition(|&b| b == b'\n') {
        let complete_bytes = last_nl + 1;
        let complete_slice = &prefix[..complete_bytes];
        let skip_csv_comments = parser_config.format == FileFormat::Csv
            && std::str::from_utf8(complete_slice)
                .ok()
                .is_some_and(FileParser::starts_with_comment);
        let mut non_empty_lines = complete_slice
            .split(|&b| b == b'\n')
            .filter(|line| {
                line.iter().any(|b| !b.is_ascii_whitespace())
                    && !(skip_csv_comments
                        && line.first() == Some(&(FileParser::COMMENT_PREFIX as u8)))
            })
            .count();
        if parser_config.format == FileFormat::Csv
            && FileParser::resolve_has_header(prefix, parser_config)
            && non_empty_lines > 1
        {
            non_empty_lines -= 1;
        }
        if non_empty_lines > 0 {
            return estimate_total_rows(non_empty_lines, complete_bytes, total_file_bytes);
        }
    }
    estimate_total_rows(fallback_rows, prefix.len(), total_file_bytes)
}

/// Trim a truncated delimited (CSV/NDJSON) preview buffer back to the last `\n`
/// (when one exists after non-whitespace content) so a cut-off partial final line
/// is not parsed as malformed.
fn trim_truncated_line_tail(prefix: &[u8]) -> &[u8] {
    if let Some(last_nl) = prefix.iter().rposition(|&b| b == b'\n') {
        let complete = &prefix[..=last_nl];
        if complete.iter().any(|b| !b.is_ascii_whitespace()) {
            return complete;
        }
    }
    prefix
}

/// Run upload preview from a (possibly truncated) prefix buffer while scaling
/// `total_rows_estimate` to `total_file_bytes`.
async fn preview_from_buffered_prefix(
    upload_service: &UploadService,
    prefix_bytes: &[u8],
    total_file_bytes: usize,
    was_truncated: bool,
    parser_config: &UploadParserConfig,
    limit: Option<usize>,
) -> Result<PreviewResult, ApiError> {
    if was_truncated && parser_config.format == FileFormat::Json {
        let effective_limit = limit.unwrap_or(DEFAULT_PREVIEW_ROWS).min(MAX_PREVIEW_ROWS);
        let (closed_json, sample_elements, sample_raw_bytes) = FileParser::new()
            .slice_truncated_json_array_prefix(prefix_bytes, parser_config, effective_limit)
            .map_err(|e| ApiError::BadRequest(format!("Preview failed: {}", e)))?;
        let mut utf8_config = parser_config.clone();
        utf8_config.encoding = "utf-8".to_string();
        let mut result = upload_service
            .preview(&closed_json, &utf8_config, Some(effective_limit))
            .await
            .map_err(|e| ApiError::BadRequest(format!("Preview failed: {}", e)))?;
        if !result.rows.is_empty() {
            result.total_rows_estimate =
                estimate_total_rows(sample_elements, sample_raw_bytes, total_file_bytes);
        }
        return Ok(result);
    }

    let preview_slice = if was_truncated {
        trim_truncated_line_tail(prefix_bytes)
    } else {
        prefix_bytes
    };

    let mut result = upload_service
        .preview(preview_slice, parser_config, limit)
        .await
        .map_err(|e| ApiError::BadRequest(format!("Preview failed: {}", e)))?;

    if was_truncated && !result.rows.is_empty() {
        result.total_rows_estimate = estimate_truncated_delimited_rows(
            preview_slice,
            parser_config,
            result.total_rows_estimate.max(result.rows.len()),
            total_file_bytes,
        );
    }

    Ok(result)
}

fn map_multipart_status_error(status: StatusCode, detail: impl std::fmt::Display) -> ApiError {
    if status == StatusCode::PAYLOAD_TOO_LARGE {
        ApiError::PayloadTooLarge(format!(
            "Upload exceeds maximum allowed size ({} MiB): {detail}",
            crate::routes::MAX_UPLOAD_SIZE / (1024 * 1024)
        ))
    } else {
        ApiError::BadRequest(format!("Invalid multipart upload: {detail}"))
    }
}

fn map_multipart_error(err: MultipartError) -> ApiError {
    map_multipart_status_error(err.status(), err)
}

use crate::middleware::{check_any_permission, ensure_permission, AuthContext};
use crate::{error::ApiError, state::AppState};

/// Request body for upload configuration (sent as form field)
#[derive(Debug, Deserialize, ToSchema)]
pub struct UploadConfig {
    /// File format (csv, json, ndjson) - auto-detected if not provided
    pub format: Option<String>,
    /// Destination type: "logs" or "lookup"
    pub destination_type: String,
    /// Source type for logs, or table name for lookup
    pub destination_name: String,
    /// Parser ID for VRL transformations (logs only)
    #[serde(default, with = "nanosiem_core::typeid::parser::opt")]
    #[schema(value_type = Option<String>)]
    pub parser_id: Option<Uuid>,
    /// Primary key column (lookup only)
    pub primary_key: Option<String>,
    /// Update mode for lookup tables: "replace" or "append"
    pub mode: Option<String>,
    /// CSV delimiter character
    pub csv_delimiter: Option<String>,
    /// Whether CSV has headers
    pub csv_has_headers: Option<bool>,
    /// Explicit first-row header choice; omitted values are detected from content.
    pub has_header: Option<bool>,
}

/// Response for upload operations
#[derive(Debug, Serialize, ToSchema)]
pub struct UploadResponse {
    #[serde(with = "nanosiem_core::typeid::upload")]
    #[schema(value_type = String)]
    pub upload_id: Uuid,
    pub records_processed: usize,
    pub records_ingested: usize,
    pub errors: Vec<String>,
    pub duration_ms: u64,
}

impl From<UploadResult> for UploadResponse {
    fn from(result: UploadResult) -> Self {
        Self {
            upload_id: result.upload_id,
            records_processed: result.records_processed,
            records_ingested: result.records_ingested,
            errors: result.errors,
            duration_ms: result.duration_ms,
        }
    }
}

/// Preview file contents before upload
///
/// POST /api/upload/preview
///
/// Accepts multipart form data with:
/// - file: The file to preview
/// - config: JSON configuration for parsing
/// - limit: Optional number of rows to preview (default: 10)
///
/// Requires: lookup:create permission
#[utoipa::path(
    post,
    path = "/api/upload/preview",
    tag = "upload",
    request_body(content = inline(UploadConfig), content_type = "multipart/form-data"),
    responses(
        (status = 200, description = "Preview generated successfully", body = PreviewResult),
        (status = 400, description = "Bad request"),
        (status = 403, description = "Forbidden"),
        (status = 413, description = "Upload exceeds maximum allowed size"),
    ),
    security(("api_key" = []))
)]
pub async fn preview_upload(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    mut multipart: Multipart,
) -> Result<Json<PreviewResult>, ApiError> {
    // Allow preview for both log uploads and lookup table uploads
    check_any_permission(
        &auth,
        &[permissions::UPLOAD_LOGS, permissions::LOOKUP_CREATE],
    )
    .map_err(|_| {
        ApiError::Forbidden("Missing permission: upload:logs or lookup:create".to_string())
    })?;

    let _permit = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        UPLOAD_PREVIEW_SEMAPHORE.acquire(),
    )
    .await
    .map_err(|_| ApiError::Backpressure {
        message: "Too many concurrent upload previews in progress; retry shortly".to_string(),
        retry_after_secs: 2,
    })?
    .map_err(|_| ApiError::ServiceUnavailable("Upload preview gate closed".to_string()))?;

    let mut file_preview: Option<(Vec<u8>, usize, bool)> = None;
    let mut config: Option<UploadConfig> = None;
    let mut limit: Option<usize> = None;

    // Parse multipart form data (propagate 400/413 multipart errors instead of swallowing them).
    while let Some(mut field) = multipart.next_field().await.map_err(map_multipart_error)? {
        let field_name = field.name().unwrap_or("").to_string();

        match field_name.as_str() {
            "file" => {
                file_preview = Some(
                    read_preview_file_field_with_archive_cap(
                        &mut field,
                        MAX_PREVIEW_UPLOAD_BYTES,
                        MAX_PREVIEW_ARCHIVE_BYTES,
                        MAX_FILE_SIZE,
                    )
                    .await?,
                );
            }
            "config" => {
                let config_str = field.text().await.map_err(map_multipart_error)?;
                config =
                    Some(serde_json::from_str(&config_str).map_err(|e| {
                        ApiError::BadRequest(format!("Invalid config JSON: {}", e))
                    })?);
            }
            "limit" => {
                let limit_str = field.text().await.map_err(map_multipart_error)?;
                let parsed: usize = limit_str
                    .parse()
                    .map_err(|_| ApiError::BadRequest("Invalid limit value".to_string()))?;
                limit = Some(parsed.clamp(1, MAX_UPLOAD_HISTORY_LIMIT as usize));
            }
            _ => {}
        }
    }

    let (raw_content, raw_total_file_bytes, raw_was_truncated) =
        file_preview.ok_or_else(|| ApiError::BadRequest("No file provided".to_string()))?;

    let explicit_format = match config.as_ref().and_then(|c| c.format.as_deref()) {
        Some(fmt) => Some(
            FileFormat::from_str(fmt)
                .ok_or_else(|| ApiError::BadRequest(format!("Invalid format: {}", fmt)))?,
        ),
        None => None,
    };

    // For `.zip` / `.gz` uploads, stream-extract up to 4 MiB of the target member
    // BEFORE format auto-detection and line trimming (P1-3).
    let (content, total_file_bytes, was_truncated) = prepare_preview_bytes(
        raw_content,
        raw_total_file_bytes,
        raw_was_truncated,
        explicit_format,
        MAX_PREVIEW_UPLOAD_BYTES,
    )?;

    // Build parser config (config is optional for preview - we can auto-detect)
    let parser_config = if let Some(cfg) = config {
        build_parser_config(&cfg, &content, was_truncated)?
    } else {
        // Auto-detect format (including truncated >4 MiB JSON arrays)
        let format = detect_preview_format(&content, was_truncated);
        UploadParserConfig {
            format,
            ..Default::default()
        }
    };

    // Create upload service and preview
    let upload_service = UploadService::new(state.pool.clone());
    let result = preview_from_buffered_prefix(
        &upload_service,
        &content,
        total_file_bytes,
        was_truncated,
        &parser_config,
        limit,
    )
    .await?;

    Ok(Json(result))
}

/// Query parameters for upload history
#[derive(Debug, Deserialize, IntoParams)]
pub struct UploadHistoryQuery {
    /// Filter by destination type (logs or lookup)
    pub destination_type: Option<String>,
    /// Filter by destination name (source_type or table_name)
    pub destination_name: Option<String>,
    /// Filter by status (processing, completed, failed)
    pub status: Option<String>,
    /// Filter by start date (ISO 8601)
    pub start_date: Option<String>,
    /// Filter by end date (ISO 8601)
    pub end_date: Option<String>,
    /// Maximum number of results
    pub limit: Option<i64>,
    /// Offset for pagination
    pub offset: Option<i64>,
}

/// Get upload history
///
/// GET /api/upload/history
///
/// Requires: upload:history permission
#[utoipa::path(
    get,
    path = "/api/upload/history",
    tag = "upload",
    params(UploadHistoryQuery),
    responses(
        (status = 200, description = "Upload history retrieved successfully", body = Vec<UploadRecord>),
        (status = 403, description = "Forbidden"),
    ),
    security(("api_key" = []))
)]
pub async fn get_upload_history(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<UploadHistoryQuery>,
) -> Result<Json<Vec<UploadRecord>>, ApiError> {
    ensure_permission(&auth, permissions::UPLOAD_HISTORY)?;

    let (limit, offset) = normalize_upload_history_pagination(query.limit, query.offset);
    let filter = UploadFilter {
        destination_type: query.destination_type,
        destination_name: query.destination_name,
        status: query.status,
        start_date: query
            .start_date
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(&s).ok())
            .map(|dt| dt.with_timezone(&chrono::Utc)),
        end_date: query
            .end_date
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(&s).ok())
            .map(|dt| dt.with_timezone(&chrono::Utc)),
        limit: Some(limit),
        offset: Some(offset),
    };

    let upload_service = UploadService::new(state.pool.clone());
    let history = upload_service
        .get_upload_history(&filter)
        .await
        .map_err(|e| ApiError::InternalError(format!("Failed to get upload history: {}", e)))?;

    Ok(Json(history))
}

/// Helper function to build parser config from upload config
fn build_parser_config(
    config: &UploadConfig,
    content: &[u8],
    was_truncated: bool,
) -> Result<UploadParserConfig, ApiError> {
    // Determine format
    let format = if let Some(ref fmt) = config.format {
        FileFormat::from_str(fmt)
            .ok_or_else(|| ApiError::BadRequest(format!("Invalid format: {}", fmt)))?
    } else {
        // Auto-detect (including truncated >4 MiB JSON arrays)
        detect_preview_format(content, was_truncated)
    };

    let mut parser_config = UploadParserConfig {
        format,
        ..Default::default()
    };

    // Apply CSV-specific options
    if let Some(ref delimiter) = config.csv_delimiter {
        if let Some(c) = delimiter.chars().next() {
            parser_config.csv_delimiter = c;
        }
    }

    parser_config.has_header = config.has_header.or(config.csv_has_headers);

    Ok(parser_config)
}

/// OpenAPI documentation for upload endpoints
#[derive(utoipa::OpenApi)]
#[openapi(
    paths(preview_upload, get_upload_history),
    components(schemas(UploadConfig, UploadResponse))
)]
pub struct UploadApiDoc;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_multipart_status_error_preserves_413_and_400() {
        let too_large = map_multipart_status_error(StatusCode::PAYLOAD_TOO_LARGE, "body limit exceeded");
        match too_large {
            ApiError::PayloadTooLarge(msg) => {
                assert!(
                    msg.contains("105 MiB"),
                    "expected MiB limit in 413 message, got: {msg}"
                );
            }
            other => panic!("expected PayloadTooLarge, got {other:?}"),
        }

        let bad = map_multipart_status_error(StatusCode::BAD_REQUEST, "malformed boundary");
        assert!(matches!(bad, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn preview_file_field_caps_buffer_and_trims_split_utf8_tail() {
        use axum::body::Body;
        use axum::extract::FromRequest;
        use axum::http::Request;

        // "aaaa" + 4-byte emoji "🦀" + trailing data; cutting at 6 bytes splits "🦀".
        let file_bytes = "aaaa🦀bbbbcccc".as_bytes();
        let mut payload = Vec::new();
        payload.extend_from_slice(
            b"--BOUND\r\nContent-Disposition: form-data; name=\"file\"; filename=\"sample.csv\"\r\n\r\n",
        );
        payload.extend_from_slice(file_bytes);
        payload.extend_from_slice(b"\r\n--BOUND--\r\n");

        let req = Request::builder()
            .method("POST")
            .header("content-type", "multipart/form-data; boundary=BOUND")
            .body(Body::from(payload))
            .unwrap();
        let mut multipart = Multipart::from_request(req, &()).await.unwrap();
        let mut field = multipart.next_field().await.unwrap().unwrap();
        let (buf, total_bytes, was_truncated) =
            read_preview_file_field(&mut field, 6, 1024).await.unwrap();
        assert_eq!(buf, b"aaaa");
        assert_eq!(total_bytes, file_bytes.len());
        assert!(was_truncated);
        assert!(std::str::from_utf8(&buf).is_ok());
    }

    #[tokio::test]
    async fn preview_file_field_drains_counts_total_and_enforces_max_total_bytes() {
        use axum::body::Body;
        use axum::extract::FromRequest;
        use axum::http::Request;

        let build_multipart = |data: &[u8]| {
            let mut payload = Vec::new();
            payload.extend_from_slice(
                b"--BOUND\r\nContent-Disposition: form-data; name=\"file\"; filename=\"big.json\"\r\n\r\n",
            );
            payload.extend_from_slice(data);
            payload.extend_from_slice(
                b"\r\n--BOUND\r\nContent-Disposition: form-data; name=\"limit\"\r\n\r\n25\r\n--BOUND--\r\n",
            );
            Request::builder()
                .method("POST")
                .header("content-type", "multipart/form-data; boundary=BOUND")
                .body(Body::from(payload))
                .unwrap()
        };

        // 1. Exact fit at max_prefix_bytes is NOT marked truncated.
        let exact = vec![b'a'; 64];
        let mut mp = Multipart::from_request(build_multipart(&exact), &())
            .await
            .unwrap();
        let mut field = mp.next_field().await.unwrap().unwrap();
        let (buf, total, truncated) = read_preview_file_field(&mut field, 64, 128).await.unwrap();
        assert_eq!(buf.len(), 64);
        assert_eq!(total, 64);
        assert!(!truncated);

        // 2. Exceeds max_prefix_bytes but within max_total_bytes: drains and leaves next multipart field readable.
        let medium = vec![b'b'; 200];
        let mut mp = Multipart::from_request(build_multipart(&medium), &())
            .await
            .unwrap();
        let mut field = mp.next_field().await.unwrap().unwrap();
        let (buf, total, truncated) = read_preview_file_field(&mut field, 64, 256).await.unwrap();
        drop(field);
        assert_eq!(buf.len(), 64);
        assert_eq!(total, 200);
        assert!(truncated);
        let next = mp.next_field().await.unwrap().unwrap();
        assert_eq!(next.name(), Some("limit"));
        assert_eq!(next.text().await.unwrap(), "25");

        // 3. Exceeds max_total_bytes: returns 413 PayloadTooLarge without buffering past max_prefix_bytes.
        let oversized = vec![b'c'; 300];
        let mut mp = Multipart::from_request(build_multipart(&oversized), &())
            .await
            .unwrap();
        let mut field = mp.next_field().await.unwrap().unwrap();
        let err = read_preview_file_field(&mut field, 64, 256)
            .await
            .unwrap_err();
        assert!(matches!(err, ApiError::PayloadTooLarge(_)));
    }

    fn lazy_upload_service() -> UploadService {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("lazy pool");
        UploadService::new(pool)
    }

    #[tokio::test]
    async fn truncated_json_array_preview_parses_elements_and_estimates_total_rows() {
        let svc = lazy_upload_service();

        // Build a 1,000-element JSON array (~100 KiB) and simulate a 4 MiB prefix cap
        // by passing a truncated prefix (16 KiB) with full total_file_bytes.
        let mut full_json = String::from("[");
        for i in 0..1000 {
            if i > 0 {
                full_json.push(',');
            }
            full_json.push_str(&format!(
                r#"{{"id":{},"user":"analyst-{:04}","note":"{}"}}"#,
                i,
                i,
                "v".repeat(48)
            ));
        }
        full_json.push(']');

        let prefix = &full_json.as_bytes()[..16_384];
        assert_eq!(detect_preview_format(prefix, true), FileFormat::Json);

        let parser_config = UploadParserConfig {
            format: detect_preview_format(prefix, true),
            ..Default::default()
        };
        let result = preview_from_buffered_prefix(
            &svc,
            prefix,
            full_json.len(),
            true,
            &parser_config,
            Some(25),
        )
        .await
        .expect("truncated JSON array preview should succeed");

        assert_eq!(result.format, FileFormat::Json);
        assert_eq!(result.rows.len(), 25);
        assert_eq!(result.rows[0].get("id"), Some(&serde_json::json!(0)));
        assert_eq!(result.rows[24].get("id"), Some(&serde_json::json!(24)));
        assert!(
            (950..=1050).contains(&result.total_rows_estimate),
            "expected total_rows_estimate near 1000, got {}",
            result.total_rows_estimate
        );
    }

    #[tokio::test]
    async fn non_truncated_malformed_json_preview_still_errors() {
        let svc = lazy_upload_service();
        let malformed = br#"[{"id":1},{"id":2"#;
        let parser_config = UploadParserConfig {
            format: FileFormat::Json,
            ..Default::default()
        };
        let err = preview_from_buffered_prefix(
            &svc,
            malformed,
            malformed.len(),
            false,
            &parser_config,
            Some(10),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn truncated_csv_preview_estimates_total_rows_from_total_file_bytes() {
        let svc = lazy_upload_service();
        let mut full_csv = String::from("id,name,note\n");
        for i in 0..1000 {
            full_csv.push_str(&format!("{i},user-{i:04},{}\n", "z".repeat(40)));
        }
        let prefix = &full_csv.as_bytes()[..8_192];
        let parser_config = UploadParserConfig {
            format: FileFormat::Csv,
            ..Default::default()
        };
        let result = preview_from_buffered_prefix(
            &svc,
            prefix,
            full_csv.len(),
            true,
            &parser_config,
            Some(10),
        )
        .await
        .expect("truncated CSV preview should succeed");

        assert_eq!(result.rows.len(), 10);
        assert!(
            (950..=1050).contains(&result.total_rows_estimate),
            "expected CSV total_rows_estimate near 1000, got {}",
            result.total_rows_estimate
        );
    }

    #[tokio::test]
    async fn truncated_ndjson_and_csv_preview_trims_cutoff_partial_final_line() {
        let svc = lazy_upload_service();

        // NDJSON buffer truncated mid-object on line 4 (with limit > 3 so the parser WOULD hit
        // the cut-off line if not trimmed back to the last '\n').
        let truncated_ndjson =
            b"{\"id\":1,\"host\":\"a\"}\n{\"id\":2,\"host\":\"b\"}\n{\"id\":3,\"host\":\"c\"}\n{\"id\":4,\"host\":\"unterm";
        let ndjson_cfg = UploadParserConfig {
            format: FileFormat::Ndjson,
            ..Default::default()
        };
        let ndjson_res = preview_from_buffered_prefix(
            &svc,
            truncated_ndjson,
            truncated_ndjson.len() * 10,
            true,
            &ndjson_cfg,
            Some(10),
        )
        .await
        .expect("truncated NDJSON preview should trim partial trailing line cleanly");
        assert_eq!(ndjson_res.rows.len(), 3);
        assert!(
            ndjson_res.errors.is_empty(),
            "cut-off partial NDJSON line must not produce parse errors: {:?}",
            ndjson_res.errors
        );

        // CSV buffer truncated mid-quoted-field on row 3.
        let truncated_csv = b"id,note\n1,\"ok\"\n2,\"also-ok\"\n3,\"unterminated-quoted-val";
        let csv_cfg = UploadParserConfig {
            format: FileFormat::Csv,
            ..Default::default()
        };
        let csv_res = preview_from_buffered_prefix(
            &svc,
            truncated_csv,
            truncated_csv.len() * 10,
            true,
            &csv_cfg,
            Some(10),
        )
        .await
        .expect("truncated CSV preview should trim partial trailing line cleanly");
        assert_eq!(csv_res.rows.len(), 2);
        assert!(
            csv_res.errors.is_empty(),
            "cut-off partial CSV line must not produce parse errors: {:?}",
            csv_res.errors
        );
    }

    fn test_crc32(data: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    /// Build a minimal RFC-compliant single-entry stored ZIP without extra dev-dependencies.
    fn test_stored_zip(name: &str, data: &[u8]) -> Vec<u8> {
        let name_bytes = name.as_bytes();
        let crc = test_crc32(data);
        let size = data.len() as u32;
        let name_len = name_bytes.len() as u16;
        let mut out = Vec::new();
        // Local File Header
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // method = Stored
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);
        // Central Directory File Header
        let cd_offset = out.len() as u32;
        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // method = Stored
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // local header offset
        out.extend_from_slice(name_bytes);
        let cd_size = (out.len() as u32) - cd_offset;
        // End of Central Directory
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    /// Build a minimal RFC 1952 GZIP stream with a stored DEFLATE block (data <= 65535 B).
    fn test_stored_gzip(data: &[u8]) -> Vec<u8> {
        assert!(data.len() <= u16::MAX as usize);
        let len = data.len() as u16;
        let nlen = !len;
        let crc = test_crc32(data);
        let mut out = Vec::with_capacity(10 + 5 + data.len() + 8);
        out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff]);
        out.push(0x01); // BFINAL=1, BTYPE=00 (stored)
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(data);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out
    }

    #[tokio::test]
    async fn preview_supports_zip_and_gzip_archives_with_format_autodetection() {
        use axum::body::Body;
        use axum::extract::FromRequest;
        use axum::http::Request;

        let svc = lazy_upload_service();

        // Build a zipped NDJSON payload (> 256 bytes uncompressed) and preview with a tight 256-byte
        // decompressed prefix cap so truncation + format auto-detection are both exercised.
        let mut ndjson = String::new();
        for i in 1..=40 {
            ndjson.push_str(&format!(r#"{{"rank":{i},"domain":"site-{i:02}.example"}}"#));
            ndjson.push('\n');
        }
        let zip_bytes = test_stored_zip("domains.ndjson", ndjson.as_bytes());

        // Stream through multipart reader with archive cap > plain cap (verifies binary ZIP is NOT UTF-8 trimmed!).
        let mut mp_body = Vec::new();
        mp_body.extend_from_slice(
            b"--BOUND\r\nContent-Disposition: form-data; name=\"file\"; filename=\"domains.zip\"\r\n\r\n",
        );
        mp_body.extend_from_slice(&zip_bytes);
        mp_body.extend_from_slice(b"\r\n--BOUND--\r\n");
        let req = Request::builder()
            .method("POST")
            .header("content-type", "multipart/form-data; boundary=BOUND")
            .body(Body::from(mp_body))
            .unwrap();
        let mut multipart = Multipart::from_request(req, &()).await.unwrap();
        let mut field = multipart.next_field().await.unwrap().unwrap();
        let (raw, total, raw_trunc) = read_preview_file_field_with_archive_cap(
            &mut field,
            64,
            1024 * 1024,
            10 * 1024 * 1024,
        )
        .await
        .unwrap();
        assert!(!raw_trunc, "ZIP under archive cap must not be truncated");
        assert_eq!(total, zip_bytes.len());

        let (decompressed, est_total, trunc) =
            prepare_preview_bytes(raw, total, raw_trunc, None, 256).unwrap();
        assert!(trunc);
        assert_eq!(est_total, ndjson.len());
        let detected = detect_preview_format(&decompressed, trunc);
        assert_eq!(detected, FileFormat::Ndjson);

        let cfg = UploadParserConfig {
            format: detected,
            ..Default::default()
        };
        let preview = preview_from_buffered_prefix(&svc, &decompressed, est_total, trunc, &cfg, Some(5))
            .await
            .expect("zipped NDJSON preview must succeed");
        assert_eq!(preview.format, FileFormat::Ndjson);
        assert_eq!(preview.rows.len(), 5);
        assert_eq!(preview.rows[0].get("rank"), Some(&serde_json::json!(1)));

        // Gzipped CSV preview also works end-to-end.
        let gz_bytes = test_stored_gzip(b"rank,domain\n1,google.com\n2,microsoft.com\n");
        let (gz_dec, gz_tot, gz_trunc) =
            prepare_preview_bytes(gz_bytes.clone(), gz_bytes.len(), false, None, 4096).unwrap();
        assert!(!gz_trunc);
        let gz_cfg = UploadParserConfig {
            format: detect_preview_format(&gz_dec, gz_trunc),
            ..Default::default()
        };
        let gz_preview = preview_from_buffered_prefix(&svc, &gz_dec, gz_tot, gz_trunc, &gz_cfg, Some(10))
            .await
            .expect("gzipped CSV preview must succeed");
        assert_eq!(gz_preview.rows.len(), 2);
        assert_eq!(gz_preview.rows[0].get("domain"), Some(&serde_json::json!("google.com")));
    }
}
