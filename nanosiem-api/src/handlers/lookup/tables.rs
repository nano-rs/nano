// SPDX-License-Identifier: AGPL-3.0-or-later

//! Lookup table CRUD handlers (create, list, get, sample, delete).

use axum::{
    extract::{
        multipart::{Field, MultipartError},
        Multipart, Path, Query, State,
    },
    http::StatusCode,
    Extension, Json,
};
use std::collections::HashMap;
use tracing::info;

use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, LOOKUP_TABLE_CREATED, LOOKUP_TABLE_DELETED,
};
use nanosiem_core::auth::permissions;
use nanosiem_core::upload::MAX_FILE_SIZE;
use nanosiem_core::{
    sanitize_identifiers, ColumnType, FileFormat, FileParser, LookupColumn, LookupMode,
    LookupService, LookupTable, NewLookupTable, UploadParserConfig,
};

use super::lookup_error_to_api;
use super::types::{
    CreateLookupTableConfig, CreateLookupTableFromSchemaRequest, CreateLookupTableResponse,
    LookupDeleteResponse, RenamedColumn, SampleQueryParams, SampleRowsResponse,
};
use super::AuditExt;
use crate::middleware::{ensure_permission, AuthContext};
use crate::{error::ApiError, state::AppState};

/// Maximum bytes allowed for the JSON `"config"` multipart field (`64 KiB`).
const MAX_LOOKUP_CONFIG_BYTES: usize = 64 * 1024;

/// Process-global concurrency gate limiting simultaneous `/api/lookup-tables`
/// file uploads so full-file buffers + parser state stay bounded on 4 GiB containers
/// (matches `UPLOAD_PREVIEW_SEMAPHORE` in `handlers/upload.rs`).
static LOOKUP_UPLOAD_SEMAPHORE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

fn acquire_lookup_upload_permit_from(
    semaphore: &tokio::sync::Semaphore,
) -> Result<tokio::sync::SemaphorePermit<'_>, ApiError> {
    semaphore.try_acquire().map_err(|_| ApiError::Backpressure {
        message: "Too many concurrent lookup table uploads in progress; retry shortly".to_string(),
        retry_after_secs: 2,
    })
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

/// Stream a multipart field directly into a single `Vec<u8>` capped at `max_bytes`
/// so we never double-allocate (`Bytes` -> `.to_vec()`) or buffer past the cap.
async fn read_bounded_multipart_field(
    field: &mut Field<'_>,
    max_bytes: usize,
    too_large_msg: impl FnOnce() -> String,
) -> Result<Vec<u8>, ApiError> {
    let mut buf = Vec::new();
    while let Some(chunk) = field.chunk().await.map_err(map_multipart_error)? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ApiError::PayloadTooLarge(too_large_msg()));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn parse_lookup_upload_multipart(
    multipart: Multipart,
) -> Result<(Vec<u8>, String, CreateLookupTableConfig), ApiError> {
    parse_lookup_upload_multipart_with_limits(multipart, MAX_FILE_SIZE, MAX_LOOKUP_CONFIG_BYTES)
        .await
}

async fn parse_lookup_upload_multipart_with_limits(
    mut multipart: Multipart,
    max_file_bytes: usize,
    max_config_bytes: usize,
) -> Result<(Vec<u8>, String, CreateLookupTableConfig), ApiError> {
    let mut file_content: Option<Vec<u8>> = None;
    let mut filename: Option<String> = None;
    let mut config: Option<CreateLookupTableConfig> = None;

    // Parse multipart form data (propagate 400/413 multipart errors instead of swallowing them).
    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(map_multipart_error)?
    {
        let field_name = field.name().unwrap_or("").to_string();

        match field_name.as_str() {
            "file" => {
                filename = field.file_name().map(|s: &str| s.to_string());
                let max_mib = max_file_bytes / (1024 * 1024);
                file_content = Some(
                    read_bounded_multipart_field(&mut field, max_file_bytes, || {
                        if max_mib > 0 {
                            format!(
                                "File exceeds maximum allowed size ({max_mib} MiB / {max_file_bytes} bytes)"
                            )
                        } else {
                            format!("File exceeds maximum allowed size ({max_file_bytes} bytes)")
                        }
                    })
                    .await?,
                );
            }
            "config" => {
                let config_bytes =
                    read_bounded_multipart_field(&mut field, max_config_bytes, || {
                        format!(
                            "Lookup config exceeds maximum allowed size ({max_config_bytes} bytes)"
                        )
                    })
                    .await?;
                let config_str = String::from_utf8(config_bytes)
                    .map_err(|e| ApiError::BadRequest(format!("Invalid config UTF-8: {}", e)))?;
                config =
                    Some(serde_json::from_str(&config_str).map_err(|e| {
                        ApiError::BadRequest(format!("Invalid config JSON: {}", e))
                    })?);
            }
            _ => {}
        }
    }

    let content =
        file_content.ok_or_else(|| ApiError::BadRequest("No file provided".to_string()))?;
    let filename = filename.unwrap_or_else(|| "upload.dat".to_string());
    let config = config.ok_or_else(|| ApiError::BadRequest("No config provided".to_string()))?;

    Ok((content, filename, config))
}

/// Create a lookup table from file upload
///
/// POST /api/lookup-tables
///
/// Accepts multipart form data with:
/// - file: The file to upload (max 100 MiB)
/// - config: JSON configuration for the lookup table (max 64 KiB)
#[utoipa::path(
    post,
    path = "/api/lookup-tables",
    tag = "lookup",
    request_body(content = inline(CreateLookupTableConfig), content_type = "multipart/form-data"),
    responses(
        (status = 200, description = "Lookup table created successfully", body = CreateLookupTableResponse),
        (status = 400, description = "Bad request"),
        (status = 403, description = "Missing lookup:create, or lookup:edit when the table already exists"),
        (status = 413, description = "Upload exceeds maximum allowed size"),
        (status = 503, description = "Too many concurrent lookup table uploads in progress"),
    ),
    security(("api_key" = []))
)]
pub async fn create_lookup_table(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    multipart: Multipart,
) -> Result<Json<CreateLookupTableResponse>, ApiError> {
    ensure_permission(&auth, permissions::LOOKUP_CREATE)?;

    let _permit = acquire_lookup_upload_permit_from(&LOOKUP_UPLOAD_SEMAPHORE)?;

    let (raw_content, filename, config) = parse_lookup_upload_multipart(multipart).await?;

    // Validate table name
    if config.name.is_empty() {
        return Err(ApiError::BadRequest("Table name is required".to_string()));
    }

    if raw_content.len() > MAX_FILE_SIZE {
        return Err(ApiError::PayloadTooLarge(format!(
            "Upload exceeds maximum allowed size of {} bytes",
            MAX_FILE_SIZE
        )));
    }

    let explicit_format = if let Some(ref fmt) = config.format {
        Some(
            FileFormat::from_str(fmt)
                .ok_or_else(|| ApiError::BadRequest(format!("Invalid format: {}", fmt)))?,
        )
    } else {
        None
    };

    // Transparently decompress bounded `.zip` / `.gz` uploads (zero-copy for plain files;
    // immediately free the raw compressed buffer once decompressed).
    let content = match nanosiem_core::upload::decompress_bounded_auto(
        &raw_content,
        explicit_format,
        MAX_FILE_SIZE,
    )
    .map_err(|e| match e {
        nanosiem_core::upload::ArchiveError::DecompressedTooLarge { limit } => {
            ApiError::PayloadTooLarge(format!(
                "Decompressed archive exceeds maximum allowed size of {limit} bytes"
            ))
        }
        other => ApiError::BadRequest(format!("Failed to decompress file: {other}")),
    })? {
        std::borrow::Cow::Borrowed(_) => raw_content,
        std::borrow::Cow::Owned(decompressed) => {
            drop(raw_content);
            decompressed
        }
    };
    if nanosiem_core::upload::is_archive(&content) {
        return Err(ApiError::BadRequest(
            "Nested compressed archives are not supported".to_string(),
        ));
    }

    // Determine format
    let format = explicit_format
        .unwrap_or_else(|| FileParser::detect_format(&content).unwrap_or(FileFormat::Csv));

    // Build parser config
    let mut parser_config = UploadParserConfig {
        format,
        ..Default::default()
    };

    if let Some(ref delimiter) = config.csv_delimiter {
        if let Some(c) = delimiter.chars().next() {
            parser_config.csv_delimiter = c;
        }
    }

    parser_config.has_header = config.has_header.or(config.csv_has_headers);
    parser_config.custom_headers = config.custom_headers.clone();

    // Parse the file
    let parser = FileParser::new();
    let parse_result = parser
        .parse(&content, &parser_config)
        .map_err(|e| ApiError::BadRequest(format!("Failed to parse file: {}", e)))?;
    // Release the raw/decompressed upload buffer (up to 100 MiB) before flattening,
    // header sanitization, type detection, and ClickHouse insertion.
    drop(content);

    // Lookup tables feed detections and enrichment — a partially imported
    // file means silently wrong reference data. Reject the whole upload if
    // any row failed to parse, with per-row diagnostics (NAN-1363).
    if !parse_result.errors.is_empty() {
        const MAX_REPORTED: usize = 10;
        // `errors` keeps only the first ones; `failed` is the full count.
        let total = parse_result.failed;
        let detail: Vec<String> = parse_result
            .errors
            .iter()
            .take(MAX_REPORTED)
            .map(|e| format!("line {}: {}", e.line_number, e.error_message))
            .collect();
        let suffix = if total > MAX_REPORTED {
            format!("; and {} more", total - MAX_REPORTED)
        } else {
            String::new()
        };
        return Err(ApiError::BadRequest(format!(
            "File contains {} malformed record(s) — {}{}",
            total,
            detail.join("; "),
            suffix
        )));
    }

    if parse_result.records.is_empty() {
        return Err(ApiError::BadRequest(
            "No valid records found in file".to_string(),
        ));
    }

    // Convert parsed records to HashMap format
    let mut records: Vec<HashMap<String, serde_json::Value>> =
        parse_result.records.into_iter().map(|r| r.fields).collect();

    // Flatten nested JSON if requested
    if config.flatten_json {
        records = LookupService::flatten_records(records);
    }

    // Sanitize raw CSV/JSON headers to SQL-safe identifiers (NAN-513).
    // Real-world files use `Customer Id`, `First Name`, etc., which the
    // strict identifier validator rejects. We normalize them once here so
    // every downstream step (column detection, PK match, type overrides,
    // CREATE TABLE) sees the canonical names.
    let raw_headers: Vec<String> = records
        .iter()
        .flat_map(|r| r.keys().cloned())
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();
    let rename_map = sanitize_identifiers(raw_headers);
    let renamed_columns: Vec<RenamedColumn> = rename_map
        .iter()
        .filter(|(orig, sanitized)| orig.as_str() != sanitized.as_str())
        .map(|(original, sanitized)| RenamedColumn {
            original: original.clone(),
            sanitized: sanitized.clone(),
        })
        .collect();
    if !renamed_columns.is_empty() {
        for record in records.iter_mut() {
            let original_keys: Vec<String> = record.keys().cloned().collect();
            for key in original_keys {
                if let Some(canonical) = rename_map.get(&key) {
                    if canonical != &key {
                        if let Some(value) = record.remove(&key) {
                            record.insert(canonical.clone(), value);
                        }
                    }
                }
            }
        }
    }

    // Sanitize the requested PK so the user can pass either the raw header
    // (`'Customer Id'`) or the sanitized name (`'customer_id'`) — both work.
    let primary_key_sanitized = config
        .primary_key
        .as_ref()
        .map(|pk| rename_map.get(pk).cloned().unwrap_or_else(|| {
            nanosiem_core::sanitize_identifier(pk)
        }));

    // Detect column types
    let type_overrides: Option<Vec<nanosiem_core::ColumnTypeOverride>> =
        config.column_types.map(|overrides| {
            overrides
                .into_iter()
                .filter_map(|o| {
                    ColumnType::from_str(&o.data_type).map(|dt| nanosiem_core::ColumnTypeOverride {
                        column: rename_map
                            .get(&o.column)
                            .cloned()
                            .unwrap_or_else(|| nanosiem_core::sanitize_identifier(&o.column)),
                        data_type: dt,
                    })
                })
                .collect()
        });

    let columns = LookupService::detect_column_types(&records, type_overrides.as_deref());

    // Validate primary key exists in columns (matches against sanitized name)
    if let Some(ref pk) = primary_key_sanitized {
        if !columns.iter().any(|c| &c.name == pk) {
            return Err(ApiError::BadRequest(format!(
                "Primary key column '{}' not found in data",
                config.primary_key.as_deref().unwrap_or(pk)
            )));
        }
    }

    info!(
        table_name = %config.name,
        filename = %filename,
        record_count = records.len(),
        column_count = columns.len(),
        "Creating lookup table"
    );

    // Create lookup service
    let lookup_service = state.lookup_service.clone();

    // Check if table exists
    let table_exists = lookup_service
        .table_exists(&config.name)
        .await
        .map_err(|e| ApiError::InternalError(format!("Failed to check table existence: {}", e)))?;
    // `lookup:create` makes new tables. Replacing or appending to one that exists is an edit,
    // as on the row routes.
    if table_exists {
        ensure_permission(&auth, permissions::LOOKUP_EDIT)?;
    }

    let mode = config
        .mode
        .as_deref()
        .map(|m| match m.to_lowercase().as_str() {
            "append" => LookupMode::Append,
            _ => LookupMode::Replace,
        })
        .unwrap_or(LookupMode::Replace);

    let (table, records_inserted) = if table_exists {
        match mode {
            LookupMode::Replace => {
                // NAN-1362: atomic staging + swap. A failed/malformed insert
                // leaves the existing table and its data intact, instead of the
                // old drop-then-recreate-then-insert that wiped data on failure.
                let new_table = NewLookupTable {
                    name: config.name.clone(),
                    description: config.description.clone(),
                    columns,
                    primary_key: primary_key_sanitized.clone(),
                };

                let record_count = records.len();
                let table = lookup_service
                    .replace_table(new_table, records)
                    .await
                    .map_err(lookup_error_to_api)?;

                (table, record_count)
            }
            LookupMode::Append => {
                // Append to existing table
                let _table = lookup_service
                    .get_table(&config.name)
                    .await
                    .map_err(lookup_error_to_api)?;

                let inserted = lookup_service
                    .insert_records(&config.name, records)
                    .await
                    .map_err(lookup_error_to_api)?;

                // Get updated table info
                let updated_table = lookup_service
                    .get_table(&config.name)
                    .await
                    .map_err(lookup_error_to_api)?;

                (updated_table, inserted)
            }
        }
    } else {
        // Create new table
        let new_table = NewLookupTable {
            name: config.name.clone(),
            description: config.description.clone(),
            columns,
            primary_key: primary_key_sanitized.clone(),
        };

        let _table = lookup_service
            .create_table(new_table, Some(auth.user_id()))
            .await
            .map_err(lookup_error_to_api)?;

        let inserted = lookup_service
            .insert_records(&config.name, records)
            .await
            .map_err(lookup_error_to_api)?;

        // Get updated table with row count
        let updated_table = lookup_service
            .get_table(&config.name)
            .await
            .map_err(lookup_error_to_api)?;

        (updated_table, inserted)
    };

    info!(
        table_name = %config.name,
        records_inserted,
        "Lookup table created successfully"
    );

    state.emit_audit(
        AuditEvent::builder(AuditSource::Lookup, LOOKUP_TABLE_CREATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("lookup_table", Some(table.id), Some(table.name.clone()))
            .client_context(&client)
            .details(serde_json::json!({ "records_inserted": records_inserted }))
            .build(),
    );

    Ok(Json(CreateLookupTableResponse {
        table,
        records_inserted,
        renamed_columns,
    }))
}

/// List all lookup tables
///
/// GET /api/lookup/tables
#[utoipa::path(
    get,
    path = "/api/lookup-tables",
    tag = "lookup",
    responses(
        (status = 200, description = "Lookup tables retrieved successfully", body = Vec<LookupTable>),
        (status = 403, description = "Forbidden"),
    ),
    security(("api_key" = []))
)]
pub async fn list_lookup_tables(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<Vec<LookupTable>>, ApiError> {
    ensure_permission(&auth, permissions::LOOKUP_VIEW)?;

    let lookup_service = state.lookup_service.clone();

    let mut tables = lookup_service
        .list_tables()
        .await
        .map_err(lookup_error_to_api)?;
    if auth.is_limited_to_one_tenant() {
        // A staff member's name and email.
        tables.iter_mut().for_each(|table| table.created_by = None);
    }

    Ok(Json(tables))
}

/// Get a specific lookup table by name
///
/// GET /api/lookup/tables/:name
#[utoipa::path(
    get,
    path = "/api/lookup-tables/{name}",
    tag = "lookup",
    params(
        ("name" = String, Path, description = "Lookup table name")
    ),
    responses(
        (status = 200, description = "Lookup table retrieved successfully", body = LookupTable),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn get_lookup_table(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(name): Path<String>,
) -> Result<Json<LookupTable>, ApiError> {
    ensure_permission(&auth, permissions::LOOKUP_VIEW)?;

    let lookup_service = state.lookup_service.clone();

    let mut table = lookup_service
        .get_table(&name)
        .await
        .map_err(lookup_error_to_api)?;
    if auth.is_limited_to_one_tenant() {
        table.created_by = None;
    }

    Ok(Json(table))
}

/// Get sample rows from a lookup table
///
/// GET /api/lookup-tables/:name/sample
///
/// Query parameters:
/// - limit: Number of rows to return (default: 20, max: 100)
#[utoipa::path(
    get,
    path = "/api/lookup-tables/{name}/sample",
    tag = "lookup",
    params(
        ("name" = String, Path, description = "Lookup table name"),
        SampleQueryParams
    ),
    responses(
        (status = 200, description = "Sample rows retrieved successfully", body = SampleRowsResponse),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn get_lookup_table_sample(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(name): Path<String>,
    Query(params): Query<SampleQueryParams>,
) -> Result<Json<SampleRowsResponse>, ApiError> {
    ensure_permission(&auth, permissions::LOOKUP_VIEW)?;

    let lookup_service = state.lookup_service.clone();

    let limit = params.limit.unwrap_or(20).min(100);

    let rows = lookup_service
        .sample_rows(&name, limit)
        .await
        .map_err(lookup_error_to_api)?;

    Ok(Json(SampleRowsResponse { rows }))
}

/// Delete a lookup table
///
/// DELETE /api/lookup/tables/:name
#[utoipa::path(
    delete,
    path = "/api/lookup-tables/{name}",
    tag = "lookup",
    params(
        ("name" = String, Path, description = "Lookup table name")
    ),
    responses(
        (status = 200, description = "Lookup table deleted successfully", body = LookupDeleteResponse),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
        (status = 409, description = "Lookup table is referenced by detection rules", body = crate::error::ErrorResponse),
    ),
    security(("api_key" = []))
)]
pub async fn delete_lookup_table(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(name): Path<String>,
) -> Result<Json<LookupDeleteResponse>, ApiError> {
    ensure_permission(&auth, permissions::LOOKUP_DELETE)?;

    let lookup_service = state.lookup_service.clone();

    lookup_service
        .drop_table(&name)
        .await
        .map_err(|error| match error {
            nanosiem_core::LookupError::TableInUse(_) if !auth.has_permission(permissions::DETECTIONS_VIEW) => {
                ApiError::Conflict("Lookup table is used by detection rules. Remove those references before deleting it.".to_string())
            }
            other => lookup_error_to_api(other),
        })?;

    info!(table_name = %name, "Lookup table deleted");

    state.emit_audit(
        AuditEvent::builder(AuditSource::Lookup, LOOKUP_TABLE_DELETED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("lookup_table", None, Some(name))
            .client_context(&client)
            .build(),
    );

    Ok(Json(LookupDeleteResponse { success: true }))
}

/// Create a lookup table from schema definition (no file upload)
#[utoipa::path(
    post,
    path = "/api/lookup-tables/schema",
    tag = "lookup",
    request_body = CreateLookupTableFromSchemaRequest,
    responses(
        (status = 200, description = "Lookup table created from schema", body = LookupTable),
        (status = 400, description = "Bad request"),
        (status = 403, description = "Forbidden"),
    ),
    security(("api_key" = []))
)]
pub async fn create_lookup_table_from_schema(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(req): Json<CreateLookupTableFromSchemaRequest>,
) -> Result<Json<LookupTable>, ApiError> {
    ensure_permission(&auth, permissions::LOOKUP_CREATE)?;

    if req.name.is_empty() {
        return Err(ApiError::BadRequest("Table name is required".to_string()));
    }
    if req.columns.is_empty() {
        return Err(ApiError::BadRequest(
            "At least one column is required".to_string(),
        ));
    }

    // Convert column defs
    let columns: Vec<LookupColumn> = req
        .columns
        .into_iter()
        .map(|c| {
            let col_type = ColumnType::from_str(&c.data_type).unwrap_or(ColumnType::Text);
            LookupColumn::new(c.name, col_type, c.nullable)
        })
        .collect();

    // Validate primary key
    if let Some(ref pk) = req.primary_key {
        if !columns.iter().any(|c| &c.name == pk) {
            return Err(ApiError::BadRequest(format!(
                "Primary key column '{}' not found in columns",
                pk
            )));
        }
    }

    info!(table_name = %req.name, column_count = columns.len(), "Creating lookup table from schema");

    let lookup_service = state.lookup_service.clone();

    let new_table = NewLookupTable {
        name: req.name,
        description: req.description,
        columns,
        primary_key: req.primary_key,
    };

    let created = lookup_service
        .create_table(new_table, Some(auth.user_id()))
        .await
        .map_err(lookup_error_to_api)?;

    // Re-fetch via get_table so the response includes the JOIN-populated
    // creator summary (register_table only returns the FK, not name/email).
    let table = lookup_service
        .get_table(&created.name)
        .await
        .map_err(lookup_error_to_api)?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Lookup, LOOKUP_TABLE_CREATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("lookup_table", Some(table.id), Some(table.name.clone()))
            .client_context(&client)
            .build(),
    );

    Ok(Json(table))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, extract::DefaultBodyLimit, http::Request, routing::post, Router};
    use tower::ServiceExt;

    fn build_lookup_multipart(csv_bytes: &[u8]) -> Vec<u8> {
        let mut payload = Vec::with_capacity(csv_bytes.len() + 512);
        payload.extend_from_slice(
            b"--BOUND\r\nContent-Disposition: form-data; name=\"file\"; filename=\"assets.csv\"\r\nContent-Type: text/csv\r\n\r\n",
        );
        payload.extend_from_slice(csv_bytes);
        payload.extend_from_slice(
            b"\r\n--BOUND\r\nContent-Disposition: form-data; name=\"config\"\r\n\r\n{\"name\":\"assets\"}\r\n--BOUND--\r\n",
        );
        payload
    }

    #[test]
    fn map_multipart_status_error_preserves_413_with_mib_limit_and_400() {
        let too_large = map_multipart_status_error(StatusCode::PAYLOAD_TOO_LARGE, "length limit exceeded");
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
    async fn lookup_multipart_accepts_over_2mib_under_max_upload_limit_and_returns_413_when_over_limit() {
        async fn echo_upload_size(multipart: Multipart) -> Result<String, ApiError> {
            let (content, filename, config) = parse_lookup_upload_multipart(multipart).await?;
            Ok(format!("{}:{}:{}", config.name, filename, content.len()))
        }

        // 1. With DefaultBodyLimit::max(MAX_UPLOAD_SIZE), a 2.5 MiB CSV upload succeeds
        //    (previously failed under Axum's 2 MiB default limit with swallowed 400 "No file provided").
        let large_router = Router::new().route(
            "/api/lookup-tables",
            post(echo_upload_size).layer(DefaultBodyLimit::max(crate::routes::MAX_UPLOAD_SIZE)),
        );
        let mut big_csv = b"ip,owner\n".to_vec();
        while big_csv.len() < 2_500_000 {
            big_csv.extend_from_slice(b"10.0.0.1,secops-team-alpha\n");
        }
        let body = build_lookup_multipart(&big_csv);
        let req = Request::builder()
            .method("POST")
            .uri("/api/lookup-tables")
            .header("content-type", "multipart/form-data; boundary=BOUND")
            .body(Body::from(body))
            .unwrap();
        let resp = large_router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let resp_bytes = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&resp_bytes).unwrap(),
            format!("assets:assets.csv:{}", big_csv.len())
        );

        // 2. When exceeding the configured DefaultBodyLimit, returns 413 Payload Too Large
        //    with a JSON error body naming the upload size limit (NOT swallowed into 400).
        let tight_router = Router::new().route(
            "/api/lookup-tables",
            post(echo_upload_size).layer(DefaultBodyLimit::max(1024)),
        );
        let oversized_csv = vec![b'a'; 4096];
        let req = Request::builder()
            .method("POST")
            .uri("/api/lookup-tables")
            .header("content-type", "multipart/form-data; boundary=BOUND")
            .body(Body::from(build_lookup_multipart(&oversized_csv)))
            .unwrap();
        let resp = tight_router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let body_413 = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let body_413_json: serde_json::Value = serde_json::from_slice(&body_413)
            .expect("413 response must be valid JSON ErrorResponse");
        let msg_413 = body_413_json["error"]["message"]
            .as_str()
            .unwrap_or_default();
        assert!(
            msg_413.contains("105 MiB") && msg_413.contains("maximum allowed size"),
            "413 JSON body must include the MiB limit: {body_413_json}"
        );

        // 3. Per-field file cap (tight-cap test mirroring MAX_FILE_SIZE = 100 MiB) returns 413.
        async fn bounded_handler(multipart: Multipart) -> Result<String, ApiError> {
            let (content, _filename, _config) =
                parse_lookup_upload_multipart_with_limits(multipart, 512, 128).await?;
            Ok(content.len().to_string())
        }
        let field_cap_router = Router::new().route(
            "/api/lookup-tables",
            post(bounded_handler).layer(DefaultBodyLimit::max(crate::routes::MAX_UPLOAD_SIZE)),
        );
        let req = Request::builder()
            .method("POST")
            .uri("/api/lookup-tables")
            .header("content-type", "multipart/form-data; boundary=BOUND")
            .body(Body::from(build_lookup_multipart(&vec![b'x'; 1024])))
            .unwrap();
        let resp = field_cap_router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let file_cap_body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let file_cap_text = std::str::from_utf8(&file_cap_body).unwrap();
        assert!(
            file_cap_text.contains("File exceeds maximum allowed size"),
            "oversized file field must report file size limit: {file_cap_text}"
        );

        // 4. Per-field config cap (tight-cap test mirroring MAX_LOOKUP_CONFIG_BYTES = 64 KiB) returns 413.
        let mut big_cfg_payload = Vec::new();
        big_cfg_payload.extend_from_slice(
            b"--BOUND\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.csv\"\r\n\r\na,b\n1,2\n",
        );
        big_cfg_payload.extend_from_slice(
            b"\r\n--BOUND\r\nContent-Disposition: form-data; name=\"config\"\r\n\r\n{\"name\":\"",
        );
        big_cfg_payload.extend_from_slice(&vec![b'k'; 256]);
        big_cfg_payload.extend_from_slice(b"\"}\r\n--BOUND--\r\n");
        let req = Request::builder()
            .method("POST")
            .uri("/api/lookup-tables")
            .header("content-type", "multipart/form-data; boundary=BOUND")
            .body(Body::from(big_cfg_payload))
            .unwrap();
        let resp = field_cap_router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let cfg_cap_body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let cfg_cap_text = std::str::from_utf8(&cfg_cap_body).unwrap();
        assert!(
            cfg_cap_text.contains("Lookup config exceeds maximum allowed size"),
            "oversized config field must report config size limit: {cfg_cap_text}"
        );

        // 5. Truncated/malformed multipart body returns 400 Bad Request with multipart error
        //    rather than silently swallowing the error.
        let malformed_router = Router::new().route(
            "/api/lookup-tables",
            post(echo_upload_size).layer(DefaultBodyLimit::max(crate::routes::MAX_UPLOAD_SIZE)),
        );
        let req = Request::builder()
            .method("POST")
            .uri("/api/lookup-tables")
            .header("content-type", "multipart/form-data; boundary=BOUND")
            .body(Body::from(b"--BOUND\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\ntruncated".to_vec()))
            .unwrap();
        let resp = malformed_router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let err_body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let err_text = std::str::from_utf8(&err_body).unwrap();
        assert!(
            err_text.contains("Invalid multipart upload"),
            "malformed multipart error must propagate instead of returning 'No file provided': {err_text}"
        );
    }

    #[test]
    fn lookup_upload_concurrency_gate_rejects_excess_with_503_backpressure() {
        let sem = tokio::sync::Semaphore::new(2);
        let _p1 = acquire_lookup_upload_permit_from(&sem).expect("permit 1");
        let _p2 = acquire_lookup_upload_permit_from(&sem).expect("permit 2");
        let err = acquire_lookup_upload_permit_from(&sem)
            .expect_err("3rd concurrent upload must fail fast with 503 backpressure");
        assert_eq!(err.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(matches!(err, ApiError::Backpressure { .. }));
    }
}
