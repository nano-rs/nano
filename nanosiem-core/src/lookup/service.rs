// SPDX-License-Identifier: AGPL-3.0-or-later

//! Lookup service for managing lookup tables
//!
//! Provides high-level operations for creating, querying, and managing
//! lookup tables used for search enrichment.
//!
//! Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.7, 3.1, 3.2, 3.3, 3.4, 3.5, 5.3, 5.4

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use thiserror::Error;
use tracing::instrument;
use uuid::Uuid;

use super::clickhouse_repository::ClickHouseLookupRepository;
use super::postgres_repository::PostgresLookupRepository;
use super::repository::{
    LookupRepositoryError, LookupStorageBackend, LookupStore, RuleReferenceRow,
};
use super::types::*;
use crate::upload::ColumnType;

#[derive(Error, Debug)]
pub enum LookupError {
    #[error("Repository error: {0}")]
    RepositoryError(String),
    #[error("Table not found: {0}")]
    TableNotFound(String),
    #[error("Table already exists: {0}")]
    TableAlreadyExists(String),
    #[error("Invalid table name: {0}")]
    InvalidTableName(String),
    #[error("Invalid column: {0}")]
    InvalidColumn(String),
    /// A database error caused by the uploaded data/schema rather than
    /// infrastructure (e.g. a value that doesn't match its column type, a
    /// duplicate primary key, too many columns). Surfaced as a 4xx, not a 500.
    #[error("Invalid upload data: {0}")]
    InvalidData(String),
    #[error("Row limit exceeded: maximum {0} rows allowed")]
    RowLimitExceeded(i64),
    #[error("Primary key column not found in columns: {0}")]
    PrimaryKeyNotFound(String),
    #[error("Row not found: {0}")]
    RowNotFound(i64),
    #[error("Lookup table is referenced by detection rules: {0}")]
    TableInUse(String),
    #[error("Lookup table is still referenced by related records")]
    ReferenceConflict,
    #[error("Lookup table was modified concurrently: {0}")]
    ConcurrentModification(String),
}

/// Action to apply to a lookup row's allowlist TTL metadata during an update
/// (`LookupService::update_row_with_expiration`, NAN-6447).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowTtlUpdate {
    /// Leave any existing per-row TTL entry untouched.
    Unchanged,
    /// Set or extend the row's expiration timestamp.
    Set(chrono::DateTime<chrono::Utc>),
    /// Explicitly clear the row's expiration (making it permanent).
    Clear,
}

impl From<LookupRepositoryError> for LookupError {
    fn from(err: LookupRepositoryError) -> Self {
        match err {
            LookupRepositoryError::TableNotFound(n) => LookupError::TableNotFound(n),
            LookupRepositoryError::ReferenceConflict => LookupError::ReferenceConflict,
            LookupRepositoryError::TableInUse(rules) => LookupError::TableInUse(rules),
            LookupRepositoryError::ConcurrentModification(n) => {
                LookupError::ConcurrentModification(n)
            }
            LookupRepositoryError::TableAlreadyExists(n) => LookupError::TableAlreadyExists(n),
            LookupRepositoryError::InvalidTableName(n) => LookupError::InvalidTableName(n),
            LookupRepositoryError::InvalidColumnName(n) => LookupError::InvalidColumn(n),
            LookupRepositoryError::PrimaryKeyNotFound(n) => LookupError::PrimaryKeyNotFound(n),
            LookupRepositoryError::RowLimitExceeded(n) => LookupError::RowLimitExceeded(n),
            LookupRepositoryError::RowNotFound(id) => LookupError::RowNotFound(id),
            // NAN-1361: a malformed-but-parseable upload (e.g. a value that can't
            // be coerced to its inferred column type, a duplicate primary key, or
            // too many columns) fails at the DB layer. Classify those input-caused
            // errors as a validation error (4xx) instead of an internal 500.
            LookupRepositoryError::DatabaseError(e) => {
                let sqlstate = e.as_database_error().and_then(|d| d.code());
                match sqlstate.as_deref().and_then(input_error_message) {
                    Some(msg) => LookupError::InvalidData(msg.to_string()),
                    None => LookupError::RepositoryError(e.to_string()),
                }
            }
            // ClickHouse-backed storage errors (NAN-1581). Mirror the Postgres
            // SQLSTATE classifier: a CH exception caused by the uploaded
            // data/types (TYPE_MISMATCH / CANNOT_PARSE_*) is a 4xx user error;
            // anything else is treated as a 500-class infra failure.
            LookupRepositoryError::ClickHouseError(msg) => match ch_input_error_message(&msg) {
                Some(m) => LookupError::InvalidData(m.to_string()),
                None => LookupError::RepositoryError(msg),
            },
        }
    }
}

/// Map a Postgres `SQLSTATE` to a user-facing validation message when the error
/// is caused by the uploaded data/schema rather than infrastructure. Returns
/// `None` for classes that indicate a genuine server/infra failure (→ 500).
///
/// Classes (first two chars): `22` data-exception, `23` integrity-constraint
/// violation, `54` program-limit-exceeded. We deliberately do NOT include the
/// whole `42` class (syntax/access) — those usually indicate a real bug — but we
/// do special-case `42804` (datatype_mismatch), which in the dynamic
/// lookup-insert path is always caused by the uploaded data (NAN-1361).
fn input_error_message(sqlstate: &str) -> Option<&'static str> {
    // 42804 datatype_mismatch: belt-and-suspenders behind the typed-NULL bind
    // fix in `repository::bind_value` — any residual mismatch is a 4xx, not 500.
    if sqlstate == "42804" {
        return Some("a value in the upload is not valid for its column type");
    }
    match sqlstate.get(..2) {
        Some("22") => Some("a value in the upload is not valid for its column type"),
        Some("23") => Some("the upload violates a table constraint (e.g. a duplicate primary key)"),
        Some("54") => Some("the upload exceeds a database limit (e.g. too many columns)"),
        _ => None,
    }
}

/// Map a ClickHouse exception message to a user-facing validation message when
/// the error is caused by the uploaded data/types rather than infrastructure
/// (NAN-1581 — the CH analogue of [`input_error_message`]).
///
/// The `clickhouse` crate surfaces server errors as a string carrying the
/// ClickHouse error NAME and/or numeric code (e.g. `Code: 53. DB::Exception ...
/// TYPE_MISMATCH`). We classify the data-caused families — TYPE_MISMATCH (53),
/// the CANNOT_PARSE_* family (6/27/38/41/72/...), CANNOT_CONVERT_TYPE (70),
/// VALUE_IS_OUT_OF_RANGE_OF_DATA_TYPE (69), ILLEGAL_TYPE_OF_ARGUMENT (43) — as a
/// 4xx; everything else (connection failures, memory limits, unknown table,
/// etc.) stays a 500.
fn ch_input_error_message(msg: &str) -> Option<&'static str> {
    let upper = msg.to_ascii_uppercase();
    // Name-based detection (preferred — stable across CH versions).
    const DATA_ERROR_NAMES: &[&str] = &[
        "TYPE_MISMATCH",
        "CANNOT_PARSE_",
        "CANNOT_CONVERT_TYPE",
        "VALUE_IS_OUT_OF_RANGE_OF_DATA_TYPE",
        "ILLEGAL_TYPE_OF_ARGUMENT",
        "DUPLICATE_COLUMN",
    ];
    if DATA_ERROR_NAMES.iter().any(|n| upper.contains(n)) {
        return Some("a value in the upload is not valid for its column type");
    }
    None
}

/// Service for lookup table operations.
///
/// Holds a backend-agnostic [`LookupStore`] (NAN-1581). The active backend is
/// chosen at construction — `new(..)` keeps the legacy
/// `LookupService::new(LookupRepository::new(pg))` call sites working
/// (PostgreSQL), while [`LookupService::with_backend`] selects per the
/// `LOOKUP_STORAGE_BACKEND` flag.
#[derive(Clone)]
pub struct LookupService {
    repository: Arc<dyn LookupStore>,
}

/// What the values of one column have in common so far.
struct ColumnStats {
    non_null: usize,
    json: bool,
    integer: bool,
    float: bool,
    boolean: bool,
    timestamp: bool,
}

impl Default for ColumnStats {
    fn default() -> Self {
        Self { non_null: 0, json: false, integer: true, float: true, boolean: true, timestamp: true }
    }
}

impl ColumnStats {
    fn observe(&mut self, value: &serde_json::Value) {
        use serde_json::Value;
        if value.is_null() {
            return;
        }
        self.non_null += 1;
        match value {
            Value::Number(n) => {
                self.boolean = false;
                self.timestamp = false;
                if n.is_f64() && !n.is_i64() {
                    self.integer = false;
                }
            }
            Value::Bool(_) => {
                self.integer = false;
                self.float = false;
                self.timestamp = false;
            }
            Value::String(s) => {
                self.integer = false;
                self.float = false;
                self.boolean = false;
                self.timestamp = self.timestamp && LookupService::looks_like_timestamp(s);
            }
            Value::Object(_) | Value::Array(_) => self.json = true,
            Value::Null => {}
        }
    }

    /// The most specific type that fits every value; no values means text.
    fn detected_type(&self) -> ColumnType {
        if self.non_null == 0 {
            ColumnType::Text
        } else if self.json {
            ColumnType::Json
        } else if self.boolean {
            ColumnType::Boolean
        } else if self.integer {
            ColumnType::Integer
        } else if self.float {
            ColumnType::Float
        } else if self.timestamp {
            ColumnType::Timestamp
        } else {
            ColumnType::Text
        }
    }
}

impl LookupService {
    /// Create a new lookup service from any storage backend.
    ///
    /// Backward-compatible: existing callers pass a `LookupRepository`
    /// (= `PostgresLookupRepository`), which implements `LookupStore`.
    pub fn new<S: LookupStore + 'static>(repository: S) -> Self {
        Self {
            repository: Arc::new(repository),
        }
    }

    /// Create a lookup service from an already-shared store handle.
    pub fn from_store(repository: Arc<dyn LookupStore>) -> Self {
        Self { repository }
    }

    /// Create a lookup service whose ROW-DATA backend is selected by the given
    /// [`LookupStorageBackend`] (registry always stays in Postgres).
    ///
    /// `pg` backs the registry (and the Postgres row data when selected); `ch`
    /// backs the ClickHouse row data when selected. Defaulting to
    /// `LookupStorageBackend::from_env()` (default `postgres`) preserves
    /// existing behavior.
    pub fn with_backend(
        backend: LookupStorageBackend,
        pg: sqlx::PgPool,
        ch: clickhouse::Client,
    ) -> Self {
        let store: Arc<dyn LookupStore> = match backend {
            LookupStorageBackend::Postgres => Arc::new(PostgresLookupRepository::new(pg)),
            LookupStorageBackend::ClickHouse => Arc::new(ClickHouseLookupRepository::new(pg, ch)),
        };
        Self { repository: store }
    }

    // ========================================================================
    // Table Management
    // ========================================================================

    /// List all lookup tables
    #[instrument(skip(self))]
    pub async fn list_tables(&self) -> Result<Vec<LookupTable>, LookupError> {
        Ok(self.repository.list_tables().await?)
    }

    /// Get a lookup table by name
    #[instrument(skip(self))]
    pub async fn get_table(&self, name: &str) -> Result<LookupTable, LookupError> {
        Ok(self.repository.get_table(name).await?)
    }

    /// Find detection rules whose query body references the given lookup table.
    ///
    /// See [`LookupRepository::find_rules_referencing`] for matching semantics.
    #[instrument(skip(self))]
    pub async fn find_rules_referencing(
        &self,
        name: &str,
    ) -> Result<Vec<RuleReferenceRow>, LookupError> {
        Ok(self.repository.find_rules_referencing(name).await?)
    }

    /// Check if a lookup table exists
    #[instrument(skip(self))]
    pub async fn table_exists(&self, name: &str) -> Result<bool, LookupError> {
        Ok(self.repository.table_exists(name).await?)
    }

    /// Create a new lookup table.
    ///
    /// This creates both the registry entry and the actual PostgreSQL table.
    /// `created_by_user_id` records the creator on the registry row; pass
    /// `None` for system-internal callers without a user context.
    #[instrument(skip(self))]
    pub async fn create_table(
        &self,
        new_table: NewLookupTable,
        created_by_user_id: Option<uuid::Uuid>,
    ) -> Result<LookupTable, LookupError> {
        // Validate table name
        if new_table.name.is_empty() {
            return Err(LookupError::InvalidTableName(
                "Table name cannot be empty".to_string(),
            ));
        }

        // Validate columns
        if new_table.columns.is_empty() {
            return Err(LookupError::InvalidColumn(
                "At least one column is required".to_string(),
            ));
        }

        // Validate primary key exists in columns
        if let Some(ref pk) = new_table.primary_key {
            if !new_table.columns.iter().any(|c| &c.name == pk) {
                return Err(LookupError::PrimaryKeyNotFound(pk.clone()));
            }
        }

        let _mutation_lock = self.repository.lock_logical_table(&new_table.name).await?;
        if self.repository.table_exists(&new_table.name).await? {
            return Err(LookupError::TableAlreadyExists(new_table.name));
        }

        // NAN-5230: a fresh, unique physical name. The sanitized
        // `lookup_<name>` is shared by logical names that differ only in case
        // or punctuation, so reusing it would adopt (and on a later failure
        // drop) another lookup's table.
        let actual_table_name = new_table.generate_unique_table_name();

        self.repository
            .record_staged_generation(&new_table.name, &actual_table_name)
            .await?;

        // Create the dynamic table. The PostgreSQL store refuses an existing
        // name (`TableAlreadyExists`) rather than reusing it; that table is not
        // this call's to clean up, so only a table this call created is dropped.
        if let Err(error) = self
            .repository
            .create_dynamic_table(
                &actual_table_name,
                &new_table.columns,
                new_table.primary_key.as_deref(),
            )
            .await
        {
            if !matches!(error, LookupRepositoryError::TableAlreadyExists(_)) {
                let _ = self.repository.cleanup_generation(&actual_table_name).await;
            }
            return Err(error.into());
        }

        // Register in the lookup tables registry
        let table = match self
            .repository
            .register_table(&new_table, &actual_table_name, created_by_user_id)
            .await
        {
            Ok(table) => table,
            Err(error) => {
                let _ = self.repository.cleanup_generation(&actual_table_name).await;
                return Err(error.into());
            }
        };
        if let Err(error) = self
            .repository
            .mark_generation_live(&actual_table_name)
            .await
        {
            tracing::warn!(physical_name = %actual_table_name, %error, "live lookup generation remains in cleanup journal; reconciler will clear it safely");
        }

        Ok(table)
    }

    /// Atomically replace an existing lookup table's schema + data (NAN-1362).
    ///
    /// Builds and populates a fresh, uniquely-named *staging* table first; only
    /// if that fully succeeds does it swap the staging table in for the live one
    /// inside a single transaction (`swap_staged_table`). A malformed or failing
    /// payload therefore leaves the existing table and its data completely
    /// intact — replacing the old drop-then-recreate-then-insert flow that
    /// destroyed data when the insert failed. The table must already exist.
    #[instrument(skip(self, records))]
    pub async fn replace_table(
        &self,
        new_table: NewLookupTable,
        records: Vec<HashMap<String, serde_json::Value>>,
    ) -> Result<LookupTable, LookupError> {
        if new_table.columns.is_empty() {
            return Err(LookupError::InvalidColumn(
                "At least one column is required".to_string(),
            ));
        }
        if let Some(ref pk) = new_table.primary_key {
            if !new_table.columns.iter().any(|c| &c.name == pk) {
                return Err(LookupError::PrimaryKeyNotFound(pk.clone()));
            }
        }
        if records.len() as i64 > MAX_LOOKUP_TABLE_ROWS {
            return Err(LookupError::RowLimitExceeded(MAX_LOOKUP_TABLE_ROWS));
        }

        let _mutation_lock = self.repository.lock_logical_table(&new_table.name).await?;

        // The table must already exist for a replace; keep its physical name.
        let existing = self.repository.get_table(&new_table.name).await?;

        // Fresh, uniquely-named staging table (bounded to Postgres' 63-byte
        // identifier limit). The live table is never touched until the swap.
        // The staging name BECOMES the physical name once the registry pointer
        // switches (NAN-2875 review fix), so derive it from the logical name
        // rather than the current physical one: repeated replaces must not keep
        // stacking `_stg_` suffixes.
        let base = new_table.physical_name_base();
        let staging = format!(
            "{}_stg_{}",
            base,
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        let pk = new_table.primary_key.as_deref();

        self.repository
            .record_staged_generation(&new_table.name, &staging)
            .await?;
        if let Err(error) = self
            .repository
            .create_dynamic_table(&staging, &new_table.columns, pk)
            .await
        {
            let _ = self.repository.cleanup_generation(&staging).await;
            return Err(error.into());
        }

        // The ClickHouse staging name is not yet in the registry. Its encoder
        // falls back to the first supplied column for key_raw, so put the
        // requested key first for this insert without changing stored schema.
        let mut insert_columns = new_table.columns.clone();
        if let Some(pk) = pk {
            if let Some(index) = insert_columns.iter().position(|column| column.name == pk) {
                insert_columns.swap(0, index);
            }
        }

        let inserted = match self
            .repository
            .insert_records(&staging, &insert_columns, &records)
            .await
        {
            Ok(n) => n,
            Err(e) => {
                // Clean up staging; the live table + data are untouched.
                let _ = self.repository.cleanup_generation(&staging).await;
                return Err(e.into());
            }
        };

        if let Err(e) = self
            .repository
            .swap_staged_table(
                &existing.table_name,
                &staging,
                &new_table.name,
                &new_table.columns,
                pk,
                inserted as i64,
            )
            .await
        {
            let _ = self.repository.cleanup_generation(&staging).await;
            return Err(e.into());
        }

        Ok(self.repository.get_table(&new_table.name).await?)
    }

    /// Drop a lookup table
    ///
    /// This removes both the registry entry and the actual PostgreSQL table.
    #[instrument(skip(self))]
    pub async fn drop_table(&self, name: &str) -> Result<(), LookupError> {
        let _mutation_lock = self.repository.lock_logical_table(name).await?;
        let table = self.repository.get_table(name).await?;
        // The reference check (parsed rule queries) and the registry delete run
        // in one serialized transaction inside the store (NAN-2875 review fix);
        // a referenced table comes back as `TableInUse`.
        self.repository.delete_table(&table).await?;
        Ok(())
    }

    /// Insert records into a lookup table (append mode)
    #[instrument(skip(self, records))]
    pub async fn insert_records(
        &self,
        table_name: &str,
        records: Vec<HashMap<String, serde_json::Value>>,
    ) -> Result<usize, LookupError> {
        let _mutation_lock = self.repository.lock_logical_table(table_name).await?;
        let table = self.repository.get_table(table_name).await?;

        // Check row limit
        let current_count = self
            .repository
            .get_table_row_count(&table.table_name)
            .await?;
        if current_count + records.len() as i64 > MAX_LOOKUP_TABLE_ROWS {
            return Err(LookupError::RowLimitExceeded(MAX_LOOKUP_TABLE_ROWS));
        }

        // Insert records
        let inserted = self
            .repository
            .insert_records(&table.table_name, &table.columns, &records)
            .await?;

        // Update stats
        let new_count = self
            .repository
            .get_table_row_count(&table.table_name)
            .await?;
        let size = self
            .repository
            .get_table_size(&table.table_name)
            .await
            .unwrap_or(0);
        self.repository
            .update_table_stats(table_name, new_count, size)
            .await?;

        Ok(inserted)
    }

    /// Insert a replay-safe append batch using stable per-run row identities.
    #[instrument(skip(self, records))]
    pub async fn insert_records_idempotent(
        &self,
        table_name: &str,
        records: Vec<HashMap<String, serde_json::Value>>,
        idempotency_key: Uuid,
    ) -> Result<usize, LookupError> {
        let _mutation_lock = self.repository.lock_logical_table(table_name).await?;
        let table = self.repository.get_table(table_name).await?;
        let (current_count, missing) = self
            .repository
            .idempotent_record_counts(&table.table_name, idempotency_key, records.len())
            .await?;
        if current_count + missing as i64 > MAX_LOOKUP_TABLE_ROWS {
            return Err(LookupError::RowLimitExceeded(MAX_LOOKUP_TABLE_ROWS));
        }

        let inserted = self
            .repository
            .insert_records_idempotent(&table.table_name, &table.columns, &records, idempotency_key)
            .await?;

        let new_count = self
            .repository
            .get_table_row_count(&table.table_name)
            .await?;
        let size = self
            .repository
            .get_table_size(&table.table_name)
            .await
            .unwrap_or(0);
        self.repository
            .update_table_stats(table_name, new_count, size)
            .await?;

        Ok(inserted)
    }

    /// Replace all records in a lookup table
    #[instrument(skip(self, records))]
    pub async fn replace_records(
        &self,
        table_name: &str,
        records: Vec<HashMap<String, serde_json::Value>>,
    ) -> Result<usize, LookupError> {
        let _mutation_lock = self.repository.lock_logical_table(table_name).await?;
        let (inserted, _cleared_ttls) = self.replace_records_locked(table_name, records).await?;
        Ok(inserted)
    }

    /// Caller MUST hold `self.repository.lock_logical_table(table_name)`.
    /// Truncates existing data, clears any tracked per-row allowlist TTLs,
    /// inserts replacement records, and updates table stats.
    async fn replace_records_locked(
        &self,
        table_name: &str,
        records: Vec<HashMap<String, serde_json::Value>>,
    ) -> Result<(usize, u64), LookupError> {
        let table = self.repository.get_table(table_name).await?;

        // Check row limit
        if records.len() as i64 > MAX_LOOKUP_TABLE_ROWS {
            return Err(LookupError::RowLimitExceeded(MAX_LOOKUP_TABLE_ROWS));
        }

        // Truncate existing data and clear stale per-row allowlist TTLs
        self.repository
            .truncate_dynamic_table(&table.table_name)
            .await?;
        let cleared_ttls = self.repository.clear_table_row_ttls(table.id).await?;

        // Insert new records
        let inserted = self
            .repository
            .insert_records(&table.table_name, &table.columns, &records)
            .await?;

        // Update stats
        let new_count = self
            .repository
            .get_table_row_count(&table.table_name)
            .await?;
        let size = self
            .repository
            .get_table_size(&table.table_name)
            .await
            .unwrap_or(0);
        self.repository
            .update_table_stats(table_name, new_count, size)
            .await?;

        Ok((inserted, cleared_ttls))
    }

    // ========================================================================
    // Row-Level CRUD
    // ========================================================================

    /// List rows with pagination
    #[instrument(skip(self))]
    pub async fn list_rows(
        &self,
        table_name: &str,
        page: i64,
        page_size: i64,
    ) -> Result<LookupRowsPage, LookupError> {
        let page_size = page_size.clamp(1, 100);
        let page = page.max(1);
        let offset = (page - 1) * page_size;

        let (mut rows, total) = self.consistent_rows(table_name, page_size, offset).await?;
        // NAN-5715: `_row_id` crosses the API as a string (19-digit ids round
        // as JSON numbers in the browser, and an edit then wrote a new row).
        super::row_id::stringify_row_ids(&mut rows);
        let total_pages = if total == 0 {
            1
        } else {
            (total + page_size - 1) / page_size
        };

        Ok(LookupRowsPage {
            rows,
            total,
            page,
            page_size,
            total_pages,
        })
    }

    /// Internal columns injected by the storage backends that must never leak
    /// into search results (`inputlookup`) or other consumer surfaces.
    ///
    /// Postgres surfaces `_row_id` (BIGSERIAL surrogate); the ClickHouse backend
    /// exposes the same `_row_id` plus carries `row_id`/`version`/`deleted`/
    /// `key_lc`/`lookup_table_name` internally — but those never reach the
    /// decoded HashMap (see `ClickHouseLookupRepository::decode_row`). We strip
    /// the full set defensively so a future backend change can't leak them.
    const INTERNAL_ROW_COLUMNS: &'static [&'static str] = &[
        "_row_id",
        "row_id",
        "version",
        "deleted",
        "key_lc",
        "lookup_table_name",
    ];

    /// Read one physical generation, then verify that its registry pointer is
    /// still current. Replace publishes the pointer before retiring the old
    /// generation, so a reader that overlaps the switch retries against the
    /// new snapshot instead of surfacing a transient missing table or row set.
    async fn consistent_rows(
        &self,
        table_name: &str,
        limit: i64,
        offset: i64,
    ) -> Result<(Vec<HashMap<String, serde_json::Value>>, i64), LookupError> {
        const MAX_ATTEMPTS: usize = 32;
        for _ in 0..MAX_ATTEMPTS {
            let snapshot = self.repository.get_table(table_name).await?;
            let read = self
                .repository
                .list_rows(&snapshot.table_name, &snapshot.columns, limit, offset)
                .await;
            let current = self.repository.get_table(table_name).await?;
            if current.table_name != snapshot.table_name {
                continue;
            }
            return Ok(read?);
        }
        Err(LookupError::ConcurrentModification(table_name.to_string()))
    }

    /// Read EVERY live (deduped, non-tombstoned) row of a lookup table as
    /// user-column-only records — the full-table read backing
    /// `| inputlookup <internal_table>` (NAN-1581 Phase 5).
    ///
    /// Reuses the backend's deduped `list_rows` read (argMax/GROUP BY on the
    /// ClickHouse backend; a single deduped `SELECT *` on Postgres) rather than
    /// hand-rolling a raw query — so duplicate versions and tombstones are never
    /// returned. Internal columns (`_row_id` et al.) are stripped from every
    /// row. Bounded by [`MAX_LOOKUP_TABLE_ROWS`].
    #[instrument(skip(self))]
    pub async fn read_all_rows(
        &self,
        table_name: &str,
    ) -> Result<Vec<HashMap<String, serde_json::Value>>, LookupError> {
        // Single generation-consistent read of the whole table (bounded).
        let (mut rows, _total) = self
            .consistent_rows(table_name, MAX_LOOKUP_TABLE_ROWS, 0)
            .await?;

        for row in &mut rows {
            for col in Self::INTERNAL_ROW_COLUMNS {
                row.remove(*col);
            }
        }

        Ok(rows)
    }

    /// Insert a single row and return the assigned _row_id
    #[instrument(skip(self, record))]
    pub async fn insert_row(
        &self,
        table_name: &str,
        record: HashMap<String, serde_json::Value>,
    ) -> Result<i64, LookupError> {
        let ids = self.insert_rows(table_name, vec![record]).await?;
        Ok(ids[0])
    }

    /// Insert multiple rows in batch, returning assigned _row_ids.
    /// Performs a single table lookup, one row-limit check, and one stats update.
    #[instrument(skip(self, records))]
    pub async fn insert_rows(
        &self,
        table_name: &str,
        records: Vec<HashMap<String, serde_json::Value>>,
    ) -> Result<Vec<i64>, LookupError> {
        if records.is_empty() {
            return Ok(vec![]);
        }

        let _mutation_lock = self.repository.lock_logical_table(table_name).await?;
        let (_table, row_ids) = self.insert_rows_locked(table_name, records).await?;
        Ok(row_ids)
    }

    /// Insert rows and durably record optional per-row allowlist expirations under
    /// one logical table mutation lock (NAN-6447).
    ///
    /// Fails closed when explicit TTL metadata cannot be persisted: best-effort
    /// deletes the newly inserted `row_ids` while still holding the table lock,
    /// then returns the database error.
    #[instrument(skip(self, records, per_row_expires, ttl_repo))]
    pub async fn insert_rows_with_expirations(
        &self,
        table_name: &str,
        records: Vec<HashMap<String, serde_json::Value>>,
        per_row_expires: Vec<Option<chrono::DateTime<chrono::Utc>>>,
        created_by: Option<Uuid>,
        ttl_repo: &super::allowlist_ttl::LookupAllowlistTtlRepository,
    ) -> Result<(Vec<i64>, u64), LookupError> {
        if records.is_empty() {
            return Ok((vec![], 0));
        }

        let _mutation_lock = self.repository.lock_logical_table(table_name).await?;
        let (table, row_ids) = self.insert_rows_locked(table_name, records).await?;

        let ttl_entries: Vec<(i64, chrono::DateTime<chrono::Utc>)> = row_ids
            .iter()
            .zip(per_row_expires.into_iter())
            .filter_map(|(&row_id, exp)| exp.map(|ts| (row_id, ts)))
            .collect();

        if ttl_entries.is_empty() {
            return Ok((row_ids, 0));
        }

        match ttl_repo
            .upsert_row_expirations(table.id, &table.name, &ttl_entries, created_by)
            .await
        {
            Ok(recorded) => Ok((row_ids, recorded)),
            Err(err) => {
                tracing::error!(
                    table = %table_name,
                    rows = row_ids.len(),
                    error = %format!("{err:#}"),
                    "Failed to persist lookup allowlist row TTLs; rolling back inserted rows"
                );
                if let Err(rb_err) = self.delete_rows_locked(table_name, &row_ids).await {
                    tracing::error!(
                        table = %table_name,
                        rows = row_ids.len(),
                        error = %format!("{rb_err:#}"),
                        "Best-effort rollback of lookup rows after TTL persistence failure also failed"
                    );
                }
                Err(LookupError::from(LookupRepositoryError::DatabaseError(err)))
            }
        }
    }

    /// Caller MUST hold `self.repository.lock_logical_table(table_name)`.
    async fn insert_rows_locked(
        &self,
        table_name: &str,
        records: Vec<HashMap<String, serde_json::Value>>,
    ) -> Result<(LookupTable, Vec<i64>), LookupError> {
        let table = self.repository.get_table(table_name).await?;

        // Check row limit once for the entire batch
        let current_count = self
            .repository
            .get_table_row_count(&table.table_name)
            .await?;
        if current_count + records.len() as i64 > MAX_LOOKUP_TABLE_ROWS {
            return Err(LookupError::RowLimitExceeded(MAX_LOOKUP_TABLE_ROWS));
        }

        let mut row_ids = Vec::with_capacity(records.len());
        for record in &records {
            let row_id = self
                .repository
                .insert_row(&table.table_name, &table.columns, record)
                .await?;
            row_ids.push(row_id);
        }

        // Update stats once after all inserts
        let new_count = self
            .repository
            .get_table_row_count(&table.table_name)
            .await?;
        let size = self
            .repository
            .get_table_size(&table.table_name)
            .await
            .unwrap_or(0);
        self.repository
            .update_table_stats(table_name, new_count, size)
            .await?;

        Ok((table, row_ids))
    }

    /// Update a single row by _row_id
    #[instrument(skip(self, record))]
    pub async fn update_row(
        &self,
        table_name: &str,
        row_id: i64,
        record: HashMap<String, serde_json::Value>,
    ) -> Result<(), LookupError> {
        let _mutation_lock = self.repository.lock_logical_table(table_name).await?;
        let _ = self.update_row_locked(table_name, row_id, record).await?;
        Ok(())
    }

    /// Update a single row and atomically coordinate its allowlist TTL metadata
    /// under the same logical table lock (serializing against `sweep_expired_entries`
    /// and failing closed if TTL persistence fails).
    #[instrument(skip(self, record, ttl_repo))]
    pub async fn update_row_with_expiration(
        &self,
        table_name: &str,
        row_id: i64,
        record: HashMap<String, serde_json::Value>,
        ttl_update: RowTtlUpdate,
        created_by: Option<Uuid>,
        ttl_repo: &super::allowlist_ttl::LookupAllowlistTtlRepository,
    ) -> Result<u64, LookupError> {
        let _mutation_lock = self.repository.lock_logical_table(table_name).await?;
        let table = self.update_row_locked(table_name, row_id, record).await?;

        match ttl_update {
            RowTtlUpdate::Unchanged => Ok(0),
            RowTtlUpdate::Set(exp) => ttl_repo
                .upsert_row_expirations(table.id, &table.name, &[(row_id, exp)], created_by)
                .await
                .map_err(|err| {
                    tracing::error!(
                        table = %table_name,
                        row_id,
                        error = %format!("{err:#}"),
                        "Failed to persist updated lookup allowlist row TTL"
                    );
                    LookupError::from(LookupRepositoryError::DatabaseError(err))
                }),
            RowTtlUpdate::Clear => ttl_repo
                .delete_row_expirations(&table.name, &[row_id])
                .await
                .map_err(|err| {
                    tracing::error!(
                        table = %table_name,
                        row_id,
                        error = %format!("{err:#}"),
                        "Failed to clear lookup allowlist row TTL"
                    );
                    LookupError::from(LookupRepositoryError::DatabaseError(err))
                }),
        }
    }

    /// Caller MUST hold `self.repository.lock_logical_table(table_name)`.
    async fn update_row_locked(
        &self,
        table_name: &str,
        row_id: i64,
        record: HashMap<String, serde_json::Value>,
    ) -> Result<LookupTable, LookupError> {
        let table = self.repository.get_table(table_name).await?;
        self.repository
            .update_row(&table.table_name, row_id, &table.columns, &record)
            .await?;

        // Update stats (size may change)
        let count = self
            .repository
            .get_table_row_count(&table.table_name)
            .await?;
        let size = self
            .repository
            .get_table_size(&table.table_name)
            .await
            .unwrap_or(0);
        self.repository
            .update_table_stats(table_name, count, size)
            .await?;

        Ok(table)
    }

    /// Delete a single row by _row_id
    #[instrument(skip(self))]
    pub async fn delete_row(&self, table_name: &str, row_id: i64) -> Result<(), LookupError> {
        let _mutation_lock = self.repository.lock_logical_table(table_name).await?;
        let table = self.repository.get_table(table_name).await?;
        self.repository
            .delete_row(&table.table_name, row_id)
            .await?;

        // Update stats
        let count = self
            .repository
            .get_table_row_count(&table.table_name)
            .await?;
        let size = self
            .repository
            .get_table_size(&table.table_name)
            .await
            .unwrap_or(0);
        self.repository
            .update_table_stats(table_name, count, size)
            .await?;

        Ok(())
    }

    /// Delete multiple rows by _row_id
    #[instrument(skip(self, row_ids))]
    pub async fn delete_rows(&self, table_name: &str, row_ids: &[i64]) -> Result<u64, LookupError> {
        let _mutation_lock = self.repository.lock_logical_table(table_name).await?;
        self.delete_rows_locked(table_name, row_ids).await
    }

    /// Caller MUST hold `self.repository.lock_logical_table(table_name)`.
    async fn delete_rows_locked(
        &self,
        table_name: &str,
        row_ids: &[i64],
    ) -> Result<u64, LookupError> {
        let table = self.repository.get_table(table_name).await?;
        let deleted = self
            .repository
            .delete_rows(&table.table_name, row_ids)
            .await?;

        // Update stats
        let count = self
            .repository
            .get_table_row_count(&table.table_name)
            .await?;
        let size = self
            .repository
            .get_table_size(&table.table_name)
            .await
            .unwrap_or(0);
        self.repository
            .update_table_stats(table_name, count, size)
            .await?;

        Ok(deleted)
    }

    /// Acquire the logical table mutation lock once, re-verify which candidate
    /// TTL entries are still expired, delete those rows from the lookup backend,
    /// and delete those exact expired TTL records before releasing the lock.
    pub(crate) async fn expire_due_rows_locked(
        &self,
        table_name: &str,
        candidate_ttl_ids: &[Uuid],
        pg_pool: &sqlx::PgPool,
    ) -> Result<(u64, u64), LookupError> {
        if candidate_ttl_ids.is_empty() {
            return Ok((0, 0));
        }
        let _mutation_lock = self.repository.lock_logical_table(table_name).await?;

        let still_expired: Vec<(Uuid, i64)> = sqlx::query_as(
            r#"
            SELECT id, row_id
            FROM lookup_allowlist_row_ttls
            WHERE id = ANY($1::uuid[])
              AND expires_at IS NOT NULL
              AND expires_at <= NOW()
            "#,
        )
        .bind(candidate_ttl_ids)
        .fetch_all(pg_pool)
        .await
        .map_err(|e| LookupError::from(LookupRepositoryError::DatabaseError(e)))?;

        if still_expired.is_empty() {
            return Ok((0, 0));
        }

        let ttl_ids: Vec<Uuid> = still_expired.iter().map(|(id, _)| *id).collect();
        let row_ids: Vec<i64> = still_expired.iter().map(|(_, row_id)| *row_id).collect();

        let deleted_count = match self.delete_rows_locked(table_name, &row_ids).await {
            Ok(n) => n,
            Err(LookupError::TableNotFound(_)) => 0,
            Err(err) => return Err(err),
        };

        let cleared = sqlx::query(
            "DELETE FROM lookup_allowlist_row_ttls \
             WHERE id = ANY($1::uuid[]) \
               AND expires_at IS NOT NULL \
               AND expires_at <= NOW()",
        )
        .bind(&ttl_ids)
        .execute(pg_pool)
        .await
        .map_err(|e| LookupError::from(LookupRepositoryError::DatabaseError(e)))?
        .rows_affected();

        Ok((deleted_count, cleared))
    }

    /// Acquire the logical table mutation lock once, re-verify table-level
    /// `expires_at <= NOW()`, clear all rows via `replace_records_locked`, and
    /// conditionally reset `expires_at = NULL`. Returns `Ok(None)` if the table
    /// was renewed or deleted before the lock was acquired.
    pub(crate) async fn expire_table_if_due_locked(
        &self,
        table_id: Uuid,
        table_name: &str,
        pg_pool: &sqlx::PgPool,
    ) -> Result<Option<(u64, u64)>, LookupError> {
        let _mutation_lock = self.repository.lock_logical_table(table_name).await?;

        let prev_row_count: Option<i64> = sqlx::query_scalar(
            r#"
            SELECT row_count
            FROM lookup_tables_registry
            WHERE id = $1
              AND expires_at IS NOT NULL
              AND expires_at <= NOW()
            "#,
        )
        .bind(table_id)
        .fetch_optional(pg_pool)
        .await
        .map_err(|e| LookupError::from(LookupRepositoryError::DatabaseError(e)))?;

        let Some(prev_row_count) = prev_row_count else {
            return Ok(None);
        };

        let cleared_ttls = match self.replace_records_locked(table_name, Vec::new()).await {
            Ok((_inserted, cleared)) => cleared,
            Err(LookupError::TableNotFound(_)) => return Ok(None),
            Err(err) => return Err(err),
        };

        sqlx::query(
            "UPDATE lookup_tables_registry \
             SET expires_at = NULL, updated_at = NOW() \
             WHERE id = $1 \
               AND expires_at IS NOT NULL \
               AND expires_at <= NOW()",
        )
        .bind(table_id)
        .execute(pg_pool)
        .await
        .map_err(|e| LookupError::from(LookupRepositoryError::DatabaseError(e)))?;

        Ok(Some((prev_row_count.max(0) as u64, cleared_ttls)))
    }

    // ========================================================================
    // Query Operations
    // ========================================================================

    /// Perform a single key lookup
    #[instrument(skip(self))]
    pub async fn lookup(&self, query: LookupQuery) -> Result<LookupResult, LookupError> {
        const MAX_ATTEMPTS: usize = 32;
        let mut result = None;
        let mut stable = false;
        for _ in 0..MAX_ATTEMPTS {
            let snapshot = self.repository.get_table(&query.table_name).await?;
            let read = self
                .repository
                .lookup(
                    &snapshot.table_name,
                    &snapshot.columns,
                    &query.key_field,
                    &query.key_value,
                    query.output_fields.as_deref(),
                    query.case_insensitive,
                )
                .await;
            let current = self.repository.get_table(&query.table_name).await?;
            if current.table_name != snapshot.table_name {
                continue;
            }
            result = read?;
            stable = true;
            break;
        }
        if !stable {
            return Err(LookupError::ConcurrentModification(query.table_name));
        }

        match result {
            Some(fields) => Ok(LookupResult::found(fields)),
            None => Ok(LookupResult::not_found()),
        }
    }

    /// Perform a batch lookup for multiple keys
    #[instrument(skip(self, query))]
    pub async fn lookup_batch(
        &self,
        query: BatchLookupQuery,
    ) -> Result<BatchLookupResult, LookupError> {
        const MAX_ATTEMPTS: usize = 32;
        let mut results = None;
        for _ in 0..MAX_ATTEMPTS {
            let snapshot = self.repository.get_table(&query.table_name).await?;
            // Use the snapshot's primary key so schema and physical generation
            // always move together during Replace.
            let lookup_key_field = snapshot.primary_key.as_deref().unwrap_or(&query.key_field);
            let read = self
                .repository
                .lookup_batch(
                    &snapshot.table_name,
                    &snapshot.columns,
                    lookup_key_field,
                    &query.key_values,
                    query.output_fields.as_deref(),
                    query.case_insensitive,
                )
                .await;
            let current = self.repository.get_table(&query.table_name).await?;
            if current.table_name != snapshot.table_name {
                continue;
            }
            results = Some(read?);
            break;
        }
        let results =
            results.ok_or_else(|| LookupError::ConcurrentModification(query.table_name.clone()))?;

        let matched_count = results.len();
        let total_count = query.key_values.len();

        Ok(BatchLookupResult {
            results,
            matched_count,
            total_count,
        })
    }

    /// Get a sample of rows from a lookup table
    #[instrument(skip(self))]
    pub async fn sample_rows(
        &self,
        table_name: &str,
        limit: i64,
    ) -> Result<Vec<HashMap<String, serde_json::Value>>, LookupError> {
        // Verify the table exists
        let table = self.repository.get_table(table_name).await?;

        // Fetch sample rows
        let rows = self
            .repository
            .sample_rows(&table.table_name, limit)
            .await?;

        Ok(rows)
    }

    // ========================================================================
    // Column Type Detection
    // ========================================================================

    /// Detect column types from sample data
    ///
    /// Analyzes sample values to determine the most appropriate column type.
    /// Requirements: 2.3
    pub fn detect_column_types(
        records: &[HashMap<String, serde_json::Value>],
        type_overrides: Option<&[ColumnTypeOverride]>,
    ) -> Vec<LookupColumn> {
        if records.is_empty() {
            return vec![];
        }

        // Build override map
        let override_map: HashMap<&str, ColumnType> = type_overrides
            .map(|overrides| {
                overrides
                    .iter()
                    .map(|o| (o.column.as_str(), o.data_type))
                    .collect()
            })
            .unwrap_or_default();

        // One pass over the values that are present. Going back over every
        // record once per column costs records x columns even when each
        // record has only a few fields.
        let mut stats: BTreeMap<&str, ColumnStats> = BTreeMap::new();
        for (name, value) in records.iter().flatten() {
            match stats.get_mut(name.as_str()) {
                Some(column) => column.observe(value),
                None => stats.entry(name).or_default().observe(value),
            }
        }

        stats
            .into_iter()
            .map(|(name, column)| match override_map.get(name) {
                Some(&override_type) => LookupColumn::new(name.to_string(), override_type, true),
                None => LookupColumn::new(
                    name.to_string(),
                    column.detected_type(),
                    column.non_null < records.len(),
                ),
            })
            .collect()
    }

    /// Check if a string looks like a timestamp
    fn looks_like_timestamp(s: &str) -> bool {
        // Common timestamp patterns
        // ISO 8601: 2024-01-15T10:30:00Z
        // RFC 2822: Mon, 15 Jan 2024 10:30:00 +0000
        // Common formats: 2024-01-15 10:30:00, 01/15/2024 10:30:00

        if s.len() < 10 {
            return false;
        }

        // Try parsing with chrono
        chrono::DateTime::parse_from_rfc3339(s).is_ok()
            || chrono::DateTime::parse_from_rfc2822(s).is_ok()
            || chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S").is_ok()
            || chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S").is_ok()
            || chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").is_ok()
    }

    /// Flatten nested JSON objects into flat column structure
    ///
    /// Converts nested objects like {"user": {"name": "John", "age": 30}}
    /// into flat columns like {"user_name": "John", "user_age": 30}
    pub fn flatten_records(
        records: Vec<HashMap<String, serde_json::Value>>,
    ) -> Vec<HashMap<String, serde_json::Value>> {
        records
            .into_iter()
            .map(|record| Self::flatten_record(record, ""))
            .collect()
    }

    /// Flatten a single record
    fn flatten_record(
        record: HashMap<String, serde_json::Value>,
        prefix: &str,
    ) -> HashMap<String, serde_json::Value> {
        let mut result = HashMap::new();

        for (key, value) in record {
            let full_key = if prefix.is_empty() {
                key.clone()
            } else {
                format!("{}_{}", prefix, key)
            };

            match value {
                serde_json::Value::Object(obj) => {
                    // Recursively flatten nested objects
                    let nested: HashMap<String, serde_json::Value> = obj.into_iter().collect();
                    let flattened = Self::flatten_record(nested, &full_key);
                    result.extend(flattened);
                }
                _ => {
                    result.insert(full_key, value);
                }
            }
        }

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_error_message_classifies_data_errors_as_4xx() {
        // Input-caused classes -> a user-facing message (=> 4xx).
        assert!(input_error_message("22P02").is_some()); // invalid_text_representation (type)
        assert!(input_error_message("22003").is_some()); // numeric_value_out_of_range
        assert!(input_error_message("23505").is_some()); // unique_violation (dup PK)
        assert!(input_error_message("23502").is_some()); // not_null_violation
        assert!(input_error_message("54011").is_some()); // too_many_columns
        assert!(input_error_message("42804").is_some()); // datatype_mismatch (NAN-1361 F-4)

        // ...but the rest of class 42 stays a 500 (real bug, not bad input).
        assert!(input_error_message("42601").is_none()); // syntax_error
        assert!(input_error_message("42P01").is_none()); // undefined_table
    }

    #[test]
    fn ch_input_error_message_maps_type_mismatch_to_4xx() {
        // Data-caused CH exceptions -> a user-facing message (=> 4xx).
        assert!(
            ch_input_error_message("Code: 53. DB::Exception: Type mismatch ... TYPE_MISMATCH")
                .is_some()
        );
        assert!(ch_input_error_message(
            "Code: 6. DB::Exception: Cannot parse ... CANNOT_PARSE_NUMBER"
        )
        .is_some());
        assert!(ch_input_error_message("VALUE_IS_OUT_OF_RANGE_OF_DATA_TYPE").is_some());
        assert!(ch_input_error_message("ILLEGAL_TYPE_OF_ARGUMENT").is_some());
    }

    #[test]
    fn ch_input_error_message_leaves_infra_as_500() {
        // Infra / unknown CH failures -> None (=> stays a 500).
        assert!(ch_input_error_message("Connection refused (os error 111)").is_none());
        assert!(ch_input_error_message(
            "Code: 241. DB::Exception: Memory limit exceeded ... MEMORY_LIMIT_EXCEEDED"
        )
        .is_none());
        assert!(ch_input_error_message("Code: 60. UNKNOWN_TABLE").is_none());
        assert!(ch_input_error_message("").is_none());
    }

    #[test]
    fn input_error_message_leaves_infra_errors_as_500() {
        // Genuine server/infra (or ambiguous) classes -> None (=> stays a 500).
        assert!(input_error_message("08006").is_none()); // connection_failure
        assert!(input_error_message("53300").is_none()); // too_many_connections
        assert!(input_error_message("42601").is_none()); // syntax_error (real bug, not input)
        assert!(input_error_message("XX000").is_none()); // internal_error
        assert!(input_error_message("").is_none());
    }

    #[test]
    fn test_detect_column_types_integers() {
        let records = vec![
            HashMap::from([("count".to_string(), serde_json::json!(1))]),
            HashMap::from([("count".to_string(), serde_json::json!(2))]),
            HashMap::from([("count".to_string(), serde_json::json!(3))]),
        ];

        let columns = LookupService::detect_column_types(&records, None);
        assert_eq!(columns.len(), 1);
        assert_eq!(columns[0].name, "count");
        assert_eq!(columns[0].data_type, ColumnType::Integer);
    }

    #[test]
    fn test_detect_column_types_booleans() {
        let records = vec![
            HashMap::from([("active".to_string(), serde_json::json!(true))]),
            HashMap::from([("active".to_string(), serde_json::json!(false))]),
        ];

        let columns = LookupService::detect_column_types(&records, None);
        assert_eq!(columns.len(), 1);
        assert_eq!(columns[0].data_type, ColumnType::Boolean);
    }

    #[test]
    fn test_detect_column_types_timestamps() {
        let records = vec![
            HashMap::from([(
                "created".to_string(),
                serde_json::json!("2024-01-15T10:30:00Z"),
            )]),
            HashMap::from([(
                "created".to_string(),
                serde_json::json!("2024-01-16T11:00:00Z"),
            )]),
        ];

        let columns = LookupService::detect_column_types(&records, None);
        assert_eq!(columns.len(), 1);
        assert_eq!(columns[0].data_type, ColumnType::Timestamp);
    }

    #[test]
    fn test_detect_column_types_mixed_defaults_to_text() {
        let records = vec![
            HashMap::from([("value".to_string(), serde_json::json!(1))]),
            HashMap::from([("value".to_string(), serde_json::json!("text"))]),
        ];

        let columns = LookupService::detect_column_types(&records, None);
        assert_eq!(columns.len(), 1);
        // Mixed types should default to text
        assert_eq!(columns[0].data_type, ColumnType::Text);
    }

    #[test]
    fn test_detect_column_types_with_override() {
        let records = vec![HashMap::from([("id".to_string(), serde_json::json!(123))])];

        let overrides = vec![ColumnTypeOverride {
            column: "id".to_string(),
            data_type: ColumnType::Text,
        }];

        let columns = LookupService::detect_column_types(&records, Some(&overrides));
        assert_eq!(columns.len(), 1);
        assert_eq!(columns[0].data_type, ColumnType::Text);
    }

    #[test]
    fn test_detect_column_types_with_nulls() {
        let records = vec![
            HashMap::from([("name".to_string(), serde_json::json!("Alice"))]),
            HashMap::from([("name".to_string(), serde_json::Value::Null)]),
            HashMap::from([("name".to_string(), serde_json::json!("Bob"))]),
        ];

        let columns = LookupService::detect_column_types(&records, None);
        assert_eq!(columns.len(), 1);
        assert_eq!(columns[0].data_type, ColumnType::Text);
        assert!(columns[0].nullable);
    }

    /// Every record brings its own column. Work must follow the number of
    /// values, not records x columns (that is 3.6 billion lookups here).
    #[test]
    fn detect_column_types_is_linear_for_sparse_records() {
        const N: usize = 60_000;
        let records: Vec<_> = (0..N)
            .map(|i| HashMap::from([(format!("c{i:06}"), serde_json::json!(i))]))
            .collect();
        let started = std::time::Instant::now();
        let columns = LookupService::detect_column_types(&records, None);
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
        assert_eq!(columns.len(), N);
        assert_eq!(columns[7].name, "c000007");
        assert!(columns.iter().all(|c| c.data_type == ColumnType::Integer && c.nullable));
    }

    #[test]
    fn detect_column_types_covers_json_float_all_null_and_present_everywhere() {
        let records = vec![
            HashMap::from([
                ("a".to_string(), serde_json::json!(1)),
                ("b".to_string(), serde_json::json!("x")),
                ("c".to_string(), serde_json::Value::Null),
                ("d".to_string(), serde_json::json!(true)),
            ]),
            HashMap::from([
                ("a".to_string(), serde_json::json!(1.5)),
                ("b".to_string(), serde_json::json!({"k": 1})),
                ("c".to_string(), serde_json::Value::Null),
                ("d".to_string(), serde_json::json!(3)),
            ]),
        ];
        let got: Vec<_> = LookupService::detect_column_types(&records, None)
            .into_iter()
            .map(|c| (c.name, c.data_type, c.nullable))
            .collect();
        assert_eq!(
            got,
            vec![
                ("a".to_string(), ColumnType::Float, false),
                ("b".to_string(), ColumnType::Json, false),
                ("c".to_string(), ColumnType::Text, true),
                ("d".to_string(), ColumnType::Text, false),
            ]
        );
    }

    #[test]
    fn test_flatten_records() {
        let records = vec![HashMap::from([
            ("name".to_string(), serde_json::json!("Alice")),
            (
                "address".to_string(),
                serde_json::json!({
                    "city": "Seattle",
                    "zip": "98101"
                }),
            ),
        ])];

        let flattened = LookupService::flatten_records(records);
        assert_eq!(flattened.len(), 1);

        let record = &flattened[0];
        assert_eq!(record.get("name"), Some(&serde_json::json!("Alice")));
        assert_eq!(
            record.get("address_city"),
            Some(&serde_json::json!("Seattle"))
        );
        assert_eq!(record.get("address_zip"), Some(&serde_json::json!("98101")));
        assert!(record.get("address").is_none());
    }

    #[test]
    fn test_looks_like_timestamp() {
        assert!(LookupService::looks_like_timestamp("2024-01-15T10:30:00Z"));
        assert!(LookupService::looks_like_timestamp(
            "2024-01-15T10:30:00+00:00"
        ));
        assert!(LookupService::looks_like_timestamp("2024-01-15"));

        assert!(!LookupService::looks_like_timestamp("hello"));
        assert!(!LookupService::looks_like_timestamp("123"));
        assert!(!LookupService::looks_like_timestamp(""));
    }

    mod ttl_coordination_tests {
        use super::*;
        use crate::lookup::allowlist_ttl::LookupAllowlistTtlRepository;
        use crate::lookup::repository::{LookupMutationGuard, LookupStore};
        use async_trait::async_trait;
        use chrono::{Duration, Utc};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex;

        struct RecordingLookupStore {
            table: LookupTable,
            next_row_id: AtomicUsize,
            lock_acquisitions: AtomicUsize,
            active_locks: AtomicUsize,
            reentrant_lock_detected: AtomicUsize,
            deleted_row_ids: Mutex<Vec<i64>>,
            cleared_ttl_table_ids: Mutex<Vec<Uuid>>,
        }

        impl RecordingLookupStore {
            fn new(name: &str) -> Self {
                Self {
                    table: LookupTable {
                        id: Uuid::now_v7(),
                        name: name.to_string(),
                        description: None,
                        table_name: format!("lookup_{name}"),
                        columns: vec![LookupColumn {
                            name: "user".to_string(),
                            data_type: ColumnType::Text,
                            nullable: false,
                        }],
                        primary_key: None,
                        row_count: 1,
                        size_bytes: 0,
                        created_at: Utc::now(),
                        updated_at: Utc::now(),
                        created_by: None,
                    },
                    next_row_id: AtomicUsize::new(100),
                    lock_acquisitions: AtomicUsize::new(0),
                    active_locks: AtomicUsize::new(0),
                    reentrant_lock_detected: AtomicUsize::new(0),
                    deleted_row_ids: Mutex::new(Vec::new()),
                    cleared_ttl_table_ids: Mutex::new(Vec::new()),
                }
            }
        }

        #[async_trait]
        impl LookupStore for RecordingLookupStore {
            async fn lock_logical_table(
                &self,
                _name: &str,
            ) -> Result<LookupMutationGuard, LookupRepositoryError> {
                self.lock_acquisitions.fetch_add(1, Ordering::SeqCst);
                let prev = self.active_locks.fetch_add(1, Ordering::SeqCst);
                if prev > 0 {
                    self.reentrant_lock_detected.fetch_add(1, Ordering::SeqCst);
                }
                // Release marker immediately after check since noop guard carries no drop hook;
                // tests also assert total lock_acquisitions == 1 per operation.
                self.active_locks.fetch_sub(1, Ordering::SeqCst);
                Ok(LookupMutationGuard::noop())
            }

            async fn list_tables(&self) -> Result<Vec<LookupTable>, LookupRepositoryError> {
                Ok(vec![self.table.clone()])
            }
            async fn get_table(&self, name: &str) -> Result<LookupTable, LookupRepositoryError> {
                if name == self.table.name {
                    Ok(self.table.clone())
                } else {
                    Err(LookupRepositoryError::TableNotFound(name.to_string()))
                }
            }
            async fn table_exists(&self, name: &str) -> Result<bool, LookupRepositoryError> {
                Ok(name == self.table.name)
            }
            async fn register_table(
                &self,
                _new_table: &NewLookupTable,
                _actual_table_name: &str,
                _created_by_user_id: Option<Uuid>,
            ) -> Result<LookupTable, LookupRepositoryError> {
                Ok(self.table.clone())
            }
            async fn update_table_stats(
                &self,
                _name: &str,
                _row_count: i64,
                _size_bytes: i64,
            ) -> Result<(), LookupRepositoryError> {
                Ok(())
            }
            async fn unregister_table(
                &self,
                _name: &str,
            ) -> Result<LookupTable, LookupRepositoryError> {
                Ok(self.table.clone())
            }
            async fn update_table_columns(
                &self,
                _name: &str,
                _columns: &[LookupColumn],
                _primary_key: Option<&str>,
            ) -> Result<(), LookupRepositoryError> {
                Ok(())
            }
            async fn find_rules_referencing(
                &self,
                _table_name: &str,
            ) -> Result<Vec<RuleReferenceRow>, LookupRepositoryError> {
                Ok(vec![])
            }
            async fn create_dynamic_table(
                &self,
                _table_name: &str,
                _columns: &[LookupColumn],
                _primary_key: Option<&str>,
            ) -> Result<(), LookupRepositoryError> {
                Ok(())
            }
            async fn drop_dynamic_table(&self, _table_name: &str) -> Result<(), LookupRepositoryError> {
                Ok(())
            }
            async fn truncate_dynamic_table(
                &self,
                _table_name: &str,
            ) -> Result<(), LookupRepositoryError> {
                Ok(())
            }
            async fn clear_table_row_ttls(
                &self,
                table_id: Uuid,
            ) -> Result<u64, LookupRepositoryError> {
                self.cleared_ttl_table_ids.lock().unwrap().push(table_id);
                Ok(1)
            }
            async fn swap_staged_table(
                &self,
                _old_physical: &str,
                _staging_physical: &str,
                _registry_name: &str,
                _columns: &[LookupColumn],
                _primary_key: Option<&str>,
                _row_count: i64,
            ) -> Result<(), LookupRepositoryError> {
                Ok(())
            }
            async fn insert_records(
                &self,
                _table_name: &str,
                _columns: &[LookupColumn],
                records: &[HashMap<String, serde_json::Value>],
            ) -> Result<usize, LookupRepositoryError> {
                Ok(records.len())
            }
            async fn get_table_row_count(&self, _table_name: &str) -> Result<i64, LookupRepositoryError> {
                Ok(1)
            }
            async fn get_table_size(&self, _table_name: &str) -> Result<i64, LookupRepositoryError> {
                Ok(0)
            }
            async fn lookup(
                &self,
                _table_name: &str,
                _columns: &[LookupColumn],
                _key_field: &str,
                _key_value: &serde_json::Value,
                _output_fields: Option<&[String]>,
                _case_insensitive: bool,
            ) -> Result<Option<HashMap<String, serde_json::Value>>, LookupRepositoryError> {
                Ok(None)
            }
            async fn lookup_batch(
                &self,
                _table_name: &str,
                _columns: &[LookupColumn],
                _key_field: &str,
                _key_values: &[serde_json::Value],
                _output_fields: Option<&[String]>,
                _case_insensitive: bool,
            ) -> Result<HashMap<String, HashMap<String, serde_json::Value>>, LookupRepositoryError> {
                Ok(HashMap::new())
            }
            async fn sample_rows(
                &self,
                _table_name: &str,
                _limit: i64,
            ) -> Result<Vec<HashMap<String, serde_json::Value>>, LookupRepositoryError> {
                Ok(vec![])
            }
            async fn list_rows(
                &self,
                _table_name: &str,
                _columns: &[LookupColumn],
                _limit: i64,
                _offset: i64,
            ) -> Result<(Vec<HashMap<String, serde_json::Value>>, i64), LookupRepositoryError> {
                Ok((vec![], 0))
            }
            async fn insert_row(
                &self,
                _table_name: &str,
                _columns: &[LookupColumn],
                _record: &HashMap<String, serde_json::Value>,
            ) -> Result<i64, LookupRepositoryError> {
                Ok(self.next_row_id.fetch_add(1, Ordering::SeqCst) as i64)
            }
            async fn update_row(
                &self,
                _table_name: &str,
                _row_id: i64,
                _columns: &[LookupColumn],
                _record: &HashMap<String, serde_json::Value>,
            ) -> Result<(), LookupRepositoryError> {
                Ok(())
            }
            async fn delete_row(&self, _table_name: &str, row_id: i64) -> Result<(), LookupRepositoryError> {
                self.deleted_row_ids.lock().unwrap().push(row_id);
                Ok(())
            }
            async fn delete_rows(
                &self,
                _table_name: &str,
                row_ids: &[i64],
            ) -> Result<u64, LookupRepositoryError> {
                self.deleted_row_ids.lock().unwrap().extend_from_slice(row_ids);
                Ok(row_ids.len() as u64)
            }
        }

        fn unreachable_pg_pool() -> sqlx::PgPool {
            sqlx::postgres::PgPoolOptions::new()
                .acquire_timeout(std::time::Duration::from_millis(25))
                .connect_lazy("postgres://127.0.0.1:1/nonexistent")
                .expect("lazy pool parses")
        }

        #[tokio::test]
        async fn replace_records_clears_stale_allowlist_row_ttls_under_single_lock() {
            let store = Arc::new(RecordingLookupStore::new("svc_allowlist"));
            let table_id = store.table.id;
            let svc = LookupService::from_store(store.clone());

            svc.replace_records("svc_allowlist", vec![]).await.unwrap();

            assert_eq!(store.lock_acquisitions.load(Ordering::SeqCst), 1);
            assert_eq!(*store.cleared_ttl_table_ids.lock().unwrap(), vec![table_id]);
        }

        #[tokio::test]
        async fn insert_rows_with_expirations_fails_closed_and_rolls_back_on_ttl_error() {
            let store = Arc::new(RecordingLookupStore::new("svc_allowlist"));
            let svc = LookupService::from_store(store.clone());
            let ttl_repo = LookupAllowlistTtlRepository::new(unreachable_pg_pool());
            let rows = vec![
                HashMap::from([("user".to_string(), serde_json::json!("svc-a"))]),
                HashMap::from([("user".to_string(), serde_json::json!("svc-b"))]),
            ];
            let exp = Some(Utc::now() + Duration::days(30));

            let res = svc
                .insert_rows_with_expirations("svc_allowlist", rows, vec![exp, exp], None, &ttl_repo)
                .await;

            assert!(res.is_err(), "TTL persistence failure must fail closed");
            assert_eq!(
                store.lock_acquisitions.load(Ordering::SeqCst),
                1,
                "insert + rollback must run under a single logical table lock (no re-entrant deadlock)"
            );
            assert_eq!(
                *store.deleted_row_ids.lock().unwrap(),
                vec![100, 101],
                "newly inserted row_ids must be rolled back when TTL write fails"
            );
        }

        #[tokio::test]
        async fn update_row_with_expiration_fails_closed_on_ttl_error_and_succeeds_when_unchanged() {
            let store = Arc::new(RecordingLookupStore::new("svc_allowlist"));
            let svc = LookupService::from_store(store.clone());
            let ttl_repo = LookupAllowlistTtlRepository::new(unreachable_pg_pool());
            let row = HashMap::from([("user".to_string(), serde_json::json!("svc-a"))]);

            // Unchanged skips PG TTL write and succeeds under one lock.
            let unchanged = svc
                .update_row_with_expiration(
                    "svc_allowlist",
                    100,
                    row.clone(),
                    RowTtlUpdate::Unchanged,
                    None,
                    &ttl_repo,
                )
                .await
                .unwrap();
            assert_eq!(unchanged, 0);
            assert_eq!(store.lock_acquisitions.load(Ordering::SeqCst), 1);

            // Set fails closed when TTL DB write fails.
            let set_res = svc
                .update_row_with_expiration(
                    "svc_allowlist",
                    100,
                    row.clone(),
                    RowTtlUpdate::Set(Utc::now() + Duration::days(30)),
                    None,
                    &ttl_repo,
                )
                .await;
            assert!(set_res.is_err(), "explicit TTL update failure must fail closed");
            assert_eq!(store.lock_acquisitions.load(Ordering::SeqCst), 2);

            // Clear also fails closed when TTL DB delete fails.
            let clear_res = svc
                .update_row_with_expiration(
                    "svc_allowlist",
                    100,
                    row,
                    RowTtlUpdate::Clear,
                    None,
                    &ttl_repo,
                )
                .await;
            assert!(clear_res.is_err(), "explicit TTL clear failure must fail closed");
            assert_eq!(store.lock_acquisitions.load(Ordering::SeqCst), 3);
        }
    }
}
