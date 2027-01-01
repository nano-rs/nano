// SPDX-License-Identifier: AGPL-3.0-or-later

//! Allowlist Lookup Row & Table TTL Tracking and Bounded Expiry Sweeper (NAN-6447).
//!
//! Tracks optional per-row `expires_at` timestamps in `lookup_allowlist_row_ttls`
//! (and optional table-level `expires_at` on `lookup_tables_registry`) so time-bounded
//! allowlist lookup entries expire automatically across both PostgreSQL (`nano/spool`)
//! and ClickHouse lookup storage backends in bounded batches.

use chrono::{DateTime, Duration, Utc};
use sqlx::PgPool;
use std::collections::{BTreeMap, HashMap};
use thiserror::Error;
use uuid::Uuid;

use super::service::LookupService;

/// Minimum allowed TTL in days for allowlist lookup entries.
pub const MIN_ALLOWLIST_TTL_DAYS: u32 = 1;
/// Maximum allowed TTL in days for allowlist lookup entries.
pub const MAX_ALLOWLIST_TTL_DAYS: u32 = 365;
/// Default bounded batch size per expiry pass.
pub const DEFAULT_EXPIRY_BATCH_LIMIT: i64 = 500;
/// Maximum batches processed in a single hourly sweep tick so one pass never
/// monopolizes Postgres or ClickHouse mutations.
pub const DEFAULT_MAX_BATCHES_PER_PASS: usize = 10;

#[derive(Debug, Error)]
pub enum AllowlistTtlError {
    #[error("ttl_days must be between {MIN_ALLOWLIST_TTL_DAYS} and {MAX_ALLOWLIST_TTL_DAYS} days (got {0})")]
    InvalidTtlDays(u32),
    #[error("Specify either ttl_days or expires_at, not both")]
    AmbiguousExpiry,
    #[error("expires_at must be in the future")]
    ExpiresAtInPast,
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}

/// Resolve an optional `(ttl_days, expires_at)` pair from an API payload into a
/// validated `Option<DateTime<Utc>>`.
pub fn resolve_allowlist_expiry(
    ttl_days: Option<u32>,
    expires_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, AllowlistTtlError> {
    match (ttl_days, expires_at) {
        (Some(_), Some(_)) => Err(AllowlistTtlError::AmbiguousExpiry),
        (Some(days), None) => {
            if !(MIN_ALLOWLIST_TTL_DAYS..=MAX_ALLOWLIST_TTL_DAYS).contains(&days) {
                return Err(AllowlistTtlError::InvalidTtlDays(days));
            }
            Ok(Some(now + Duration::days(i64::from(days))))
        }
        (None, Some(ts)) => {
            if ts <= now {
                return Err(AllowlistTtlError::ExpiresAtInPast);
            }
            Ok(Some(ts))
        }
        (None, None) => Ok(None),
    }
}

/// Extract an optional `expires_at` timestamp from a lookup row map when the
/// row carries an `expires_at` field (e.g. a user-defined `Timestamp` column on
/// an allowlist lookup table).
pub fn extract_row_expires_at(row: &HashMap<String, serde_json::Value>) -> Option<DateTime<Utc>> {
    let raw = row.get("expires_at")?.as_str()?.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(ndt) = chrono::NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S") {
        return Some(ndt.and_utc());
    }
    if let Ok(ndt) = chrono::NaiveDateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S") {
        return Some(ndt.and_utc());
    }
    None
}

/// Summary of expired rows purged for a single lookup table during a sweep pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiredLookupTableBatch {
    pub lookup_table_name: String,
    pub expired_rows_deleted: u64,
    pub ttl_records_cleared: u64,
    pub table_level_expired: bool,
}

/// Summary of one bounded allowlist lookup expiry pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowlistExpirySweepReport {
    pub tables_touched: Vec<ExpiredLookupTableBatch>,
    pub total_rows_deleted: u64,
    pub total_ttl_records_cleared: u64,
    pub errors: usize,
}

/// Repository and bounded sweeper for `lookup_allowlist_row_ttls` and
/// `lookup_tables_registry.expires_at`.
#[derive(Clone)]
pub struct LookupAllowlistTtlRepository {
    pool: PgPool,
}

impl LookupAllowlistTtlRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Record or update per-row expiry metadata for a set of `(row_id, expires_at)` pairs.
    pub async fn upsert_row_expirations(
        &self,
        lookup_table_id: Uuid,
        lookup_table_name: &str,
        entries: &[(i64, DateTime<Utc>)],
        created_by: Option<Uuid>,
    ) -> Result<u64, sqlx::Error> {
        if entries.is_empty() {
            return Ok(0);
        }
        let mut upserted = 0u64;
        for chunk in entries.chunks(250) {
            let mut qb = sqlx::QueryBuilder::<sqlx::Postgres>::new(
                "INSERT INTO lookup_allowlist_row_ttls \
                 (lookup_table_id, lookup_table_name, row_id, expires_at, created_by) ",
            );
            qb.push_values(chunk, |mut b, (row_id, expires_at)| {
                b.push_bind(lookup_table_id)
                    .push_bind(lookup_table_name)
                    .push_bind(*row_id)
                    .push_bind(*expires_at)
                    .push_bind(created_by);
            });
            qb.push(
                " ON CONFLICT (lookup_table_id, row_id) DO UPDATE SET \
                  lookup_table_name = EXCLUDED.lookup_table_name, \
                  expires_at = EXCLUDED.expires_at",
            );
            upserted += qb.build().execute(&self.pool).await?.rows_affected();
        }
        Ok(upserted)
    }

    /// Remove per-row expiry metadata when rows are explicitly deleted or updated to permanent.
    pub async fn delete_row_expirations(
        &self,
        lookup_table_name: &str,
        row_ids: &[i64],
    ) -> Result<u64, sqlx::Error> {
        if row_ids.is_empty() {
            return Ok(0);
        }
        let res = sqlx::query(
            r#"
            DELETE FROM lookup_allowlist_row_ttls t
            USING lookup_tables_registry r
            WHERE t.lookup_table_id = r.id
              AND r.name = $1
              AND t.row_id = ANY($2::bigint[])
            "#,
        )
        .bind(lookup_table_name)
        .bind(row_ids)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    /// Run one bounded expiry sweep over expired per-row and table-level allowlist TTLs.
    ///
    /// Serializes every table's expiry check, row deletion, and TTL cleanup under
    /// `LookupService`'s per-table logical mutation lock (preventing renewal races),
    /// and skips tables that failed earlier in the pass so one unhealthy table
    /// cannot head-of-line block remaining tables.
    pub async fn sweep_expired_entries(
        &self,
        lookup_service: &LookupService,
        batch_limit: i64,
        max_batches: usize,
    ) -> AllowlistExpirySweepReport {
        let batch_limit = batch_limit.clamp(1, 2_000);
        let max_batches = max_batches.clamp(1, 50);
        let mut report = AllowlistExpirySweepReport::default();
        let mut per_table: BTreeMap<String, ExpiredLookupTableBatch> = BTreeMap::new();
        let mut failed_table_ids: Vec<Uuid> = Vec::new();

        for _ in 0..max_batches {
            let due_rows: Vec<(Uuid, Uuid, String)> = match sqlx::query_as(
                r#"
                SELECT t.id, t.lookup_table_id, COALESCE(r.name, t.lookup_table_name)
                FROM lookup_allowlist_row_ttls t
                LEFT JOIN lookup_tables_registry r ON r.id = t.lookup_table_id
                WHERE t.expires_at IS NOT NULL
                  AND t.expires_at <= NOW()
                  AND NOT (t.lookup_table_id = ANY($2::uuid[]))
                ORDER BY t.expires_at ASC
                LIMIT $1
                "#,
            )
            .bind(batch_limit)
            .bind(&failed_table_ids)
            .fetch_all(&self.pool)
            .await
            {
                Ok(rows) => rows,
                Err(err) => {
                    tracing::warn!(
                        error = %format!("{err:#}"),
                        "Failed to query expired lookup allowlist row TTLs"
                    );
                    report.errors += 1;
                    break;
                }
            };

            if due_rows.is_empty() {
                break;
            }
            let fetched_len = due_rows.len() as i64;
            let prev_failed_len = failed_table_ids.len();

            let mut grouped: BTreeMap<(String, Uuid), Vec<Uuid>> = BTreeMap::new();
            for (ttl_id, table_id, table_name) in due_rows {
                grouped
                    .entry((table_name, table_id))
                    .or_default()
                    .push(ttl_id);
            }

            let mut any_progress = false;
            for ((table_name, table_id), candidate_ids) in grouped {
                match lookup_service
                    .expire_due_rows_locked(&table_name, &candidate_ids, &self.pool)
                    .await
                {
                    Ok((deleted_count, cleared)) => {
                        if deleted_count > 0 || cleared > 0 {
                            any_progress = true;
                            report.total_rows_deleted += deleted_count;
                            report.total_ttl_records_cleared += cleared;
                            let entry = per_table.entry(table_name.clone()).or_insert_with(|| {
                                ExpiredLookupTableBatch {
                                    lookup_table_name: table_name,
                                    expired_rows_deleted: 0,
                                    ttl_records_cleared: 0,
                                    table_level_expired: false,
                                }
                            });
                            entry.expired_rows_deleted += deleted_count;
                            entry.ttl_records_cleared += cleared;
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            table = %table_name,
                            table_id = %table_id,
                            candidates = candidate_ids.len(),
                            error = %format!("{err:#}"),
                            "Failed to expire allowlist lookup rows; deferring table for next pass"
                        );
                        report.errors += 1;
                        if !failed_table_ids.contains(&table_id) {
                            failed_table_ids.push(table_id);
                        }
                    }
                }
            }

            if fetched_len < batch_limit
                || (!any_progress && failed_table_ids.len() == prev_failed_len)
            {
                break;
            }
        }

        // Table-level allowlist expiry (`lookup_tables_registry.expires_at <= NOW()`):
        // hold the per-table mutation lock, re-verify expiry, clear rows via
        // `replace_records_locked`, and conditionally reset `expires_at = NULL`.
        let due_tables: Vec<(Uuid, String)> = match sqlx::query_as(
            r#"
            SELECT id, name
            FROM lookup_tables_registry
            WHERE expires_at IS NOT NULL
              AND expires_at <= NOW()
            ORDER BY expires_at ASC
            LIMIT $1
            "#,
        )
        .bind(batch_limit.min(50))
        .fetch_all(&self.pool)
        .await
        {
            Ok(rows) => rows,
            Err(err) => {
                tracing::warn!(
                    error = %format!("{err:#}"),
                    "Failed to query table-level expired lookup tables"
                );
                report.errors += 1;
                Vec::new()
            }
        };

        for (table_id, table_name) in due_tables {
            match lookup_service
                .expire_table_if_due_locked(table_id, &table_name, &self.pool)
                .await
            {
                Ok(Some((removed, cleared_ttls))) => {
                    report.total_rows_deleted += removed;
                    report.total_ttl_records_cleared += cleared_ttls;
                    let entry = per_table.entry(table_name.clone()).or_insert_with(|| {
                        ExpiredLookupTableBatch {
                            lookup_table_name: table_name,
                            expired_rows_deleted: 0,
                            ttl_records_cleared: 0,
                            table_level_expired: true,
                        }
                    });
                    entry.expired_rows_deleted += removed;
                    entry.ttl_records_cleared += cleared_ttls;
                    entry.table_level_expired = true;
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(
                        table = %table_name,
                        table_id = %table_id,
                        error = %format!("{err:#}"),
                        "Failed to expire rows for table-level allowlist TTL"
                    );
                    report.errors += 1;
                }
            }
        }

        report.tables_touched = per_table.into_values().collect();
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn resolve_allowlist_expiry_validates_ttl_bounds_and_ambiguity() {
        let now = Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap();

        assert_eq!(resolve_allowlist_expiry(None, None, now).unwrap(), None);
        assert_eq!(
            resolve_allowlist_expiry(Some(30), None, now).unwrap(),
            Some(now + Duration::days(30))
        );
        assert_eq!(
            resolve_allowlist_expiry(Some(1), None, now).unwrap(),
            Some(now + Duration::days(1))
        );
        assert_eq!(
            resolve_allowlist_expiry(Some(365), None, now).unwrap(),
            Some(now + Duration::days(365))
        );

        assert!(matches!(
            resolve_allowlist_expiry(Some(0), None, now),
            Err(AllowlistTtlError::InvalidTtlDays(0))
        ));
        assert!(matches!(
            resolve_allowlist_expiry(Some(366), None, now),
            Err(AllowlistTtlError::InvalidTtlDays(366))
        ));

        let future = now + Duration::hours(1);
        assert_eq!(
            resolve_allowlist_expiry(None, Some(future), now).unwrap(),
            Some(future)
        );
        assert!(matches!(
            resolve_allowlist_expiry(None, Some(now), now),
            Err(AllowlistTtlError::ExpiresAtInPast)
        ));
        assert!(matches!(
            resolve_allowlist_expiry(Some(30), Some(future), now),
            Err(AllowlistTtlError::AmbiguousExpiry)
        ));
    }

    #[test]
    fn extract_row_expires_at_parses_rfc3339_and_naive_iso() {
        let mut row = HashMap::new();
        row.insert(
            "expires_at".to_string(),
            serde_json::json!("2026-07-01T00:00:00Z"),
        );
        assert_eq!(
            extract_row_expires_at(&row),
            Some(Utc.with_ymd_and_hms(2026, 7, 1, 0, 0, 0).unwrap())
        );

        row.insert(
            "expires_at".to_string(),
            serde_json::json!("2026-07-01 08:30:00"),
        );
        assert_eq!(
            extract_row_expires_at(&row),
            Some(Utc.with_ymd_and_hms(2026, 7, 1, 8, 30, 0).unwrap())
        );

        row.insert("expires_at".to_string(), serde_json::json!(""));
        assert_eq!(extract_row_expires_at(&row), None);
    }
}
