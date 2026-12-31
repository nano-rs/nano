// SPDX-License-Identifier: AGPL-3.0-or-later

//! Deterministic unit tests for `storage_migration` (`NAN-6095`) exercising:
//! - Newest-first slice ordering from `cutover_ts` toward `retention_floor_ts`
//! - Priority-range jump (drains requested window newest-first, clears priority, resumes main cursor)
//! - Disk-pressure / high-water / HTTP 429 & 503 backpressure yield without advancing cursor
//! - Replay-safe headers/dedup keys + lossless Base-Event (`class_uid=0`) legacy `logs` fallback
//! - Idempotent crash/restart resume with deduplication
//! - Decommission gate per-day parity verification (both pass and mismatch block)
//! - Dual token-bucket EPS + MB/s rate limiter

use async_trait::async_trait;
use chrono::{DateTime, Duration, NaiveDate, TimeZone, Utc};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};

use super::drainer::{
    build_slice_sql, default_legacy_source_type_map, transform_legacy_log_row, transform_ocsf_row,
    BackgroundSyncDrainer, ClickHouseExportSource, DrainerConfig, DualRateLimiter, NanostoreHealth,
    NanostoreReplaySink, ReplayBatch, ReplayIngestResult, SliceOutcome, SliceQuery,
};
use super::repository::{InMemoryStorageMigrationStore, StorageMigrationStore};
use super::{MigrationStatus, StartMigrationParams, StorageMigrationError};

// =============================================================================
// Mock ClickHouse Source & Nanostore Sink
// =============================================================================

#[derive(Debug, Clone)]
struct MockRow {
    ts: DateTime<Utc>,
    id: String,
    json: Value,
}

struct MockClickHouseSource {
    rows: Mutex<Vec<MockRow>>,
    table_disk_bytes: i64,
    queried_slices: Mutex<Vec<(DateTime<Utc>, DateTime<Utc>)>>,
}

impl MockClickHouseSource {
    fn new(rows: Vec<MockRow>, table_disk_bytes: i64) -> Self {
        Self {
            rows: Mutex::new(rows),
            table_disk_bytes,
            queried_slices: Mutex::new(Vec::new()),
        }
    }

    fn recorded_slices(&self) -> Vec<(DateTime<Utc>, DateTime<Utc>)> {
        self.queried_slices.lock().unwrap().clone()
    }
}

#[async_trait]
impl ClickHouseExportSource for MockClickHouseSource {
    async fn fetch_slice(&self, req: SliceQuery) -> Result<Vec<Value>, StorageMigrationError> {
        if req.cursor_ts.is_none() {
            self.queried_slices
                .lock()
                .unwrap()
                .push((req.start_ts, req.end_ts));
        }
        let rows = self.rows.lock().unwrap();
        let mut matched: Vec<&MockRow> = rows
            .iter()
            .filter(|r| r.ts >= req.start_ts && r.ts < req.end_ts)
            .collect();
        // Descending order matching ClickHouse ORDER BY timestamp DESC, id DESC
        matched.sort_by(|a, b| b.ts.cmp(&a.ts).then_with(|| b.id.cmp(&a.id)));

        if let Some(ref c_ts) = req.cursor_ts {
            let c_id = req.cursor_id.as_deref().unwrap_or("");
            matched.retain(|r| {
                let r_ts = r.ts.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
                r_ts.as_str() < c_ts.as_str()
                    || (r_ts.as_str() == c_ts.as_str() && r.id.as_str() < c_id)
            });
        }

        Ok(matched
            .into_iter()
            .take(req.limit)
            .map(|r| r.json.clone())
            .collect())
    }

    async fn query_oldest_timestamp(
        &self,
        _database: &str,
        _table: &str,
    ) -> Result<Option<DateTime<Utc>>, StorageMigrationError> {
        let rows = self.rows.lock().unwrap();
        Ok(rows.iter().map(|r| r.ts).min())
    }

    async fn query_daily_counts(
        &self,
        _database: &str,
        _table: &str,
        from_ts: DateTime<Utc>,
        to_ts: DateTime<Utc>,
    ) -> Result<Vec<(NaiveDate, i64)>, StorageMigrationError> {
        let rows = self.rows.lock().unwrap();
        let mut map: BTreeMap<NaiveDate, i64> = BTreeMap::new();
        for r in rows.iter() {
            if r.ts >= from_ts && r.ts < to_ts {
                *map.entry(r.ts.date_naive()).or_insert(0) += 1;
            }
        }
        Ok(map.into_iter().collect())
    }

    async fn query_table_disk_bytes(
        &self,
        _database: &str,
        _table: &str,
    ) -> Result<i64, StorageMigrationError> {
        Ok(self.table_disk_bytes)
    }
}

struct MockNanostoreSink {
    health_queue: Mutex<VecDeque<NanostoreHealth>>,
    fail_ingest_with: Mutex<VecDeque<Option<StorageMigrationError>>>,
    /// Deduplicated events stored by `unmapped._nano_dedup_key` (models real nanostore replay dedup!).
    stored_by_dedup_key: Mutex<BTreeMap<String, Value>>,
    /// Ordered arrival log of `(batch_index, dedup_keys)` for verifying newest-first & replay order.
    received_batches: Mutex<Vec<Vec<String>>>,
    /// Optional override for daily parity counts to simulate missing-row mismatch.
    parity_override: Mutex<Option<Vec<(NaiveDate, i64)>>>,
}

impl MockNanostoreSink {
    fn new() -> Self {
        Self {
            health_queue: Mutex::new(VecDeque::new()),
            fail_ingest_with: Mutex::new(VecDeque::new()),
            stored_by_dedup_key: Mutex::new(BTreeMap::new()),
            received_batches: Mutex::new(Vec::new()),
            parity_override: Mutex::new(None),
        }
    }

    fn push_health(&self, h: NanostoreHealth) {
        self.health_queue.lock().unwrap().push_back(h);
    }

    fn push_ingest_outcome(&self, err: Option<StorageMigrationError>) {
        self.fail_ingest_with.lock().unwrap().push_back(err);
    }

    fn set_parity_override(&self, counts: Vec<(NaiveDate, i64)>) {
        *self.parity_override.lock().unwrap() = Some(counts);
    }

    fn unique_stored_count(&self) -> usize {
        self.stored_by_dedup_key.lock().unwrap().len()
    }

    fn received_batch_keys(&self) -> Vec<Vec<String>> {
        self.received_batches.lock().unwrap().clone()
    }
}

#[async_trait]
impl NanostoreReplaySink for MockNanostoreSink {
    async fn check_health(&self) -> Result<NanostoreHealth, StorageMigrationError> {
        if let Some(next) = self.health_queue.lock().unwrap().pop_front() {
            return Ok(next);
        }
        Ok(NanostoreHealth::ok())
    }

    async fn ingest_replay_batch(
        &self,
        batch: ReplayBatch,
    ) -> Result<ReplayIngestResult, StorageMigrationError> {
        if let Some(Some(err)) = self.fail_ingest_with.lock().unwrap().pop_front() {
            return Err(err);
        }
        let mut stored = self.stored_by_dedup_key.lock().unwrap();
        let mut batch_keys = Vec::with_capacity(batch.events.len());
        for ev in &batch.events {
            let dedup_key = ev
                .get("unmapped")
                .and_then(|u| u.get("_nano_dedup_key"))
                .and_then(Value::as_str)
                .expect("every replayed event must carry unmapped._nano_dedup_key")
                .to_string();
            assert_eq!(
                ev.get("unmapped")
                    .and_then(|u| u.get("_nano_replay"))
                    .and_then(Value::as_bool),
                Some(true),
                "every replayed event must stamp unmapped._nano_replay = true"
            );
            batch_keys.push(dedup_key.clone());
            stored.insert(dedup_key, ev.clone());
        }
        self.received_batches.lock().unwrap().push(batch_keys);
        Ok(ReplayIngestResult {
            accepted: batch.events.len(),
            unknown_quarantined: 0,
            malformed_events: 0,
            oversize_rejected_events: 0,
            bytes_sent: batch.ndjson_bytes.len(),
        })
    }

    async fn query_daily_counts(
        &self,
        _tenant_id: &str,
        from_ts: DateTime<Utc>,
        to_ts: DateTime<Utc>,
    ) -> Result<Vec<(NaiveDate, i64)>, StorageMigrationError> {
        if let Some(ov) = self.parity_override.lock().unwrap().clone() {
            return Ok(ov);
        }
        let stored = self.stored_by_dedup_key.lock().unwrap();
        let mut map: BTreeMap<NaiveDate, i64> = BTreeMap::new();
        for ev in stored.values() {
            if let Some(ms) = ev.get("time").and_then(Value::as_i64) {
                if let Some(dt) = Utc.timestamp_millis_opt(ms).single() {
                    if dt >= from_ts && dt < to_ts {
                        *map.entry(dt.date_naive()).or_insert(0) += 1;
                    }
                }
            }
        }
        Ok(map.into_iter().collect())
    }
}

fn make_ocsf_mock_row(ts: DateTime<Utc>, id: &str, user: &str) -> MockRow {
    let iso = ts.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    MockRow {
        ts,
        id: id.to_string(),
        json: json!({
            "timestamp": iso,
            "id": id,
            "source_type": "aws_cloudtrail",
            "class_uid": 3002,
            "user.name": user,
            "src_endpoint.ip": "10.0.1.5",
            "event": json!({"category_uid": 3, "activity_id": 1}).to_string(),
            "unmapped": json!({"vendor_tag": "ok"}).to_string()
        }),
    }
}

fn fast_config(slice_hours: i64) -> DrainerConfig {
    DrainerConfig {
        database: "nanosiem".to_string(),
        slice_window: Duration::hours(slice_hours),
        batch_size: 100,
        chunk_limit: 500,
        initial_backoff_ms: 250,
        max_backoff_ms: 4_000,
        sleep_on_backoff: false,
        parity_flush_wait: std::time::Duration::ZERO,
        parity_flush_poll_interval: std::time::Duration::from_millis(10),
        source_type_map: default_legacy_source_type_map(),
    }
}

// =============================================================================
// Tests
// =============================================================================

#[tokio::test]
async fn drains_newest_first_and_verifies_decommission_parity() {
    let cutover = Utc.with_ymd_and_hms(2026, 11, 10, 0, 0, 0).unwrap();
    let floor = Utc.with_ymd_and_hms(2026, 11, 7, 0, 0, 0).unwrap();

    // 3 days of data: Nov 7, Nov 8, Nov 9
    let rows = vec![
        make_ocsf_mock_row(Utc.with_ymd_and_hms(2026, 11, 7, 12, 0, 0).unwrap(), "r-d7", "alice"),
        make_ocsf_mock_row(Utc.with_ymd_and_hms(2026, 11, 8, 15, 0, 0).unwrap(), "r-d8", "bob"),
        make_ocsf_mock_row(Utc.with_ymd_and_hms(2026, 11, 9, 18, 0, 0).unwrap(), "r-d9", "carol"),
    ];
    let store = Arc::new(InMemoryStorageMigrationStore::new());
    let source = Arc::new(MockClickHouseSource::new(rows, 12_884_901_888)); // ~12 GiB
    let sink = Arc::new(MockNanostoreSink::new());

    store
        .upsert_start_job(StartMigrationParams {
            tenant_id: "default".to_string(),
            source_table: "ocsf_logs".to_string(),
            cutover_ts: cutover,
            retention_floor_ts: floor,
            total_estimated_rows: 3,
            max_eps: Some(50_000),
            max_mb_per_sec: Some(500),
        })
        .await
        .unwrap();

    let drainer = BackgroundSyncDrainer::new(
        store.clone(),
        source.clone(),
        sink.clone(),
        fast_config(24),
    );

    // Slice 1: Nov 9..Nov 10 (newest first!)
    let s1 = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
    assert!(matches!(
        s1,
        SliceOutcome::DrainedMainSlice { rows_migrated: 1, new_min_ts_migrated, .. }
        if new_min_ts_migrated == Utc.with_ymd_and_hms(2026, 11, 9, 0, 0, 0).unwrap()
    ));

    // Slice 2: Nov 8..Nov 9
    let s2 = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
    assert!(matches!(
        s2,
        SliceOutcome::DrainedMainSlice { rows_migrated: 1, new_min_ts_migrated, .. }
        if new_min_ts_migrated == Utc.with_ymd_and_hms(2026, 11, 8, 0, 0, 0).unwrap()
    ));

    // Slice 3: Nov 7..Nov 8
    let s3 = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
    assert!(matches!(
        s3,
        SliceOutcome::DrainedMainSlice { rows_migrated: 1, new_min_ts_migrated, .. }
        if new_min_ts_migrated == floor
    ));

    // Confirm exact newest-first delivery order: r-d9 -> r-d8 -> r-d7
    let delivered: Vec<String> = sink
        .received_batch_keys()
        .into_iter()
        .flatten()
        .collect();
    assert_eq!(
        delivered,
        vec![
            "ch:nanosiem:ocsf_logs:r-d9",
            "ch:nanosiem:ocsf_logs:r-d8",
            "ch:nanosiem:ocsf_logs:r-d7",
        ]
    );

    // Step 4: Decommission gate computes daily parity and marks completed + verified!
    let done = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
    assert_eq!(
        done,
        SliceOutcome::Completed {
            decommission_verified: true,
            decommission_reclaim_bytes: 12_884_901_888,
            parity_days: 3,
            parity_mismatches: 0,
        }
    );

    let job = store.get_job("default", "ocsf_logs").await.unwrap().unwrap();
    assert_eq!(job.status, MigrationStatus::Completed);
    assert!(job.decommission_verified);
    assert_eq!(job.decommission_reclaim_bytes, 12_884_901_888);
    assert_eq!(job.rows_migrated, 3);

    let parity = store.list_daily_parity(job.id).await.unwrap();
    assert_eq!(parity.len(), 3);
    assert!(parity.iter().all(|p| p.verified && p.clickhouse_rows == 1 && p.nanostore_rows == 1));

    // Subsequent ticks are a clean no-op
    let idle = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
    assert_eq!(idle, SliceOutcome::NoActiveJob);
}

#[tokio::test]
async fn priority_range_jump_drains_first_then_resumes_main_cursor() {
    let cutover = Utc.with_ymd_and_hms(2026, 11, 10, 0, 0, 0).unwrap();
    let floor = Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap();

    let rows = vec![
        make_ocsf_mock_row(Utc.with_ymd_and_hms(2026, 11, 2, 10, 0, 0).unwrap(), "r-d2", "u2"),
        make_ocsf_mock_row(Utc.with_ymd_and_hms(2026, 11, 3, 10, 0, 0).unwrap(), "r-d3", "u3"),
        make_ocsf_mock_row(Utc.with_ymd_and_hms(2026, 11, 8, 10, 0, 0).unwrap(), "r-d8", "u8"),
        make_ocsf_mock_row(Utc.with_ymd_and_hms(2026, 11, 9, 10, 0, 0).unwrap(), "r-d9", "u9"),
    ];
    let store = Arc::new(InMemoryStorageMigrationStore::new());
    let source = Arc::new(MockClickHouseSource::new(rows, 5_000_000));
    let sink = Arc::new(MockNanostoreSink::new());

    let job = store
        .upsert_start_job(StartMigrationParams {
            tenant_id: "default".to_string(),
            source_table: "ocsf_logs".to_string(),
            cutover_ts: cutover,
            retention_floor_ts: floor,
            total_estimated_rows: 4,
            max_eps: Some(50_000),
            max_mb_per_sec: Some(500),
        })
        .await
        .unwrap();

    let drainer = BackgroundSyncDrainer::new(
        store.clone(),
        source.clone(),
        sink.clone(),
        fast_config(24),
    );

    // 1. Drain one normal newest-first slice (Nov 9..10) -> min_ts_migrated moves to Nov 9
    let s1 = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
    assert!(matches!(s1, SliceOutcome::DrainedMainSlice { rows_migrated: 1, .. }));

    // 2. Analyst searches Nov 2..Nov 4 and clicks "Prioritize this date range"!
    let prio_from = Utc.with_ymd_and_hms(2026, 11, 2, 0, 0, 0).unwrap();
    let prio_to = Utc.with_ymd_and_hms(2026, 11, 4, 0, 0, 0).unwrap();
    store
        .set_priority_range(job.id, prio_from, prio_to)
        .await
        .unwrap();

    // 3. Next two ticks drain priority range newest-first: [Nov 3..4) then [Nov 2..3)
    let p1 = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
    assert_eq!(
        p1,
        SliceOutcome::DrainedPrioritySlice {
            slice_start: Utc.with_ymd_and_hms(2026, 11, 3, 0, 0, 0).unwrap(),
            slice_end: prio_to,
            rows_migrated: 1,
            bytes_migrated: match p1 {
                SliceOutcome::DrainedPrioritySlice { bytes_migrated, .. } => bytes_migrated,
                _ => 0,
            },
            priority_completed: false,
        }
    );
    // Main watermark must NOT skip over unmigrated gap Nov 4..Nov 9!
    let mid_job = store.get_job("default", "ocsf_logs").await.unwrap().unwrap();
    assert_eq!(
        mid_job.min_ts_migrated,
        Utc.with_ymd_and_hms(2026, 11, 9, 0, 0, 0).unwrap()
    );
    assert_eq!(
        mid_job.priority_to_ts,
        Some(Utc.with_ymd_and_hms(2026, 11, 3, 0, 0, 0).unwrap())
    );

    let p2 = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
    assert!(matches!(
        p2,
        SliceOutcome::DrainedPrioritySlice {
            priority_completed: true,
            rows_migrated: 1,
            ..
        }
    ));
    // Priority range cleared cleanly
    let after_prio = store.get_job("default", "ocsf_logs").await.unwrap().unwrap();
    assert_eq!(after_prio.priority_from_ts, None);
    assert_eq!(after_prio.priority_to_ts, None);
    assert_eq!(
        after_prio.min_ts_migrated,
        Utc.with_ymd_and_hms(2026, 11, 9, 0, 0, 0).unwrap()
    );

    // 4. Next tick resumes main newest-first cursor at [Nov 8..Nov 9)!
    let s2 = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
    assert!(matches!(
        s2,
        SliceOutcome::DrainedMainSlice {
            slice_start,
            slice_end,
            rows_migrated: 1,
            ..
        } if slice_start == Utc.with_ymd_and_hms(2026, 11, 8, 0, 0, 0).unwrap()
            && slice_end == Utc.with_ymd_and_hms(2026, 11, 9, 0, 0, 0).unwrap()
    ));

    let delivered: Vec<String> = sink
        .received_batch_keys()
        .into_iter()
        .flatten()
        .collect();
    assert_eq!(
        delivered,
        vec![
            "ch:nanosiem:ocsf_logs:r-d9",
            "ch:nanosiem:ocsf_logs:r-d3",
            "ch:nanosiem:ocsf_logs:r-d2",
            "ch:nanosiem:ocsf_logs:r-d8",
        ]
    );
    assert_eq!(source.recorded_slices().len(), 4);
}

#[tokio::test]
async fn yields_on_disk_pressure_and_429_503_without_advancing_cursor_and_resumes_idempotently() {
    let cutover = Utc.with_ymd_and_hms(2026, 11, 10, 0, 0, 0).unwrap();
    let floor = Utc.with_ymd_and_hms(2026, 11, 9, 0, 0, 0).unwrap();

    // 3 rows in one slice with batch_size=2 -> 2 batches per slice!
    let rows = vec![
        make_ocsf_mock_row(Utc.with_ymd_and_hms(2026, 11, 9, 20, 0, 0).unwrap(), "r-1", "u1"),
        make_ocsf_mock_row(Utc.with_ymd_and_hms(2026, 11, 9, 15, 0, 0).unwrap(), "r-2", "u2"),
        make_ocsf_mock_row(Utc.with_ymd_and_hms(2026, 11, 9, 10, 0, 0).unwrap(), "r-3", "u3"),
    ];
    let store = Arc::new(InMemoryStorageMigrationStore::new());
    let source = Arc::new(MockClickHouseSource::new(rows, 1_024));
    let sink = Arc::new(MockNanostoreSink::new());

    store
        .upsert_start_job(StartMigrationParams {
            tenant_id: "default".to_string(),
            source_table: "ocsf_logs".to_string(),
            cutover_ts: cutover,
            retention_floor_ts: floor,
            total_estimated_rows: 3,
            max_eps: Some(50_000),
            max_mb_per_sec: Some(500),
        })
        .await
        .unwrap();

    let mut cfg = fast_config(24);
    cfg.batch_size = 2;
    let drainer = BackgroundSyncDrainer::new(store.clone(), source.clone(), sink.clone(), cfg);

    // 1. Disk pressure reported on /health -> yields with initial backoff (250ms), cursor unchanged
    sink.push_health(NanostoreHealth::from_http_response(
        200,
        Some(&json!({ "status": "ok", "disk_pressure": { "ingest_paused": true, "fs_used_pct": 92 } })),
    ));
    let y1 = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
    assert!(matches!(
        y1,
        SliceOutcome::YieldedBackpressure { backoff_ms: 250, .. }
    ));
    let j1 = store.get_job("default", "ocsf_logs").await.unwrap().unwrap();
    assert_eq!(j1.status, MigrationStatus::Running);
    assert_eq!(j1.min_ts_migrated, cutover);
    assert_eq!(sink.unique_stored_count(), 0);

    // 2. Next attempt: batch 1 succeeds (2 rows), batch 2 returns HTTP 429 with Retry-After: 2
    sink.push_ingest_outcome(None);
    sink.push_ingest_outcome(Some(StorageMigrationError::Backpressure {
        status: 429,
        retry_after_secs: Some(2),
        detail: "rate limited".to_string(),
    }));
    let y2 = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
    assert!(matches!(
        y2,
        SliceOutcome::YieldedBackpressure { backoff_ms: 2_000, .. }
    ));
    // Cursor MUST NOT advance on partial-slice backpressure!
    let j2 = store.get_job("default", "ocsf_logs").await.unwrap().unwrap();
    assert_eq!(j2.status, MigrationStatus::Running);
    assert_eq!(j2.min_ts_migrated, cutover);
    assert_eq!(sink.unique_stored_count(), 2);

    // 3. Recovery retry re-sends slice idempotently -> dedup keys keep exact 3 unique rows!
    let ok = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
    assert!(matches!(
        ok,
        SliceOutcome::DrainedMainSlice { new_min_ts_migrated, .. } if new_min_ts_migrated == floor
    ));
    assert_eq!(sink.unique_stored_count(), 3);

    // 4. Parity gate verifies exact 3 rows despite partial retry
    let done = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
    assert!(matches!(
        done,
        SliceOutcome::Completed {
            decommission_verified: true,
            parity_mismatches: 0,
            ..
        }
    ));
}

#[tokio::test]
async fn decommission_gate_blocks_when_daily_parity_mismatches() {
    let cutover = Utc.with_ymd_and_hms(2026, 11, 10, 0, 0, 0).unwrap();
    let floor = Utc.with_ymd_and_hms(2026, 11, 9, 0, 0, 0).unwrap();

    let rows = vec![
        make_ocsf_mock_row(Utc.with_ymd_and_hms(2026, 11, 9, 12, 0, 0).unwrap(), "r-1", "alice"),
        make_ocsf_mock_row(Utc.with_ymd_and_hms(2026, 11, 9, 13, 0, 0).unwrap(), "r-2", "bob"),
    ];
    let store = Arc::new(InMemoryStorageMigrationStore::new());
    let source = Arc::new(MockClickHouseSource::new(rows, 50_000_000));
    let sink = Arc::new(MockNanostoreSink::new());
    // Simulate nanostore missing 1 row on 2026-11-09
    sink.set_parity_override(vec![(NaiveDate::from_ymd_opt(2026, 11, 9).unwrap(), 1)]);

    store
        .upsert_start_job(StartMigrationParams {
            tenant_id: "default".to_string(),
            source_table: "ocsf_logs".to_string(),
            cutover_ts: cutover,
            retention_floor_ts: floor,
            total_estimated_rows: 2,
            max_eps: Some(10_000),
            max_mb_per_sec: Some(100),
        })
        .await
        .unwrap();

    let drainer = BackgroundSyncDrainer::new(
        store.clone(),
        source.clone(),
        sink.clone(),
        fast_config(24),
    );

    let _ = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
    let gate = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
    assert_eq!(
        gate,
        SliceOutcome::Completed {
            decommission_verified: false,
            decommission_reclaim_bytes: 0,
            parity_days: 1,
            parity_mismatches: 1,
        }
    );

    let job = store.get_job("default", "ocsf_logs").await.unwrap().unwrap();
    assert_eq!(job.status, MigrationStatus::Failed);
    assert!(!job.decommission_verified);
    assert!(job
        .last_error
        .as_deref()
        .is_some_and(|e| e.contains("parity verification failed")));
    let parity = store.list_daily_parity(job.id).await.unwrap();
    assert_eq!(parity.len(), 1);
    assert!(!parity[0].verified);
    assert_eq!(parity[0].clickhouse_rows, 2);
    assert_eq!(parity[0].nanostore_rows, 1);
}

#[test]
fn legacy_logs_row_emits_direct_ocsf_1_10_0_preserving_syslog_udm_fields_and_unmapped_cap() {
    let map = default_legacy_source_type_map();
    assert_eq!(map.get("syslog").map(String::as_str), Some("syslog"));
    assert_eq!(map.get("auth").map(String::as_str), Some("syslog"));
    assert_eq!(
        map.get("windows_event").map(String::as_str),
        Some("windows_event")
    );
    assert_eq!(
        map.get("cloudtrail").map(String::as_str),
        Some("aws_cloudtrail")
    );

    let raw_row = json!({
        "timestamp": "2026-10-15 08:30:45.123",
        "id": "legacy-991",
        "source_type": "syslog",
        "message": "sshd[42]: Failed password for invalid user root from 198.51.100.7",
        "src_ip": "198.51.100.7",
        "dest_ip": "10.0.0.10",
        "src_port": 51234,
        "dest_port": 22,
        "protocol": "tcp",
        "src_user": "admin_op",
        "user_name": "root",
        "process_name": "sshd",
        "action": "denied",
        "severity": "high",
        "host": "edge-01",
        "custom_code": 401
    });

    let (ev, mapped_st) = transform_legacy_log_row(&raw_row, "nanosiem", "logs", &map).unwrap();
    assert_eq!(mapped_st, "syslog");

    // Must hit nano-spool's `is_direct_ocsf_json` fast path with zero `unknown_quarantined`!
    let serialized = serde_json::to_string(&ev).unwrap();
    assert!(
        nano_spool::ingest::is_direct_ocsf_json(&serialized),
        "legacy logs row must satisfy is_direct_ocsf_json: {serialized}"
    );
    assert_eq!(ev["class_uid"], 0);
    assert_eq!(ev["category_uid"], 0);
    assert_eq!(ev["activity_id"], 0);
    assert_eq!(ev["type_uid"], 0);
    assert_eq!(ev["severity_id"], 4);
    assert_eq!(ev["metadata"]["version"], "1.10.0");
    assert_eq!(ev["metadata"]["log_source"], "syslog");
    assert_eq!(ev["metadata"]["uid"], "legacy-991");
    assert_eq!(ev["metadata"]["original_event_uid"], "legacy-991");
    assert_eq!(ev["source_type"], "syslog");
    assert_eq!(ev["timestamp"], "2026-10-15T08:30:45.123Z");
    assert_eq!(ev["time_dt"], "2026-10-15T08:30:45.123Z");
    assert!(ev["time"].as_i64().is_some());
    assert_eq!(
        ev["message"],
        "sshd[42]: Failed password for invalid user root from 198.51.100.7"
    );
    assert_eq!(ev["src_endpoint"]["ip"], "198.51.100.7");
    assert_eq!(ev["src_endpoint"]["port"], 51234);
    assert_eq!(ev["dst_endpoint"]["ip"], "10.0.0.10");
    assert_eq!(ev["dst_endpoint"]["port"], 22);
    assert_eq!(ev["connection_info"]["protocol_name"], "tcp");
    assert_eq!(ev["actor"]["user"]["name"], "admin_op");
    assert_eq!(ev["user"]["name"], "root");
    assert_eq!(ev["process"]["name"], "sshd");
    assert_eq!(ev["device"]["hostname"], "edge-01");
    // UDM `action` maps to OCSF `action_id`/`disposition_id`, NEVER `activity_name`!
    assert_eq!(ev["action_id"], 2);
    assert_eq!(ev["disposition_id"], 2);
    assert_eq!(ev["disposition"], "Blocked");
    assert!(ev.get("activity_name").is_none());
    assert_eq!(
        ev["unmapped"]["_nano_dedup_key"],
        "ch:nanosiem:logs:legacy-991"
    );
    assert_eq!(ev["unmapped"]["_nano_replay"], true);
    assert_eq!(ev["unmapped"]["_nano_replay_source"], "nanosiem.logs");
    // Already-mapped UDM fields must NOT be duplicated in `unmapped`, while genuinely
    // unmapped vendor fields (`custom_code`) are preserved!
    assert!(ev["unmapped"].get("src_ip").is_none());
    assert!(ev["unmapped"].get("host").is_none());
    assert!(ev["unmapped"].get("action").is_none());
    assert_eq!(ev["unmapped"]["custom_code"], 401);

    // Non-allow/block `action` stays in `unmapped.action` and bare numeric severity is not inverted.
    let raw_non_block = json!({
        "timestamp": "2026-10-15 08:30:45.123",
        "id": "legacy-992",
        "source_type": "syslog",
        "message": "user login",
        "action": "session_open",
        "severity": "2"
    });
    let (ev_nb, _) = transform_legacy_log_row(&raw_non_block, "nanosiem", "logs", &map).unwrap();
    assert!(ev_nb.get("action_id").is_none());
    assert!(ev_nb.get("activity_name").is_none());
    assert_eq!(ev_nb["unmapped"]["action"], "session_open");
    assert_eq!(ev_nb["severity_id"], 0);

    // Oversized structured columns must be capped <= 14 KiB WITHOUT dropping `_nano_*` keys!
    let huge_row = json!({
        "timestamp": "2026-10-15 08:30:45.123",
        "id": "legacy-huge",
        "source_type": "custom_vendor_appliance",
        "message": "big payload",
        "huge_blob": "X".repeat(20_000),
        "small_tag": "kept"
    });
    let (huge_ev, huge_st) =
        transform_legacy_log_row(&huge_row, "nanosiem", "logs", &map).unwrap();
    assert_eq!(huge_st, "custom_vendor_appliance");
    assert_eq!(huge_ev["metadata"]["log_source"], "custom_vendor_appliance");
    let unmapped_bytes = serde_json::to_vec(&huge_ev["unmapped"]).unwrap().len();
    assert!(
        unmapped_bytes <= super::LEGACY_UNMAPPED_MAX_BYTES,
        "unmapped must stay <= 14 KiB, got {unmapped_bytes}"
    );
    assert_eq!(
        huge_ev["unmapped"]["_nano_dedup_key"],
        "ch:nanosiem:logs:legacy-huge"
    );
    assert_eq!(huge_ev["unmapped"]["_nano_replay"], true);
    assert_eq!(huge_ev["unmapped"]["_nano_replay_source"], "nanosiem.logs");
    assert_eq!(huge_ev["unmapped"]["_nano_unmapped_truncated"], true);
    assert_eq!(huge_ev["unmapped"]["small_tag"], "kept");
    assert!(huge_ev["unmapped"].get("huge_blob").is_none());
}

#[test]
fn ocsf_row_merges_promoted_columns_defaults_metadata_version_and_preserves_replay_contract() {
    let map = default_legacy_source_type_map();
    let raw_row = json!({
        "timestamp": "2026-11-01T12:00:00.500Z",
        "id": "evt-77",
        "source_type": "windows_security",
        "class_uid": 3002,
        "user.name": "jdoe",
        "src_endpoint.ip": "10.1.2.3",
        "event": "{\"category_uid\":3,\"activity_id\":1}",
        "unmapped": "{\"EventID\":4625}"
    });

    let (ev, mapped_st) = transform_ocsf_row(&raw_row, "nanosiem", "ocsf_logs", &map).unwrap();
    assert_eq!(mapped_st, "windows_security");
    assert_eq!(ev["class_uid"], 3002);
    assert_eq!(ev["metadata"]["version"], "1.10.0");
    assert_eq!(ev["user"]["name"], "jdoe");
    assert_eq!(ev["src_endpoint"]["ip"], "10.1.2.3");
    assert_eq!(ev["time_dt"], "2026-11-01T12:00:00.500Z");
    assert_eq!(ev["unmapped"]["EventID"], 4625);
    assert_eq!(ev["unmapped"]["_nano_dedup_key"], "ch:nanosiem:ocsf_logs:evt-77");
    assert_eq!(ev["unmapped"]["_nano_replay"], true);

    // Existing non-empty metadata.version is preserved intact.
    let raw_v13 = json!({
        "timestamp": "2026-11-01T12:00:00.500Z",
        "id": "evt-78",
        "source_type": "aws_cloudtrail",
        "class_uid": 3002,
        "event": "{\"metadata\":{\"version\":\"1.3.0\"}}"
    });
    let (ev2, _) = transform_ocsf_row(&raw_v13, "nanosiem", "ocsf_logs", &map).unwrap();
    assert_eq!(ev2["metadata"]["version"], "1.3.0");
}

/// f099: rows a log sender wrote must not become platform records through the trusted replay lane.
#[test]
fn migrated_sender_rows_cannot_become_platform_records() {
    let map = default_legacy_source_type_map();
    let ocsf = |source_type: &str, class_uid: Value, event: Value| {
        let row = json!({
            "timestamp": "2026-11-01T12:00:00.500Z",
            "id": "evt-forged",
            "source_type": source_type,
            "class_uid": class_uid,
            "event": event.to_string(),
        });
        transform_ocsf_row(&row, "nanosiem", "ocsf_logs", &map).unwrap()
    };

    for claimed in [
        "signals", "Signals", "detection_finding", "synthetics", " audit ", "AUDIT", "Findings",
        "audit_ocsf", "Findings_Ocsf", "signals_OCSF", "detection_finding_ocsf", "synthetics_ocsf",
        "detection_findings", "Nanosiem_Detection", "nanosiem_detection_ocsf",
    ] {
        let (ev, st) = ocsf(claimed, json!(2004), json!({}));
        assert_eq!(st, "reserved_spoof", "{claimed}");
        assert_eq!(ev["source_type"], "reserved_spoof", "{claimed}");
        assert_eq!(ev["metadata"]["log_source"], "reserved_spoof", "{claimed}");
        assert_eq!(ev["class_uid"], 0, "{claimed}");
        assert_eq!(ev["unmapped"]["_downgraded_class_uid"], 2004, "{claimed}");
        assert_eq!(
            ev["unmapped"]["claimed_source_type"].as_str().map(str::trim),
            Some(claimed.trim())
        );
        let legacy = json!({
            "timestamp": "2026-11-01T12:00:00.500Z", "id": "l1",
            "source_type": claimed, "message": "x",
        });
        let (ev, st) = transform_legacy_log_row(&legacy, "nanosiem", "logs", &map).unwrap();
        assert_eq!(st, "reserved_spoof", "{claimed}");
        assert_eq!(ev["source_type"], "reserved_spoof", "{claimed}");
    }

    // The event body cannot name a platform source for a row that has none.
    let (ev, st) = ocsf("", json!("2004"), json!({ "metadata": { "log_source": "findings" } }));
    assert_eq!(st, "reserved_spoof");
    assert_eq!(ev["class_uid"], 0);
    let (ev, _) = ocsf("unknown", json!(2004), json!({}));
    assert_eq!(ev["class_uid"], 0);

    // Engine annotations in the row are dropped; the drainer's own are stamped.
    let (ev, _) = ocsf(
        "acme_firewall",
        json!(4001),
        json!({
            "_nano_source_types": ["x"],
            "metadata": { "_nano_tenant_id": "other" },
            "unmapped": {
                "_nano_source_types": ["x"], "_nano_direct_ocsf": true,
                "_nano_dedup_key": "forged", "kept": 1
            }
        }),
    );
    assert!(ev.get("_nano_source_types").is_none());
    assert!(ev["metadata"].get("_nano_tenant_id").is_none());
    assert!(ev["unmapped"].get("_nano_source_types").is_none());
    assert!(ev["unmapped"].get("_nano_direct_ocsf").is_none());
    assert_eq!(ev["unmapped"]["_nano_dedup_key"], "ch:nanosiem:ocsf_logs:evt-forged");
    assert_eq!(ev["unmapped"]["kept"], 1);
}

/// f099: the shared list (also used by the Python script) has every name that ingest refuses.
#[test]
fn platform_names_cover_what_ingest_refuses() {
    use nano_spool::ingest::registry::is_privileged_internal_source_type;
    let listed = super::drainer::PLATFORM_SOURCE_TYPES;
    for name in nano_spool::types::RESERVED_FINDING_SOURCE_TYPES.iter().chain(&["audit", "synthetics"]) {
        assert!(is_privileged_internal_source_type(name), "{name}");
        assert!(listed.contains(name), "{name}");
    }
    // The rest matters only to search, which reads these as nano's own findings.
    let search_only: Vec<_> =
        listed.iter().filter(|name| !is_privileged_internal_source_type(name)).copied().collect();
    assert_eq!(search_only, ["detection_findings", "nanosiem_detection"]);
}

/// f099: what nano itself stored, and what vendors report, migrates as before.
#[test]
fn migrated_platform_and_vendor_records_are_unchanged() {
    let map = default_legacy_source_type_map();
    for (source_type, class_uid) in [
        ("audit", 6003),
        ("findings", 2004),
        ("aws_guardduty", 2004),
        ("acme_firewall", 4001),
    ] {
        let row = json!({
            "timestamp": "2026-11-01T12:00:00.500Z",
            "id": "evt-1",
            "source_type": source_type,
            "class_uid": class_uid,
            "event": json!({ "unmapped": { "rule_id": "r1" } }).to_string(),
        });
        let (ev, st) = transform_ocsf_row(&row, "nanosiem", "ocsf_logs", &map).unwrap();
        assert_eq!(st, source_type);
        assert_eq!(ev["source_type"], source_type);
        assert_eq!(ev["metadata"]["log_source"], source_type);
        assert_eq!(ev["class_uid"], class_uid);
        assert_eq!(ev["unmapped"]["rule_id"], "r1");
        assert!(ev["unmapped"].get("claimed_source_type").is_none());

        let legacy = json!({
            "timestamp": "2026-11-01T12:00:00.500Z", "id": "l1",
            "source_type": source_type, "message": "x",
        });
        let (_, st) = transform_legacy_log_row(&legacy, "nanosiem", "logs", &map).unwrap();
        assert_eq!(st, source_type);
    }
}

#[test]
fn slice_sql_uses_scale_9_precision_single_where_without_prewhere_and_rejects_bad_idents() {
    let sql = build_slice_sql(&SliceQuery {
        database: "nanosiem".to_string(),
        table: "logs".to_string(),
        start_ts: Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap(),
        end_ts: Utc.with_ymd_and_hms(2026, 11, 1, 1, 0, 0).unwrap(),
        limit: 5000,
        cursor_ts: Some("2026-11-01 00:30:00.123456".to_string()),
        cursor_id: Some("row-42".to_string()),
    })
    .unwrap();
    assert!(sql.contains("WHERE timestamp >="));
    assert!(!sql.contains("PREWHERE"));
    assert!(
        sql.contains(", 9, 'UTC')"),
        "slice SQL must use scale-9 parseDateTime64BestEffort: {sql}"
    );
    assert!(
        !sql.contains(", 3, 'UTC')"),
        "slice SQL must NOT truncate microseconds with scale-3: {sql}"
    );
    assert_eq!(
        sql.matches("parseDateTime64BestEffort(").count(),
        4,
        "expected scale-9 parseDateTime64BestEffort for start, end, and both cursor_ts checks: {sql}"
    );
    assert!(sql.contains("2026-11-01 00:30:00.123456"));
    assert!(sql.contains("ORDER BY timestamp DESC, id DESC"));
    assert!(sql.ends_with("FORMAT JSONEachRow"));

    let bad = build_slice_sql(&SliceQuery {
        database: "nanosiem; DROP TABLE".to_string(),
        table: "ocsf_logs".to_string(),
        start_ts: Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap(),
        end_ts: Utc.with_ymd_and_hms(2026, 11, 1, 1, 0, 0).unwrap(),
        limit: 10,
        cursor_ts: None,
        cursor_id: None,
    });
    assert!(bad.is_err());
}

#[test]
fn ingest_token_falls_back_to_first_non_empty_entry_in_nano_ingest_tokens() {
    use super::drainer::resolve_ingest_token_from_values;
    assert_eq!(
        resolve_ingest_token_from_values(Some("  primary-tok  "), Some("fallback-1,fallback-2")),
        Some("primary-tok".to_string())
    );
    assert_eq!(
        resolve_ingest_token_from_values(None, Some(" , first-valid , second-valid ")),
        Some("first-valid".to_string())
    );
    assert_eq!(
        resolve_ingest_token_from_values(Some("   "), Some("tok-a,tok-b")),
        Some("tok-a".to_string())
    );
    assert_eq!(resolve_ingest_token_from_values(None, Some(" , , ")), None);
    assert_eq!(resolve_ingest_token_from_values(None, None), None);
}

#[tokio::test]
async fn partial_batch_rejection_fails_slice_without_advancing_cursor_or_certifying_parity() {
    use axum::{http::StatusCode, routing::post, Json, Router};

    let app = Router::new()
        .route(
            "/health",
            axum::routing::get(|| async { (StatusCode::OK, Json(json!({ "status": "ok" }))) }),
        )
        .route(
            "/ingest",
            post(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "accepted": 1,
                        "oversize_rejected_events": 1,
                        "malformed_events": 0,
                        "unknown_quarantined": 0
                    })),
                )
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cutover = Utc.with_ymd_and_hms(2026, 11, 10, 0, 0, 0).unwrap();
    let floor = Utc.with_ymd_and_hms(2026, 11, 9, 0, 0, 0).unwrap();
    let rows = vec![
        make_ocsf_mock_row(Utc.with_ymd_and_hms(2026, 11, 9, 12, 0, 0).unwrap(), "r-ok", "alice"),
        make_ocsf_mock_row(Utc.with_ymd_and_hms(2026, 11, 9, 13, 0, 0).unwrap(), "r-big", "bob"),
    ];
    let store = Arc::new(InMemoryStorageMigrationStore::new());
    let source = Arc::new(MockClickHouseSource::new(rows, 1_024));
    let sink = Arc::new(
        super::drainer::HttpNanostoreSink::new(super::drainer::NanostoreHttpConfig {
            base_url,
            ingest_token: Some("tok-1".to_string()),
            internal_control_token: Some("int-1".to_string()),
            search_base_url: None,
            search_api_key: None,
            timeout_secs: 5,
        })
        .unwrap()
        .with_store(store.clone(), "ocsf_logs".to_string()),
    );

    store
        .upsert_start_job(StartMigrationParams {
            tenant_id: "default".to_string(),
            source_table: "ocsf_logs".to_string(),
            cutover_ts: cutover,
            retention_floor_ts: floor,
            total_estimated_rows: 2,
            max_eps: Some(10_000),
            max_mb_per_sec: Some(100),
        })
        .await
        .unwrap();

    let drainer = BackgroundSyncDrainer::new(store.clone(), source, sink, fast_config(24));
    let err = drainer
        .drain_one_slice("default", "ocsf_logs")
        .await
        .expect_err("partial batch rejection must fail slice");
    assert!(err.to_string().contains("partial batch rejection"));

    let job = store.get_job("default", "ocsf_logs").await.unwrap().unwrap();
    assert_eq!(job.status, MigrationStatus::Failed);
    assert_eq!(job.min_ts_migrated, cutover, "cursor must not advance on partial rejection");
    assert!(!job.decommission_verified);

    server.abort();
}

#[tokio::test]
async fn priority_completed_intervals_are_skipped_without_double_counting_or_re_querying() {
    let cutover = Utc.with_ymd_and_hms(2026, 11, 6, 0, 0, 0).unwrap();
    let floor = Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap();

    let rows = vec![
        make_ocsf_mock_row(Utc.with_ymd_and_hms(2026, 11, 1, 10, 0, 0).unwrap(), "r-d1", "u1"),
        make_ocsf_mock_row(Utc.with_ymd_and_hms(2026, 11, 2, 10, 0, 0).unwrap(), "r-d2", "u2"),
        make_ocsf_mock_row(Utc.with_ymd_and_hms(2026, 11, 3, 10, 0, 0).unwrap(), "r-d3", "u3"),
        make_ocsf_mock_row(Utc.with_ymd_and_hms(2026, 11, 4, 10, 0, 0).unwrap(), "r-d4", "u4"),
        make_ocsf_mock_row(Utc.with_ymd_and_hms(2026, 11, 5, 10, 0, 0).unwrap(), "r-d5", "u5"),
    ];
    let store = Arc::new(InMemoryStorageMigrationStore::new());
    let source = Arc::new(MockClickHouseSource::new(rows, 10_000));
    let sink = Arc::new(MockNanostoreSink::new());

    let job = store
        .upsert_start_job(StartMigrationParams {
            tenant_id: "default".to_string(),
            source_table: "ocsf_logs".to_string(),
            cutover_ts: cutover,
            retention_floor_ts: floor,
            total_estimated_rows: 5,
            max_eps: Some(50_000),
            max_mb_per_sec: Some(500),
        })
        .await
        .unwrap();

    let drainer = BackgroundSyncDrainer::new(
        store.clone(),
        source.clone(),
        sink.clone(),
        fast_config(24),
    );

    // 1. Drain main slice [Nov 5..6)
    let _ = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
    // 2. Prioritize [Nov 2..Nov 4)
    let p_from = Utc.with_ymd_and_hms(2026, 11, 2, 0, 0, 0).unwrap();
    let p_to = Utc.with_ymd_and_hms(2026, 11, 4, 0, 0, 0).unwrap();
    store.set_priority_range(job.id, p_from, p_to).await.unwrap();

    // Drain priority [Nov 3..4) and [Nov 2..3)
    let _ = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
    let _ = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();

    // Drain remaining main slices: [Nov 4..5) (snaps past [Nov 2..4) -> Nov 2!), then [Nov 1..2), then complete!
    let m_nov4 = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
    assert!(matches!(
        m_nov4,
        SliceOutcome::DrainedMainSlice { new_min_ts_migrated, rows_migrated: 1, .. }
        if new_min_ts_migrated == Utc.with_ymd_and_hms(2026, 11, 2, 0, 0, 0).unwrap()
    ));
    let m_nov1 = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
    assert!(matches!(
        m_nov1,
        SliceOutcome::DrainedMainSlice { new_min_ts_migrated, rows_migrated: 1, .. }
        if new_min_ts_migrated == floor
    ));
    let done = drainer.drain_one_slice("default", "ocsf_logs").await.unwrap();
    assert!(matches!(
        done,
        SliceOutcome::Completed { decommission_verified: true, parity_mismatches: 0, .. }
    ));

    // Exactly 5 ClickHouse slice queries and exact rows_migrated == 5 (ZERO double-counting!)
    assert_eq!(source.recorded_slices().len(), 5);
    let final_job = store.get_job("default", "ocsf_logs").await.unwrap().unwrap();
    assert_eq!(final_job.rows_migrated, 5);
}

#[tokio::test]
async fn http_nanostore_sink_queries_search_count_api_and_survives_restart_via_pg_daily_fallback() {
    use axum::{http::StatusCode, routing::{get, post}, Json, Router};

    let ingest_app = Router::new()
        .route("/health", get(|| async { (StatusCode::OK, Json(json!({ "status": "ok" }))) }))
        .route(
            "/ingest",
            post(|body: String| async move {
                let count = body.lines().filter(|l| !l.trim().is_empty()).count();
                (StatusCode::OK, Json(json!({ "accepted": count })))
            }),
        );
    let l_ing = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ingest_url = format!("http://{}", l_ing.local_addr().unwrap());
    let h_ing = tokio::spawn(async move {
        let _ = axum::serve(l_ing, ingest_app).await;
    });

    let search_app = Router::new().route(
        "/api/search",
        post(|| async {
            (
                StatusCode::OK,
                Json(json!({
                    "results": [
                        { "_time": "2026-11-08T00:00:00Z", "count": 1 },
                        { "_time": "2026-11-09T00:00:00Z", "count": 1 }
                    ]
                })),
            )
        }),
    );
    let l_search = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let search_url = format!("http://{}", l_search.local_addr().unwrap());
    let h_search = tokio::spawn(async move {
        let _ = axum::serve(l_search, search_app).await;
    });

    let cutover = Utc.with_ymd_and_hms(2026, 11, 10, 0, 0, 0).unwrap();
    let floor = Utc.with_ymd_and_hms(2026, 11, 8, 0, 0, 0).unwrap();
    let rows = vec![
        make_ocsf_mock_row(Utc.with_ymd_and_hms(2026, 11, 8, 10, 0, 0).unwrap(), "r-d8", "u8"),
        make_ocsf_mock_row(Utc.with_ymd_and_hms(2026, 11, 9, 10, 0, 0).unwrap(), "r-d9", "u9"),
    ];
    let store = Arc::new(InMemoryStorageMigrationStore::new());
    let source = Arc::new(MockClickHouseSource::new(rows, 8_192));
    store
        .upsert_start_job(StartMigrationParams {
            tenant_id: "default".to_string(),
            source_table: "ocsf_logs".to_string(),
            cutover_ts: cutover,
            retention_floor_ts: floor,
            total_estimated_rows: 2,
            max_eps: Some(50_000),
            max_mb_per_sec: Some(500),
        })
        .await
        .unwrap();

    // Run 1: drain first slice (Nov 9..10) then simulate full process restart (brand-new HttpNanostoreSink!)
    let sink_before_restart = Arc::new(
        super::drainer::HttpNanostoreSink::new(super::drainer::NanostoreHttpConfig {
            base_url: ingest_url.clone(),
            ingest_token: Some("tok".to_string()),
            internal_control_token: Some("int".to_string()),
            search_base_url: None,
            search_api_key: None,
            timeout_secs: 5,
        })
        .unwrap()
        .with_store(store.clone(), "ocsf_logs".to_string()),
    );
    let drainer1 = BackgroundSyncDrainer::new(
        store.clone(),
        source.clone(),
        sink_before_restart,
        fast_config(24),
    );
    let s1 = drainer1.drain_one_slice("default", "ocsf_logs").await.unwrap();
    assert!(matches!(s1, SliceOutcome::DrainedMainSlice { rows_migrated: 1, .. }));

    // Run 2 (post-restart, NO search_base_url): fresh HttpNanostoreSink with ZERO RAM state
    // drains Nov 8..9 and STILL passes daily parity using durable PG accumulated counts!
    let sink_pg_fallback = Arc::new(
        super::drainer::HttpNanostoreSink::new(super::drainer::NanostoreHttpConfig {
            base_url: ingest_url.clone(),
            ingest_token: Some("tok".to_string()),
            internal_control_token: Some("int".to_string()),
            search_base_url: None,
            search_api_key: None,
            timeout_secs: 5,
        })
        .unwrap()
        .with_store(store.clone(), "ocsf_logs".to_string()),
    );
    let drainer2 = BackgroundSyncDrainer::new(
        store.clone(),
        source.clone(),
        sink_pg_fallback,
        fast_config(24),
    );
    let s2 = drainer2.drain_one_slice("default", "ocsf_logs").await.unwrap();
    assert!(matches!(s2, SliceOutcome::DrainedMainSlice { rows_migrated: 1, .. }));
    let done = drainer2.drain_one_slice("default", "ocsf_logs").await.unwrap();
    assert_eq!(
        done,
        SliceOutcome::Completed {
            decommission_verified: true,
            decommission_reclaim_bytes: 8_192,
            parity_days: 2,
            parity_mismatches: 0,
        }
    );

    // Also verify live HTTP `/api/search` count query works directly on a brand-new sink!
    let sink_http_search = super::drainer::HttpNanostoreSink::new(super::drainer::NanostoreHttpConfig {
        base_url: ingest_url,
        ingest_token: None,
        internal_control_token: Some("int".to_string()),
        search_base_url: Some(search_url),
        search_api_key: Some("nsk_test".to_string()),
        timeout_secs: 5,
    })
    .unwrap();
    let live_counts = sink_http_search
        .query_daily_counts("default", floor, cutover)
        .await
        .unwrap();
    assert_eq!(
        live_counts,
        vec![
            (NaiveDate::from_ymd_opt(2026, 11, 8).unwrap(), 1),
            (NaiveDate::from_ymd_opt(2026, 11, 9).unwrap(), 1),
        ]
    );

    h_ing.abort();
    h_search.abort();
}

#[tokio::test]
async fn dual_rate_limiter_enforces_both_eps_and_mb_per_sec() {
    tokio::time::pause();
    let limiter = DualRateLimiter::new(100, 1); // 100 eps, 1 MiB/s

    // First burst within 1s bucket is immediate
    let d1 = limiter.reserve_delay(100, 512 * 1024).await;
    assert_eq!(d1.as_millis(), 0);

    // Next 100 events requires ~1s wait for EPS bucket
    let d2 = limiter.reserve_delay(100, 1024).await;
    assert!(d2.as_millis() >= 950 && d2.as_millis() <= 1050, "got {d2:?}");

    // Advance virtual clock 2s -> bucket refills, then send 2 MiB -> MB/s bucket throttles
    tokio::time::advance(std::time::Duration::from_secs(2)).await;
    let d3 = limiter.reserve_delay(1, 2 * 1_048_576).await;
    assert!(d3.as_millis() >= 950, "MB/s limiter should throttle 2 MiB on 1 MiB/s cap, got {d3:?}");

    // Unique set sanity check
    let mut keys = BTreeSet::new();
    keys.insert(d2.as_millis());
    assert!(!keys.is_empty());
}

#[tokio::test]
async fn http_nanostore_sink_treats_408_502_504_and_inflight_409_as_backpressure() {
    use axum::http::{HeaderValue, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::post;
    use axum::Router;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let step = Arc::new(AtomicUsize::new(0));
    let step_c = step.clone();
    let app = Router::new().route(
        "/ingest",
        post(move || {
            let step_c = step_c.clone();
            async move {
                match step_c.fetch_add(1, Ordering::SeqCst) {
                    0 => (StatusCode::REQUEST_TIMEOUT, "Request Timeout after 30000ms")
                        .into_response(),
                    1 => (StatusCode::BAD_GATEWAY, "upstream reset").into_response(),
                    2 => (StatusCode::GATEWAY_TIMEOUT, "gateway timeout").into_response(),
                    3 => {
                        let mut resp = (
                            StatusCode::CONFLICT,
                            r#"{"text":"A request with this Idempotency-Key is still being written; retry shortly"}"#,
                        )
                            .into_response();
                        resp.headers_mut()
                            .insert("retry-after", HeaderValue::from_static("1"));
                        resp
                    }
                    4 => (
                        StatusCode::CONFLICT,
                        r#"{"text":"This Idempotency-Key was already used with a different request body"}"#,
                    )
                        .into_response(),
                    _ => (StatusCode::BAD_REQUEST, "malformed json").into_response(),
                }
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let sink = super::drainer::HttpNanostoreSink::new(super::drainer::NanostoreHttpConfig {
        base_url: format!("http://{addr}"),
        ingest_token: Some("tok".to_string()),
        internal_control_token: Some("int".to_string()),
        search_base_url: None,
        search_api_key: None,
        timeout_secs: 5,
    })
    .unwrap();

    let mk_batch = || ReplayBatch {
        tenant_id: "default".to_string(),
        source_type_hint: Some("audit".to_string()),
        events: vec![serde_json::json!({"class_uid": 6003, "message": "ok"})],
        ndjson_bytes: br#"{"class_uid":6003,"message":"ok"}"#.to_vec(),
    };

    for expected_status in [408u16, 502, 504, 409] {
        let err = sink.ingest_replay_batch(mk_batch()).await.unwrap_err();
        assert!(
            matches!(
                err,
                StorageMigrationError::Backpressure { status, retry_after_secs: Some(s), .. }
                    if status == expected_status && s >= 1
            ),
            "HTTP {expected_status} must yield Backpressure, got {err:?}"
        );
    }

    // Body-mismatch 409 and 400 remain fatal Nanostore errors.
    for _ in 0..2 {
        let err = sink.ingest_replay_batch(mk_batch()).await.unwrap_err();
        assert!(
            matches!(err, StorageMigrationError::Nanostore(_)),
            "non-transient status must yield StorageMigrationError::Nanostore, got {err:?}"
        );
    }

    server.abort();
}

// =============================================================================
// Persistent decommission-banner dismissal (`decommission_dismissed_at`)
// =============================================================================

fn dismiss_params(cutover: DateTime<Utc>) -> StartMigrationParams {
    StartMigrationParams {
        tenant_id: "default".to_string(),
        source_table: "ocsf_logs".to_string(),
        cutover_ts: cutover,
        retention_floor_ts: cutover - Duration::days(30),
        total_estimated_rows: 1_000,
        max_eps: None,
        max_mb_per_sec: None,
    }
}

async fn completed_verified_job(store: &InMemoryStorageMigrationStore, cutover: DateTime<Utc>) -> uuid::Uuid {
    let job = store.upsert_start_job(dismiss_params(cutover)).await.unwrap();
    assert!(job.decommission_dismissed_at.is_none(), "new jobs start undismissed");
    store
        .mark_completed(
            job.id,
            super::DecommissionMark {
                decommission_verified: true,
                decommission_reclaim_bytes: 2_048,
            },
        )
        .await
        .unwrap();
    job.id
}

#[tokio::test]
async fn in_memory_dismiss_missing_job_is_none() {
    let store = InMemoryStorageMigrationStore::new();
    assert!(store
        .dismiss_decommission_banner("default", "ocsf_logs")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn in_memory_dismiss_rejects_unfinished_or_unverified_jobs() {
    let store = InMemoryStorageMigrationStore::new();
    let cutover = Utc.with_ymd_and_hms(2026, 11, 10, 0, 0, 0).unwrap();
    let job = store.upsert_start_job(dismiss_params(cutover)).await.unwrap();

    for status in [MigrationStatus::Running, MigrationStatus::Paused, MigrationStatus::Failed] {
        store.set_status(job.id, status, None).await.unwrap();
        let err = store
            .dismiss_decommission_banner("default", "ocsf_logs")
            .await
            .unwrap_err();
        assert!(matches!(err, StorageMigrationError::Conflict(_)), "{status:?}: {err}");
    }
    store
        .mark_completed(
            job.id,
            super::DecommissionMark {
                decommission_verified: false,
                decommission_reclaim_bytes: 0,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        store.dismiss_decommission_banner("default", "ocsf_logs").await,
        Err(StorageMigrationError::Conflict(_))
    ));
    let after = store.get_job("default", "ocsf_logs").await.unwrap().unwrap();
    assert!(after.decommission_dismissed_at.is_none());
}

#[tokio::test]
async fn in_memory_dismiss_is_idempotent_and_scoped_to_one_table() {
    let store = InMemoryStorageMigrationStore::new();
    let cutover = Utc.with_ymd_and_hms(2026, 11, 10, 0, 0, 0).unwrap();
    completed_verified_job(&store, cutover).await;
    let mut legacy = dismiss_params(cutover);
    legacy.source_table = "logs".to_string();
    store.upsert_start_job(legacy).await.unwrap();

    let first = store
        .dismiss_decommission_banner("default", "ocsf_logs")
        .await
        .unwrap()
        .unwrap();
    let at = first.decommission_dismissed_at.expect("dismissed");
    let second = store
        .dismiss_decommission_banner("default", "ocsf_logs")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second.decommission_dismissed_at, Some(at), "first dismissal time is kept");

    // Other table / other tenant are untouched.
    let logs = store.get_job("default", "logs").await.unwrap().unwrap();
    assert!(logs.decommission_dismissed_at.is_none());
    assert!(store
        .dismiss_decommission_banner("other-tenant", "ocsf_logs")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn in_memory_dismissal_survives_retries_and_clears_only_on_newer_cutover() {
    let store = InMemoryStorageMigrationStore::new();
    let t1 = Utc.with_ymd_and_hms(2026, 11, 10, 0, 0, 0).unwrap();
    completed_verified_job(&store, t1).await;
    let at = store
        .dismiss_decommission_banner("default", "ocsf_logs")
        .await
        .unwrap()
        .unwrap()
        .decommission_dismissed_at;
    assert!(at.is_some());

    // Plain idempotent start retry.
    let retry = store.upsert_start_job(dismiss_params(t1)).await.unwrap();
    assert_eq!(retry.status, MigrationStatus::Completed);
    assert_eq!(retry.decommission_dismissed_at, at);
    // Cutover tooling retry with the same / older cutover does not re-arm.
    for ts in [t1, t1 - Duration::hours(1)] {
        let same = store.upsert_start_job_for_cutover(dismiss_params(ts), true).await.unwrap();
        assert_eq!(same.status, MigrationStatus::Completed);
        assert_eq!(same.decommission_dismissed_at, at);
    }
    // A newer cutover WITHOUT advance_cutover_window (admin start) does not re-arm.
    let admin_newer = store
        .upsert_start_job_for_cutover(dismiss_params(t1 + Duration::days(1)), false)
        .await
        .unwrap();
    assert_eq!(admin_newer.decommission_dismissed_at, at);

    // Explicit newer cutover re-arms and clears the dismissal.
    let rearmed = store
        .upsert_start_job_for_cutover(dismiss_params(t1 + Duration::days(2)), true)
        .await
        .unwrap();
    assert_eq!(rearmed.status, MigrationStatus::Running);
    assert!(!rearmed.decommission_verified);
    assert!(rearmed.decommission_dismissed_at.is_none());
}

#[test]
fn pg_store_sql_selects_and_resets_decommission_dismissed_at() {
    let src = include_str!("repository.rs");
    // Selected + decoded on every job read.
    assert!(src.contains("decommission_dismissed_at, created_at, updated_at"));
    assert!(src.contains(r#"row.try_get("decommission_dismissed_at")"#));
    // Upsert clears it only on an explicit newer-cutover re-arm.
    let reset = src
        .find("decommission_dismissed_at = CASE")
        .expect("upsert must manage decommission_dismissed_at");
    let reset_sql = &src[reset..reset + 300];
    assert!(reset_sql
        .contains("WHEN $11 AND EXCLUDED.cutover_ts > storage_migration_jobs.cutover_ts THEN NULL"));
    assert!(reset_sql.contains("ELSE storage_migration_jobs.decommission_dismissed_at"));
    // Dismiss is a single guarded, first-write-wins UPDATE.
    assert!(src.contains("SET decommission_dismissed_at = COALESCE(decommission_dismissed_at, NOW())"));
    assert!(src.contains("AND status = 'completed' AND decommission_verified = TRUE"));

    let migration = include_str!("../../../migrations/postgres/419_storage_migration_decommission_dismissed.sql");
    assert!(migration.contains("ADD COLUMN IF NOT EXISTS decommission_dismissed_at TIMESTAMPTZ NULL"));
}
