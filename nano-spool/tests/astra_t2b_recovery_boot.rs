// SPDX-License-Identifier: AGPL-3.0-or-later

//! Regression tests for GPT-6.3-Astra Track 2B findings:
//! - P0-01: Dormant retained WAL volumes >30d outlive GDPR erasure history + generation fence
//! - P0-03: Corrupt middle WAL frame preserves WAL (quarantine), replays intact `.retry` spill,
//!          and safely handles genuine torn-tail EOF
//! - P1-13: One-shot seal failure preserves acknowledged bucket, charges backpressure/dirty-stop,
//!          and recovers automatically without restart
//! - P1-25: Truncated/corrupted `.retry` spill is quarantined without overwriting sidecar metadata,
//!          without uploading/registering, and without deleting files
//! - P1-27: Startup admission gate blocks direct per-ordinal HTTP & syslog writes until initial
//!          control-plane snapshot (including persisted PG pause) is installed
//! - P2-04: Failed/timed-out final PG signal flush during shutdown records `stopped_dirty`

use anyhow::Result;
use nano_spool::detection::{
    Tier0DetectionEngine, Tier0Match, Tier0RuleFloodBreaker, Tier0SignalRingBuffer,
};
use nano_spool::ingest::control_plane_sync::{
    resolve_final_node_stop_state, FinalSignalFlushOutcome, IngestControlPlaneSyncConfig,
    IngestControlPlaneSyncer, BOOT_GDPR_RULES_FIRST_PAGE_SQL, BOOT_GDPR_RULES_NEXT_PAGE_SQL,
    BOOT_GDPR_RULES_PAGE_SIZE,
};
use nano_spool::ingest::forge_bridge::ForgeAutoSynthesizer;
use nano_spool::ingest::forge_control::ForgeControlLedger;
use nano_spool::ingest::pipeline_control::PipelineControlStore;
use nano_spool::ingest::server::{
    serve_with_config, DynamicIngestTokenStore, IngestPauseGate, IngestServerConfig, ReadyzResponse,
};
use nano_spool::ingest::syslog::{start_syslog_listeners, SyslogListenerConfig};
use nano_spool::ingest::ParserRegistry;
use nano_spool::storage::catalog::{
    CatalogFilter, InMemorySegmentCatalog, SegmentCatalog, SegmentFormat,
};
use nano_spool::storage::live_store::{
    gdpr_subject_hash, read_all_records_from_segment, GdprErasureMode, GdprErasureRule, WalWriter,
    WAL_DIR_NAME, WAL_FRAME_HEADER_LEN, WAL_QUARANTINE_DIR_NAME,
};
use nano_spool::storage::multivm::{
    BootGdprGeneration, BootGdprRuleFence, MultiVmFlusherConfig, MultiVmIngestFlusher,
    MultiVmIngestHandle,
};
use nano_spool::storage::object_store::{
    InMemoryObjectStore, MemorySource, ObjectMeta, ObjectStore,
};
use nano_spool::storage::{SegmentReader, StorageError};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
use serde_json::json;
use std::fs;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn make_record(ts: i64, class_uid: u32, email: &str, seed: u64) -> OcsfRecord {
    let payload = json!({
        "class_uid": class_uid,
        "category_uid": 3,
        "activity_id": 1,
        "type_uid": class_uid * 100 + 1,
        "severity_id": 1,
        "status_id": 1,
        "user": { "email_addr": email },
        "message": format!("event-{seed} for {email}")
    });
    let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
    let mut rec = OcsfRecord {
        id: mint_uuidv8(ts, class_uid, 1, seed),
        event_time_ms: ts,
        ingest_time_ms: ts,
        class_uid,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 1,
        source_type: "astra_t2b".to_string(),
        payload,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    };
    rec.stamp_authoritative_tenant_id("default");
    rec
}

fn hash_rule(id: &str, tenant: &str, subject: &str, created_at_ms: i64) -> GdprErasureRule {
    GdprErasureRule {
        rule_id: id.to_string(),
        tenant_id: tenant.to_string(),
        subject_values: Vec::new(),
        subject_hashes: vec![gdpr_subject_hash(subject)],
        subject_lengths: vec![subject.trim().to_ascii_lowercase().len()],
        created_at_ms,
        mode: GdprErasureMode::DropMatchingRows,
        subject_hash_alg: None,
    }
}

struct FlakyObjectStore {
    inner: Arc<InMemoryObjectStore>,
    fail_puts: AtomicBool,
}

impl ObjectStore for FlakyObjectStore {
    fn put(&self, key: &str, data: &[u8]) -> std::result::Result<ObjectMeta, StorageError> {
        if self.fail_puts.load(Ordering::SeqCst) {
            return Err(StorageError::ObjectStore {
                backend: "flaky-mem",
                detail: "simulated PUT outage".to_string(),
            });
        }
        self.inner.put(key, data)
    }

    fn put_if_match(
        &self,
        key: &str,
        data: &[u8],
        expected_etag: Option<&str>,
    ) -> std::result::Result<ObjectMeta, StorageError> {
        if self.fail_puts.load(Ordering::SeqCst) {
            return Err(StorageError::ObjectStore {
                backend: "flaky-mem",
                detail: "simulated PUT outage".to_string(),
            });
        }
        self.inner.put_if_match(key, data, expected_etag)
    }

    fn get_all(&self, key: &str) -> std::result::Result<Vec<u8>, StorageError> {
        self.inner.get_all(key)
    }

    fn get_range(
        &self,
        key: &str,
        offset: u64,
        length: usize,
    ) -> std::result::Result<Vec<u8>, StorageError> {
        self.inner.get_range(key, offset, length)
    }

    fn head(&self, key: &str) -> std::result::Result<ObjectMeta, StorageError> {
        self.inner.head(key)
    }

    fn delete(&self, key: &str) -> std::result::Result<(), StorageError> {
        self.inner.delete(key)
    }

    fn list_prefix(&self, prefix: &str) -> std::result::Result<Vec<ObjectMeta>, StorageError> {
        self.inner.list_prefix(prefix)
    }
}

fn collect_all_catalog_emails(
    store: &dyn ObjectStore,
    segments: &[nano_spool::storage::catalog::CatalogSegmentRecord],
) -> Vec<String> {
    let mut out = Vec::new();
    for seg in segments {
        let bytes = store.get_all(&seg.object_key).unwrap();
        let reader = SegmentReader::open_source(Arc::new(MemorySource::new(bytes))).unwrap();
        for rec in read_all_records_from_segment(&reader).unwrap() {
            if let Some(email) = rec.payload.pointer("/user/email_addr").and_then(|v| v.as_str()) {
                out.push(email.to_string());
            }
        }
    }
    out
}

/// P0-01: Boot GDPR loader has NO 30-day cutoff, paginates bounded keyset batches on
/// `(created_at, id)`, scrubs 31d+ completed rules on dormant WAL + `.retry` spills, AND fences
/// recovery publication against newly arriving erasure rules during replay.
#[tokio::test]
async fn astra_p0_01_boot_gdpr_removes_30d_cutoff_and_fences_generation_during_replay() {
    // 1. Assert SQL contract: NO 30-day cutoff, includes both 'pending' and 'done', keyset-paginated.
    assert!(BOOT_GDPR_RULES_PAGE_SIZE > 0 && BOOT_GDPR_RULES_PAGE_SIZE <= 10_000);
    for sql in [BOOT_GDPR_RULES_FIRST_PAGE_SQL, BOOT_GDPR_RULES_NEXT_PAGE_SQL] {
        let lower = sql.to_ascii_lowercase();
        assert!(
            !lower.contains("30 days") && !lower.contains("interval"),
            "boot GDPR SQL must not have a 30-day horizon cutoff: {sql}"
        );
        assert!(
            lower.contains("status in ('pending', 'done')"),
            "boot GDPR SQL must load all pending & done jobs: {sql}"
        );
        assert!(
            lower.contains("order by created_at asc, id asc") && lower.contains("limit"),
            "boot GDPR SQL must use bounded keyset pagination on (created_at, id): {sql}"
        );
    }
    assert!(
        BOOT_GDPR_RULES_NEXT_PAGE_SQL.contains("(created_at, id) > ($1, $2)"),
        "next-page SQL must advance via keyset cursor"
    );

    // 2. Mock BootGdprRuleFence simulating:
    //    - A 45-day-old completed GDPR rule present at boot (offline dormant volume!)
    //    - A SECOND GDPR rule whose generation advances MID-WAL-REPLAY (after chunk 1 is queried)!
    struct AdvancingGdprFence {
        checks: AtomicUsize,
        old_45d_rule: GdprErasureRule,
        late_rule: GdprErasureRule,
    }

    #[async_trait::async_trait]
    impl BootGdprRuleFence for AdvancingGdprFence {
        async fn current_generation(&self) -> Result<BootGdprGeneration> {
            let n = self.checks.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok(BootGdprGeneration {
                    job_count: 1,
                    max_created_at_us: self.old_45d_rule.created_at_ms * 1000,
                    max_updated_at_us: self.old_45d_rule.created_at_ms * 1000,
                })
            } else {
                // Generation advances right after the first check (mid-replay erasure arrival!).
                Ok(BootGdprGeneration {
                    job_count: 2,
                    max_created_at_us: self.late_rule.created_at_ms * 1000,
                    max_updated_at_us: self.late_rule.created_at_ms * 1000,
                })
            }
        }

        async fn load_rules(&self) -> Result<(BootGdprGeneration, Vec<GdprErasureRule>)> {
            let n = self.checks.load(Ordering::SeqCst);
            if n == 0 {
                Ok((
                    BootGdprGeneration {
                        job_count: 1,
                        max_created_at_us: self.old_45d_rule.created_at_ms * 1000,
                        max_updated_at_us: self.old_45d_rule.created_at_ms * 1000,
                    },
                    vec![self.old_45d_rule.clone()],
                ))
            } else {
                Ok((
                    BootGdprGeneration {
                        job_count: 2,
                        max_created_at_us: self.late_rule.created_at_ms * 1000,
                        max_updated_at_us: self.late_rule.created_at_ms * 1000,
                    },
                    vec![self.old_45d_rule.clone(), self.late_rule.clone()],
                ))
            }
        }
    }

    let now = now_ms();
    let fifty_days_ago_ms = now - 50 * 86_400_000;
    let forty_five_days_ago_ms = now - 45 * 86_400_000;
    let old_erased = "erased-45d-ago@example.com";
    let mid_replay_erased = "erased-mid-replay@example.com";
    let survivor = "survivor-keep@example.com";

    let fence = AdvancingGdprFence {
        checks: AtomicUsize::new(0),
        old_45d_rule: hash_rule("done-45d", "default", old_erased, forty_five_days_ago_ms),
        late_rule: hash_rule("late-mid-replay", "default", mid_replay_erased, now + 500),
    };

    let wal_dir = tempfile::tempdir().unwrap();
    {
        let wal = WalWriter::open(wal_dir.path())
            .unwrap()
            .with_group_commit(Duration::ZERO, 1);
        // Chunk 1: dormant 50-day-old WAL rows written BEFORE the pod scaled down and BEFORE
        // the 45-day-old GDPR erasure job completed!
        wal.append_batch(&[
            make_record(fifty_days_ago_ms, 3002, old_erased, 1),
            make_record(fifty_days_ago_ms + 1, 3002, survivor, 2),
        ])
        .unwrap();
        // Chunk 2: holds the subject erased MID-REPLAY + survivor.
        wal.append_batch(&[
            make_record(now + 2, 3002, mid_replay_erased, 3),
            make_record(now + 3, 3002, survivor, 4),
        ])
        .unwrap();
    }

    let store = Arc::new(InMemoryObjectStore::new());
    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let mut cfg = MultiVmFlusherConfig::new("ingest-p0-01", wal_dir.path());
    cfg.uri_base = "mem://p0-01".to_string();
    cfg.wal_enabled = true;
    cfg.flush_rows = 2; // Force multiple chunks during WAL replay.
    let flusher = MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap();

    let rep = flusher
        .recover_from_wal_with_gdpr_fence_and_progress(&[], Some(&fence), None)
        .await
        .unwrap();
    assert!(rep.is_recovery_healthy());

    let active = catalog
        .list_active_segments(&CatalogFilter::default())
        .await
        .unwrap();
    let emails = collect_all_catalog_emails(store.as_ref(), &active);
    assert!(
        !emails.iter().any(|e| e == old_erased),
        "45-day-old completed GDPR erasure must scrub dormant WAL: {emails:?}"
    );
    assert!(
        !emails.iter().any(|e| e == mid_replay_erased),
        "GDPR rule arriving mid-replay must be caught by generation fence before/after publish: {emails:?}"
    );
    assert_eq!(
        emails.iter().filter(|e| e.as_str() == survivor).count(),
        2,
        "non-erased survivor rows must survive cleanly: {emails:?}"
    );
}

/// P0-03: Multi-VM recovery inspects `WalFileStreamSummary`:
/// - Corrupt middle WAL frame: does NOT prune suspect WAL (quarantines it), stops range pruning
///   before suspect WAL, does NOT delete intact `.retry` spill referencing that WAL seq (replays
///   the intact spill instead!), and surfaces an unhealthy recovery indicator.
/// - Genuine torn-tail EOF: tolerated cleanly, prunes WAL, cleans covered spill, replays any
///   spill whose frame wasn't covered.
#[tokio::test]
async fn astra_p0_03_corrupt_middle_wal_preserves_wal_replays_intact_spill_and_handles_torn_tail() {
    let base_ts = now_ms();

    // --- Part A: Corrupt middle WAL frame + intact `.retry` spill ---
    {
        let dir = tempfile::tempdir().unwrap();
        let backing = Arc::new(InMemoryObjectStore::new());
        let flaky = Arc::new(FlakyObjectStore {
            inner: backing.clone(),
            fail_puts: AtomicBool::new(true),
        });
        let catalog = Arc::new(InMemorySegmentCatalog::new());

        let mut cfg = MultiVmFlusherConfig::new("ingest-p0-03-mid", dir.path())
            .with_max_retry_queue_bytes(64);
        cfg.uri_base = "mem://p0-03".to_string();
        cfg.wal_enabled = true;
        cfg.max_upload_retries = 1;
        cfg.retry_backoff_ms = 0;

        // First create a clean WAL file (seq 1) followed by a second WAL file (seq 2) holding
        // 3 frames (B1, B2, B3) where B2 spills to `.retry` on failed PUT and then gets corrupted
        // on disk inside WAL seq 2!
        let (wal_seq_clean, wal_seq_suspect, suspect_wal_path, b2_frame_offset) = {
            let wal = WalWriter::open(dir.path())
                .unwrap()
                .with_group_commit(Duration::ZERO, 1);
            let r_clean = wal
                .append_batch_with_token(&[make_record(base_ts, 3002, "clean-seq1@example.com", 1)])
                .unwrap();
            wal.rotate().unwrap();
            let r1 = wal
                .append_batch_with_token(&[make_record(base_ts + 10, 3002, "b1-intact@example.com", 2)])
                .unwrap();
            let r2 = wal
                .append_batch_with_token(&[make_record(base_ts + 20, 3002, "b2-spilled@example.com", 3)])
                .unwrap();
            let r3 = wal
                .append_batch_with_token(&[make_record(base_ts + 30, 3002, "b3-intact@example.com", 4)])
                .unwrap();
            assert_eq!(r1.file_seq, r2.file_seq);
            assert_eq!(r2.file_seq, r3.file_seq);
            let suspect_path = wal.current_wal_path();

            // Write an intact `.retry` spill + `.retry.meta.json` covering B2 referencing
            // `had_wal = true` and `wal_seqs = [r2.file_seq]`.
            let spill_dir = dir.path().join(WAL_DIR_NAME).join("retry_spill");
            fs::create_dir_all(&spill_dir).unwrap();
            let seg_tmp = dir.path().join("b2_spill.seg");
            let b2_rec = make_record(base_ts + 20, 3002, "b2-spilled@example.com", 3);
            let wcfg = nano_spool::storage::WriterConfig {
                segment_id: "seg_b2_intact_spill".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            };
            let (meta, _) = nano_spool::storage::live_store::write_segment_atomic_with_sidecar(
                &seg_tmp,
                vec![b2_rec],
                wcfg,
            )
            .unwrap();
            let seg_bytes = fs::read(&seg_tmp).unwrap();
            let retry_path = spill_dir.join("seg_b2_intact_spill.retry");
            let meta_path = spill_dir.join("seg_b2_intact_spill.retry.meta.json");
            fs::write(&retry_path, &seg_bytes).unwrap();
            let sha = nano_spool::storage::hex_encode(&nano_spool::storage::sha256(&seg_bytes));
            let cat_rec = nano_spool::storage::catalog::CatalogSegmentRecord {
                segment_id: "seg_b2_intact_spill".to_string(),
                node_id: "ingest-p0-03-mid".to_string(),
                object_key: "segments/node=ingest-p0-03-mid/day=2026-12-11/seg_b2_intact_spill.seg"
                    .to_string(),
                object_uri: "mem://p0-03/segments/node=ingest-p0-03-mid/day=2026-12-11/seg_b2_intact_spill.seg"
                    .to_string(),
                format: SegmentFormat::Seg,
                sha256: sha,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: meta.min_event_time_ms,
                max_event_time_ms: meta.max_event_time_ms,
                row_count: 1,
                bytes: seg_bytes.len() as u64,
                raw_wire_bytes: meta.raw_wire_bytes,
                source_type_ids: meta.source_type_ids,
                source_type_names: meta.source_type_names,
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".to_string()],
                tier: nano_spool::storage::catalog::CatalogTier::Hot,
                compaction_level: 1,
                created_at_ms: base_ts + 20,
                tombstoned_at_ms: None,
                flush_id: None,
            };
            let sidecar_json = json!({
                "record": cat_rec,
                "utc_day": nano_spool::storage::live_store::event_utc_day_bucket(base_ts + 20),
                "wal_seqs": [r2.file_seq],
                "wal_refs": [[r2.file_seq, r2.frame_offset, r2.frame_checksum]],
                "had_wal": true,
                "uploaded_awaiting_registration": false,
            });
            fs::write(&meta_path, serde_json::to_vec(&sidecar_json).unwrap()).unwrap();
            (r_clean.file_seq, r2.file_seq, suspect_path, r2.frame_offset)
        };
        assert!(wal_seq_clean < wal_seq_suspect);

        // Corrupt bytes strictly inside middle frame B2 of suspect WAL file!
        {
            let mut raw = fs::read(&suspect_wal_path).unwrap();
            let pos = (b2_frame_offset as usize) + WAL_FRAME_HEADER_LEN + 2;
            raw[pos] ^= 0xFF;
            raw[pos + 1] ^= 0x5A;
            fs::write(&suspect_wal_path, &raw).unwrap();
        }

        // Heal object store and run Multi-VM boot recovery!
        flaky.fail_puts.store(false, Ordering::SeqCst);
        let flusher = MultiVmIngestFlusher::open(cfg, flaky.clone(), catalog.clone()).unwrap();
        let rep = flusher.recover_from_wal().await.unwrap();

        assert_eq!(rep.wal_corrupt_frames, 1, "must detect corrupt middle WAL frame");
        assert_eq!(rep.wal_files_quarantined, 1, "suspect WAL must be quarantined, not deleted");
        assert_eq!(
            rep.wal_files_pruned, 1,
            "only clean WAL file strictly before suspect WAL may be pruned"
        );
        assert_eq!(
            rep.retry_spills_replayed, 1,
            "intact .retry spill for suspect WAL seq MUST be replayed instead of deleted!"
        );
        assert!(
            !rep.is_recovery_healthy(),
            "corrupt WAL recovery must surface unhealthy indicator"
        );
        assert!(flusher.recovery_unhealthy_reason().is_some());

        // Suspect WAL preserved in `wal/quarantine/`.
        let qdir = dir.path().join(WAL_DIR_NAME).join(WAL_QUARANTINE_DIR_NAME);
        let quarantined: Vec<_> = fs::read_dir(&qdir)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(quarantined.len(), 1, "damaged WAL must exist in wal/quarantine/");

        // ALL 4 records (clean seq1 + salvaged B1 + replayed intact spill B2 + salvaged B3) survived!
        let active = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        let emails = collect_all_catalog_emails(backing.as_ref(), &active);
        for expected in [
            "clean-seq1@example.com",
            "b1-intact@example.com",
            "b2-spilled@example.com",
            "b3-intact@example.com",
        ] {
            assert!(
                emails.iter().any(|e| e == expected),
                "expected {expected} to survive recovery, got: {emails:?}"
            );
        }
    }

    // --- Part B: Genuine torn-tail EOF ---
    {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemoryObjectStore::new());
        let catalog = Arc::new(InMemorySegmentCatalog::new());

        let wal_path = {
            let wal = WalWriter::open(dir.path())
                .unwrap()
                .with_group_commit(Duration::ZERO, 1);
            wal.append_batch(&[
                make_record(base_ts, 3002, "tail-ok-1@example.com", 10),
                make_record(base_ts + 10, 3002, "tail-ok-2@example.com", 11),
            ])
            .unwrap();
            wal.current_wal_path()
        };
        // Append genuine incomplete trailing append bytes (partial header / truncated payload).
        {
            let mut raw = fs::read(&wal_path).unwrap();
            raw.extend_from_slice(b"NANOWAL1"); // magic + truncated length
            raw.extend_from_slice(&[0x40, 0x00, 0x00, 0x00, 0x11, 0x22]);
            fs::write(&wal_path, &raw).unwrap();
        }

        let mut cfg = MultiVmFlusherConfig::new("ingest-p0-03-tail", dir.path());
        cfg.uri_base = "mem://p0-03-tail".to_string();
        cfg.wal_enabled = true;
        let flusher = MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap();
        let rep = flusher.recover_from_wal().await.unwrap();

        assert_eq!(rep.truncated_tail_frames, 1);
        assert_eq!(rep.wal_corrupt_frames, 0);
        assert_eq!(rep.wal_files_quarantined, 0);
        assert_eq!(rep.wal_files_pruned, 1);
        assert!(rep.is_recovery_healthy());
        assert!(flusher.recovery_unhealthy_reason().is_none());
        assert_eq!(rep.rows_flushed, 2);
    }
}

/// P1-13: A one-shot Parquet scratch write failure during sealing MUST NOT drop the acknowledged
/// bucket: records stay in memory, backpressure & `failed_seal_count()` stay charged, clean drain
/// is blocked while failing, and the next flush cycle recovers automatically WITHOUT restart.
#[tokio::test]
async fn astra_p1_13_one_shot_seal_failure_preserves_bucket_and_recovers_without_restart() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemoryObjectStore::new());
    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let ts = now_ms();

    let mut cfg = MultiVmFlusherConfig::new("ingest-p1-13", dir.path());
    cfg.uri_base = "mem://p1-13".to_string();
    cfg.format = SegmentFormat::Parquet;
    cfg.wal_enabled = true;

    let flusher = Arc::new(MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap());
    let batch: Vec<OcsfRecord> = (0..5u64)
        .map(|i| make_record(ts + (i as i64) * 10, 3002, &format!("seal{i}@example.com"), i + 1))
        .collect();
    flusher.ingest_batch(batch).unwrap();
    assert_eq!(flusher.buffered_row_count(), 5);
    let initial_bytes = flusher.buffered_bytes_est();
    assert!(initial_bytes > 0);

    // Trigger a REAL Parquet scratch I/O failure by placing a regular file where `.parquet_scratch`
    // directory must be created.
    let blocker = dir.path().join(".parquet_scratch");
    fs::write(&blocker, b"block-dir-creation").unwrap();

    let flush_err = flusher
        .flush_ready(true)
        .await
        .expect_err("Parquet seal must fail while .parquet_scratch is blocked by a file");
    assert!(
        !flush_err.to_string().is_empty(),
        "expected seal error detail"
    );

    // Bucket MUST still be owned in memory, charged against backpressure, and marked failed-seal!
    assert_eq!(
        flusher.buffered_row_count(),
        5,
        "failed seal MUST NOT drop acknowledged rows from live flusher"
    );
    assert_eq!(
        flusher.buffered_bytes_est(),
        initial_bytes,
        "failed seal MUST preserve buffered_bytes_est backpressure accounting"
    );
    assert_eq!(
        flusher.failed_seal_count(),
        1,
        "failed seal MUST surface on failed_seal_count() for /readyz & dirty-stop"
    );
    assert_eq!(catalog.active_segment_count(), 0);

    // Verify shutdown drain CANNOT report clean completion while the seal failure persists!
    {
        let (_sink, drain_handle) =
            MultiVmIngestHandle::start_fallible(Arc::clone(&flusher), Duration::from_secs(60));
        let drain_err = drain_handle
            .shutdown_with_deadline(Duration::from_secs(1))
            .await
            .expect_err("shutdown drain MUST NOT report clean completion with unsealed work");
        assert!(
            drain_err.to_string().contains("failed seal")
                || drain_err.to_string().contains("buffered row"),
            "unexpected drain error: {drain_err}"
        );
    }
    assert_eq!(
        flusher.buffered_row_count(),
        5,
        "timed-out drain must keep unsealed rows intact"
    );

    // Heal the one-shot scratch failure WITHOUT restarting the flusher!
    fs::remove_file(&blocker).unwrap();

    let ok_rep = flusher.flush_ready(true).await.unwrap();
    assert_eq!(ok_rep.segments_flushed, 1);
    assert_eq!(ok_rep.rows_flushed, 5);
    assert_eq!(flusher.buffered_row_count(), 0);
    assert_eq!(flusher.buffered_bytes_est(), 0);
    assert_eq!(flusher.failed_seal_count(), 0);
    assert_eq!(catalog.active_segment_count(), 1);
}

/// P1-25: A truncated/corrupted `.retry` spill with a valid `.retry.meta.json` sidecar MUST be
/// verified against expected byte size and SHA-256 BEFORE uploading/reminting; on mismatch it
/// MUST be quarantined (not overwritten, not uploaded, not registered, not unlinked) and leave
/// recovery visibly unhealthy.
#[tokio::test]
async fn astra_p1_25_truncated_retry_spill_quarantined_without_registering_or_cleanup() {
    let base_ts = now_ms();
    let backing = Arc::new(InMemoryObjectStore::new());
    let flaky = Arc::new(FlakyObjectStore {
        inner: backing.clone(),
        fail_puts: AtomicBool::new(true),
    });
    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let spill_dir = tempfile::tempdir().unwrap();

    let mut cfg = MultiVmFlusherConfig::new("ingest-p1-25", spill_dir.path())
        .with_max_retry_queue_bytes(64);
    cfg.uri_base = "mem://p1-25".to_string();
    cfg.wal_enabled = false;
    cfg.max_upload_retries = 1;
    cfg.retry_backoff_ms = 0;

    // 1. Spill a valid sealed segment to `retry_spill/*.retry` + `.retry.meta.json`.
    {
        let flusher =
            MultiVmIngestFlusher::open(cfg.clone(), flaky.clone(), catalog.clone()).unwrap();
        let batch: Vec<OcsfRecord> = (0..10u64)
            .map(|i| make_record(base_ts + (i as i64) * 50, 3002, "spill@example.com", i + 1))
            .collect();
        let rep = flusher.ingest_and_flush(batch).await.unwrap();
        assert_eq!(rep.segments_flushed, 0);
        assert_eq!(flusher.spilled_retry_count(), 1);
    }

    let retry_subdir = spill_dir.path().join(WAL_DIR_NAME).join("retry_spill");
    let retry_files: Vec<_> = fs::read_dir(&retry_subdir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("retry"))
        .collect();
    assert_eq!(retry_files.len(), 1);
    let retry_path = &retry_files[0];
    let mut meta_os = retry_path.as_os_str().to_os_string();
    meta_os.push(".meta.json");
    let meta_path = std::path::PathBuf::from(meta_os);
    let orig_meta_val: serde_json::Value =
        serde_json::from_slice(&fs::read(&meta_path).unwrap()).unwrap();
    let expected_bytes = orig_meta_val["record"]["bytes"].as_u64().unwrap();
    let expected_sha = orig_meta_val["record"]["sha256"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Truncate the `.retry` file to a nonempty prefix (keeping the valid sidecar intact!).
    let orig_bytes = fs::read(retry_path).unwrap();
    assert!(orig_bytes.len() > 64);
    fs::write(retry_path, &orig_bytes[..orig_bytes.len() / 2]).unwrap();

    // 3. Heal object store and restart recovery.
    flaky.fail_puts.store(false, Ordering::SeqCst);
    let recovered = MultiVmIngestFlusher::open(cfg, flaky.clone(), catalog.clone()).unwrap();
    let rec_rep = recovered.recover_from_wal().await.unwrap();

    assert_eq!(
        catalog.active_segment_count(),
        0,
        "truncated spill MUST NOT register a catalog row"
    );
    assert!(
        backing.list_prefix("").unwrap().is_empty(),
        "truncated spill MUST NOT upload damaged bytes to object store"
    );
    assert_eq!(rec_rep.retry_spills_replayed, 0);
    assert_eq!(rec_rep.retry_spills_quarantined, 1);
    assert!(!rec_rep.is_recovery_healthy());
    assert!(recovered.recovery_unhealthy_reason().is_some());

    // 4. Both damaged `.retry` AND original `.retry.meta.json` are quarantined (NOT unlinked!),
    //    and sidecar expected metadata was NOT overwritten!
    let qdir = retry_subdir.join(WAL_QUARANTINE_DIR_NAME);
    let q_retry: Vec<_> = fs::read_dir(&qdir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("retry"))
        .collect();
    assert_eq!(q_retry.len(), 1, "damaged spill must be preserved in retry_spill/quarantine/");
    let mut q_meta_os = q_retry[0].as_os_str().to_os_string();
    q_meta_os.push(".meta.json");
    let q_meta_path = std::path::PathBuf::from(q_meta_os);
    assert!(q_meta_path.exists(), "sidecar must be preserved alongside quarantined spill");
    let preserved_meta: serde_json::Value =
        serde_json::from_slice(&fs::read(&q_meta_path).unwrap()).unwrap();
    assert_eq!(preserved_meta["record"]["bytes"].as_u64(), Some(expected_bytes));
    assert_eq!(
        preserved_meta["record"]["sha256"].as_str(),
        Some(expected_sha.as_str())
    );
}

/// P1-27: A starting multi-VM ingest pod MUST reject direct per-ordinal HTTP writes (503) and
/// block/drop syslog writes while its startup admission gate is closed before initial control-plane
/// hydration installs a persisted PG ingestion pause, while keeping `/livez`, `/readyz`, and
/// internal coordination endpoints responsive.
#[tokio::test]
async fn astra_p1_27_startup_gate_blocks_direct_http_and_syslog_writes_before_pg_pause_sync() {
    let pause_gate = Arc::new(IngestPauseGate::new_awaiting_startup_hydration());
    let hydrated = Arc::new(AtomicBool::new(false));
    let http_accepted = Arc::new(AtomicUsize::new(0));
    let http_sink_cnt = Arc::clone(&http_accepted);
    let http_sink: nano_spool::ingest::IngestSink = Arc::new(move |batch| {
        http_sink_cnt.fetch_add(batch.len(), Ordering::SeqCst);
    });

    let srv = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        Some(http_sink),
        IngestServerConfig {
            pause_gate: Some(Arc::clone(&pause_gate)),
            control_plane_hydrated: Some(Arc::clone(&hydrated)),
            internal_control_token: Some("p1-27-secret".to_string()),
            ..IngestServerConfig::for_unauthenticated_tests()
        },
    )
    .await
    .unwrap();
    let base = srv.base_url();
    let client = reqwest::Client::new();

    // Start UDP + TCP syslog listeners sharing the SAME unhydrated startup gate!
    let syslog_accepted = Arc::new(Mutex::new(Vec::<OcsfRecord>::new()));
    let syslog_sink_buf = Arc::clone(&syslog_accepted);
    let syslog_sink: nano_spool::ingest::IngestSink = Arc::new(move |batch| {
        syslog_sink_buf.lock().unwrap().extend(batch);
    });
    let syslog_handle = start_syslog_listeners(
        Arc::new(ParserRegistry::new()),
        SyslogListenerConfig {
            udp_addr: Some("127.0.0.1:0".parse().unwrap()),
            tcp_addr: Some("127.0.0.1:0".parse().unwrap()),
            pause_gate: Arc::clone(&pause_gate),
            startup_hydrated: Some(Arc::clone(&hydrated)),
            sink: Some(syslog_sink),
            ..SyslogListenerConfig::default()
        },
    )
    .await
    .unwrap();

    // 1. While startup gate is closed (before PG control-plane snapshot is installed):
    //    - /livez=200, /readyz=503, /internal/ingest/status=200
    //    - Direct HTTP writes (/ingest, /services/collector/event, /otlp/v1/logs) -> 503 Retry-After!
    assert_eq!(
        client.get(format!("{base}/livez")).send().await.unwrap().status(),
        reqwest::StatusCode::OK
    );
    let rz = client.get(format!("{base}/readyz")).send().await.unwrap();
    assert_eq!(rz.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    let rz_json: ReadyzResponse = rz.json().await.unwrap();
    assert!(!rz_json.control_plane_hydrated);
    assert!(!rz_json.ingestion_paused);

    let internal_status = client
        .get(format!("{base}/internal/ingest/status"))
        .header("X-Nano-Internal-Token", "p1-27-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(
        internal_status.status(),
        reqwest::StatusCode::OK,
        "internal coordination endpoints must remain responsive while startup gate is closed"
    );

    for (path, body) in [
        ("/ingest", r#"{"message":"direct-ordinal-write-1"}"#),
        ("/services/collector/event", r#"{"event":"hec-before-sync"}"#),
        ("/otlp/v1/logs", r#"{"resourceLogs":[]}"#),
    ] {
        let resp = client
            .post(format!("{base}{path}"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "direct {path} write must fail closed with 503 before startup hydration"
        );
        assert!(
            resp.headers().contains_key("retry-after"),
            "direct {path} 503 must include Retry-After"
        );
    }
    assert_eq!(http_accepted.load(Ordering::SeqCst), 0);

    // Syslog UDP write before hydration MUST be dropped (0 accepted, dropped_paused > 0).
    let udp_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp_sock
        .send_to(
            b"<13>Dec 11 12:00:00 host app: udp-before-hydration",
            syslog_handle.udp_addr.unwrap(),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(syslog_accepted.lock().unwrap().len(), 0);
    assert!(
        syslog_handle.metrics().dropped_paused >= 1,
        "UDP syslog before startup hydration must be counted as dropped_paused"
    );

    // Syslog TCP write before hydration MUST be held (0 accepted).
    let mut tcp_stream = tokio::net::TcpStream::connect(syslog_handle.tcp_addr.unwrap())
        .await
        .unwrap();
    tcp_stream
        .write_all(b"<13>Dec 11 12:00:00 host app: tcp-before-hydration\n")
        .await
        .unwrap();
    tcp_stream.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        syslog_accepted.lock().unwrap().len(),
        0,
        "TCP syslog before startup hydration must not reach sink"
    );

    // 2. Simulate PG snapshot installing `ingestion_paused = true` BEFORE opening startup gate:
    //    ZERO window where writes can slip through!
    pause_gate.set_paused(true, Some("persisted_pg_pause".to_string()));
    pause_gate.mark_startup_hydrated();
    hydrated.store(true, Ordering::Release);

    let paused_resp = client
        .post(format!("{base}/ingest"))
        .header("content-type", "application/json")
        .body(r#"{"message":"after-paused-hydration"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(paused_resp.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    let paused_json: serde_json::Value = paused_resp.json().await.unwrap();
    assert_eq!(paused_json["reason"], "persisted_pg_pause");
    assert_eq!(http_accepted.load(Ordering::SeqCst), 0);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        syslog_accepted.lock().unwrap().len(),
        0,
        "TCP syslog must stay held after hydration installs persisted PG pause"
    );

    // 3. Unpause -> BOTH HTTP ingest and the held TCP syslog write succeed cleanly!
    pause_gate.set_paused(false, None);
    let ok_resp = client
        .post(format!("{base}/ingest"))
        .header("content-type", "application/json")
        .body(r#"{"message":"after-unpause"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), reqwest::StatusCode::OK);
    assert_eq!(http_accepted.load(Ordering::SeqCst), 1);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while syslog_accepted.lock().unwrap().is_empty() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        syslog_accepted.lock().unwrap().len(),
        1,
        "held TCP syslog frame should flush cleanly once unpaused"
    );

    drop(tcp_stream);
    syslog_handle.shutdown().await;
    srv.shutdown().await;
}

/// P2-04: A failed final PG Tier-0 signal flush during shutdown MUST return a structured
/// `FinalSignalFlushOutcome` with `flushed_all == false`, `pending_count > 0`, and
/// `oldest_pending_ms.is_some()`, causing shutdown to record `stopped_dirty` even when WAL/retry
/// storage drained cleanly (`dirty_pending_retries == 0`).
#[tokio::test]
async fn astra_p2_04_failed_final_signal_flush_records_stopped_dirty() {
    // Bind & immediately drop an ephemeral TCP port so lazy PG connect fails deterministically.
    let dead_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let pg_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy(&format!("postgres://postgres:postgres@127.0.0.1:{dead_port}/nanosiem"))
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemoryObjectStore::new());
    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let mut fcfg = MultiVmFlusherConfig::new("ingest-p2-04", dir.path());
    fcfg.uri_base = "mem://p2-04".to_string();
    fcfg.wal_enabled = false;
    let flusher = Arc::new(MultiVmIngestFlusher::open(fcfg, store, catalog).unwrap());

    let ts = now_ms();
    let rec = make_record(ts, 3002, "sig@example.com", 99);
    let tier0_ring = Arc::new(Tier0SignalRingBuffer::with_capacity(64));
    tier0_ring.push_matches(
        "default",
        std::slice::from_ref(&rec),
        &[Tier0Match {
            record_index: 0,
            event_id: rec.id,
            event_time_ms: ts,
            ingest_time_ms: ts,
            class_uid: 3002,
            rule_id: 7,
            rule_uid: "rule-p2-04".to_string(),
            rule_name: "P2-04 Test Rule".to_string(),
            severity: "high".to_string(),
            computed_fields: None,
        }],
    );

    let mut syncer = IngestControlPlaneSyncer::new(IngestControlPlaneSyncConfig {
        node_id: "ingest-p2-04".to_string(),
        base_url: "http://ingest-p2-04:18080".to_string(),
        boot_id: "boot-p2-04".to_string(),
        pg_pool,
        registry: Arc::new(ParserRegistry::new()),
        dynamic_tokens: Arc::new(DynamicIngestTokenStore::new()),
        pause_gate: Arc::new(IngestPauseGate::new()),
        tier0_engine: Arc::new(Tier0DetectionEngine::new()),
        tier0_ring: Arc::clone(&tier0_ring),
        tier0_breaker: Arc::new(Tier0RuleFloodBreaker::from_env()),
        forge: Arc::new(ForgeAutoSynthesizer::from_env()),
        forge_control: Arc::new(ForgeControlLedger::in_memory()),
        pipeline_control: Arc::new(PipelineControlStore::new()),
        vector_native_live: None,
        otel_store: None,
        deployed_retention_days: 0,
        flusher,
        control_plane_hydrated: Arc::new(AtomicBool::new(true)),
        draining: Arc::new(AtomicBool::new(true)),
        auto_parsers_dir: None,
    });

    // Final signal drain hits unreachable PG -> structured failure outcome!
    let outcome = syncer
        .drain_final_tier0_signals(Duration::from_millis(600))
        .await;
    assert!(
        !outcome.flushed_all,
        "failed PG signal flush must report flushed_all=false"
    );
    assert_eq!(outcome.last_durable_seq, 0);
    assert_eq!(outcome.pending_count, 1);
    assert_eq!(outcome.oldest_pending_ms, Some(ts));
    assert!(outcome.error.is_some());

    // Even with ZERO storage pending retries, node stop state MUST be `stopped_dirty`!
    let (state_failed_sig, dirty_cnt) = resolve_final_node_stop_state(0, &outcome);
    assert_eq!(state_failed_sig, "stopped_dirty");
    assert_eq!(dirty_cnt, 1);

    // Clean signal drain + 0 storage retries -> clean `stopped`.
    let clean_outcome = FinalSignalFlushOutcome::clean(1);
    assert_eq!(resolve_final_node_stop_state(0, &clean_outcome), ("stopped", 0));
    // Clean signal drain + 2 storage retries -> `stopped_dirty` (2).
    assert_eq!(
        resolve_final_node_stop_state(2, &clean_outcome),
        ("stopped_dirty", 2)
    );
}

// =============================================================================
// Round-2 Track 2B Regression Tests (GPT-6.3-Astra Re-Audit Closure)
// =============================================================================

/// Helper: collect sorted `(email, count)` multiset across all active catalog segments.
fn collect_sorted_catalog_emails(
    store: &dyn ObjectStore,
    segments: &[nano_spool::storage::catalog::CatalogSegmentRecord],
) -> Vec<String> {
    let mut emails = collect_all_catalog_emails(store, segments);
    emails.sort();
    emails
}

/// P0-01 (R2):
/// - Part A: A crash AFTER recovery upload+catalog-register and BEFORE post-check leaves
///   `<local_dir>/.recovery_inflight.json` on disk; on the next boot, recovery reconciles every
///   journaled in-flight object against ALL historical GDPR rules (including >30d completed rules),
///   scrubs/rewrites the leaked object, and clears the journal.
/// - Part B: When GDPR generation advances AFTER object PUT and BEFORE catalog registration,
///   recovery aborts registration, deletes the unregistered stale object, re-scrubs against the
///   new generation, and registers ONLY clean rows.
#[tokio::test]
async fn astra_r2_p0_01_inflight_journal_recovers_after_crash_between_register_and_postcheck() {
    use nano_spool::storage::catalog::{CatalogSegmentRecord, CatalogTier};
    use nano_spool::storage::live_store::write_segment_atomic_with_sidecar;
    use nano_spool::storage::multivm::RECOVERY_INFLIGHT_JOURNAL_FILE;
    use nano_spool::storage::WriterConfig;

    let now = now_ms();
    let fifty_days_ago_ms = now - 50 * 86_400_000;
    let forty_five_days_ago_ms = now - 45 * 86_400_000;
    let leaked_email = "crash-inflight-erased@example.com";
    let keep_email = "crash-inflight-keep@example.com";

    // --- Part A: Crash after catalog commit, before post-publish GDPR recheck ---
    {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(InMemoryObjectStore::new());
        let catalog = Arc::new(InMemorySegmentCatalog::new());

        let leaked_seg_path = dir.path().join("leaked_inflight.seg");
        let seg_id = "seg_r2_p0_01_leaked_inflight";
        let object_key =
            format!("segments/tenant=default/class=3002/day=2026-10-20/node=ingest-r2-p0-01/{seg_id}.seg");
        let wcfg = WriterConfig {
            segment_id: seg_id.to_string(),
            tenant_id: "default".to_string(),
            logical_path: Some(object_key.clone()),
            ..WriterConfig::default()
        };
        let (meta, _) = write_segment_atomic_with_sidecar(
            &leaked_seg_path,
            vec![
                make_record(fifty_days_ago_ms, 3002, leaked_email, 101),
                make_record(fifty_days_ago_ms + 1, 3002, keep_email, 102),
            ],
            wcfg,
        )
        .unwrap();
        let bytes = fs::read(&leaked_seg_path).unwrap();
        store.put(&object_key, &bytes).unwrap();
        let _ = fs::remove_file(&leaked_seg_path);

        let record = CatalogSegmentRecord {
            segment_id: seg_id.to_string(),
            node_id: "ingest-r2-p0-01".to_string(),
            object_key: object_key.clone(),
            object_uri: format!("mem://r2-p0-01/{object_key}"),
            format: SegmentFormat::Seg,
            sha256: nano_spool::storage::hex_encode(&nano_spool::storage::sha256(&bytes)),
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: meta.min_event_time_ms,
            max_event_time_ms: meta.max_event_time_ms,
            row_count: 2,
            bytes: bytes.len() as u64,
            raw_wire_bytes: meta.raw_wire_bytes,
            source_type_ids: meta.source_type_ids,
            source_type_names: meta.source_type_names,
            source_type_counts: std::collections::BTreeMap::new(),
            tenant_ids: vec!["default".to_string()],
            tier: CatalogTier::Hot,
            compaction_level: 0,
            created_at_ms: now,
            tombstoned_at_ms: None,
            flush_id: None,
        };
        catalog.register_segment(record.clone()).await.unwrap();

        // Simulate crash right AFTER `register_segment` and BEFORE post-publish GDPR check
        // by leaving `.recovery_inflight.json` on disk.
        let journal = json!({
            "entries": [{
                "segment_id": seg_id,
                "object_key": object_key,
                "tenant_id": "default",
                "record": record,
                "gdpr_job_count": 0,
                "gdpr_max_created_at_us": 0,
                "gdpr_max_updated_at_us": 0,
                "recorded_at_ms": now
            }]
        });
        fs::write(
            dir.path().join(RECOVERY_INFLIGHT_JOURNAL_FILE),
            serde_json::to_vec_pretty(&journal).unwrap(),
        )
        .unwrap();

        struct Static45dFence {
            rule: GdprErasureRule,
        }
        #[async_trait::async_trait]
        impl BootGdprRuleFence for Static45dFence {
            async fn current_generation(&self) -> Result<BootGdprGeneration> {
                Ok(BootGdprGeneration {
                    job_count: 1,
                    max_created_at_us: self.rule.created_at_ms * 1000,
                    max_updated_at_us: self.rule.created_at_ms * 1000,
                })
            }
            async fn load_rules(&self) -> Result<(BootGdprGeneration, Vec<GdprErasureRule>)> {
                Ok((self.current_generation().await?, vec![self.rule.clone()]))
            }
        }

        let fence = Static45dFence {
            rule: hash_rule("done-45d-inflight", "default", leaked_email, forty_five_days_ago_ms),
        };
        let mut cfg = MultiVmFlusherConfig::new("ingest-r2-p0-01", dir.path());
        cfg.uri_base = "mem://r2-p0-01".to_string();
        cfg.wal_enabled = true;
        let flusher = MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap();

        let rep = flusher
            .recover_from_wal_with_gdpr_fence_and_progress(&[], Some(&fence), None)
            .await
            .unwrap();
        assert!(rep.is_recovery_healthy());

        // Journal MUST be cleared once reconciled!
        assert!(
            !dir.path().join(RECOVERY_INFLIGHT_JOURNAL_FILE).exists(),
            "in-flight recovery journal must be removed after GDPR reconciliation"
        );
        // Active catalog segments MUST NOT contain the erased email, while keeping survivor!
        let active = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        let emails = collect_sorted_catalog_emails(store.as_ref(), &active);
        assert_eq!(
            emails,
            vec![keep_email.to_string()],
            "boot reconciliation must scrub crash-orphaned in-flight segment: {emails:?}"
        );
    }

    // --- Part B: GDPR rule arrives AFTER PUT and BEFORE catalog registration ---
    {
        let dir = tempfile::tempdir().unwrap();
        let late_email = "mid-put-erased@example.com";
        let survivor_email = "mid-put-survivor@example.com";
        let put_seen = Arc::new(AtomicBool::new(false));
        let put_keys: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        struct PutTriggerStore {
            inner: Arc<InMemoryObjectStore>,
            put_seen: Arc<AtomicBool>,
            put_keys: Arc<Mutex<Vec<String>>>,
        }
        impl ObjectStore for PutTriggerStore {
            fn put(&self, key: &str, data: &[u8]) -> std::result::Result<ObjectMeta, StorageError> {
                let meta = self.inner.put(key, data)?;
                self.put_keys.lock().unwrap().push(key.to_string());
                // Signal that the FIRST object PUT succeeded -> fence advances BEFORE register!
                self.put_seen.store(true, Ordering::SeqCst);
                Ok(meta)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> std::result::Result<ObjectMeta, StorageError> {
                self.inner.put_if_match(key, data, expected_etag)
            }
            fn get_all(&self, key: &str) -> std::result::Result<Vec<u8>, StorageError> {
                self.inner.get_all(key)
            }
            fn get_range(
                &self,
                key: &str,
                offset: u64,
                length: usize,
            ) -> std::result::Result<Vec<u8>, StorageError> {
                self.inner.get_range(key, offset, length)
            }
            fn head(&self, key: &str) -> std::result::Result<ObjectMeta, StorageError> {
                self.inner.head(key)
            }
            fn delete(&self, key: &str) -> std::result::Result<(), StorageError> {
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> std::result::Result<Vec<ObjectMeta>, StorageError> {
                self.inner.list_prefix(prefix)
            }
        }

        struct PutTriggeredGdprFence {
            put_seen: Arc<AtomicBool>,
            late_rule: GdprErasureRule,
        }
        #[async_trait::async_trait]
        impl BootGdprRuleFence for PutTriggeredGdprFence {
            async fn current_generation(&self) -> Result<BootGdprGeneration> {
                if self.put_seen.load(Ordering::SeqCst) {
                    Ok(BootGdprGeneration {
                        job_count: 1,
                        max_created_at_us: self.late_rule.created_at_ms * 1000,
                        max_updated_at_us: self.late_rule.created_at_ms * 1000,
                    })
                } else {
                    Ok(BootGdprGeneration::default())
                }
            }
            async fn load_rules(&self) -> Result<(BootGdprGeneration, Vec<GdprErasureRule>)> {
                if self.put_seen.load(Ordering::SeqCst) {
                    Ok((self.current_generation().await?, vec![self.late_rule.clone()]))
                } else {
                    Ok((BootGdprGeneration::default(), Vec::new()))
                }
            }
        }

        {
            let wal = WalWriter::open(dir.path())
                .unwrap()
                .with_group_commit(Duration::ZERO, 1);
            wal.append_batch(&[
                make_record(now, 3002, late_email, 201),
                make_record(now + 1, 3002, survivor_email, 202),
            ])
            .unwrap();
        }

        let inner = Arc::new(InMemoryObjectStore::new());
        let store: Arc<dyn ObjectStore> = Arc::new(PutTriggerStore {
            inner: Arc::clone(&inner),
            put_seen: Arc::clone(&put_seen),
            put_keys: Arc::clone(&put_keys),
        });
        let catalog = Arc::new(InMemorySegmentCatalog::new());
        let fence = PutTriggeredGdprFence {
            put_seen: Arc::clone(&put_seen),
            late_rule: hash_rule("late-between-put-and-reg", "default", late_email, now + 100),
        };

        let mut cfg = MultiVmFlusherConfig::new("ingest-r2-p0-01-b", dir.path());
        cfg.uri_base = "mem://r2-p0-01-b".to_string();
        cfg.wal_enabled = true;
        let flusher = MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap();

        let rep = flusher
            .recover_from_wal_with_gdpr_fence_and_progress(&[], Some(&fence), None)
            .await
            .unwrap();
        assert!(rep.is_recovery_healthy());

        let active = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        let emails = collect_sorted_catalog_emails(inner.as_ref(), &active);
        assert_eq!(
            emails,
            vec![survivor_email.to_string()],
            "late GDPR generation advancing between PUT and register must abort & rescrub: {emails:?}"
        );
        // The aborted first object MUST have been deleted from object store (zero orphaned PII!).
        let first_key = put_keys.lock().unwrap()[0].clone();
        assert!(
            inner.head(&first_key).is_err(),
            "aborted pre-register object {first_key} must be deleted from object storage"
        );
        assert!(!dir.path().join(RECOVERY_INFLIGHT_JOURNAL_FILE).exists());
    }
}

/// P0-03 (R2): A legacy `.retry` spill lacking exact `wal_refs` (only `wal_seqs`) MUST NOT be
/// blindly discarded when the WAL file was cleanly truncated at a frame boundary (no torn-tail
/// flag!) omitting the spilled frame. All rows must be published once with zero loss and zero
/// duplicates across repeated boots.
#[tokio::test]
async fn astra_r2_p0_03_legacy_spill_not_discarded_on_clean_frame_boundary_wal_truncation() {
    use nano_spool::storage::catalog::{CatalogSegmentRecord, CatalogTier};
    use nano_spool::storage::live_store::write_segment_atomic_with_sidecar;
    use nano_spool::storage::WriterConfig;

    let base_ts = now_ms();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemoryObjectStore::new());
    let catalog = Arc::new(InMemorySegmentCatalog::new());

    let rec_a1 = make_record(base_ts, 3002, "frame1-a@example.com", 11);
    let rec_a2 = make_record(base_ts + 1, 3002, "frame1-b@example.com", 12);
    let rec_b1 = make_record(base_ts + 2, 3002, "frame2-spilled-a@example.com", 13);
    let rec_b2 = make_record(base_ts + 3, 3002, "frame2-spilled-b@example.com", 14);

    let (wal_seq, wal_path, frame2_offset) = {
        let wal = WalWriter::open(dir.path())
            .unwrap()
            .with_group_commit(Duration::ZERO, 1);
        let t1 = wal.append_batch_with_token(&[rec_a1.clone(), rec_a2.clone()]).unwrap();
        let t2 = wal.append_batch_with_token(&[rec_b1.clone(), rec_b2.clone()]).unwrap();
        assert_eq!(t1.file_seq, t2.file_seq);
        assert!(t2.frame_offset > 0);
        (t2.file_seq, wal.current_wal_path(), t2.frame_offset)
    };

    // Write a legacy `.retry` spill + `.retry.meta.json` covering frame 2 with `wal_seqs=[wal_seq]`
    // and EMPTY `wal_refs=[]`!
    let spill_dir = dir.path().join(WAL_DIR_NAME).join("retry_spill");
    fs::create_dir_all(&spill_dir).unwrap();
    let spill_path = spill_dir.join("000001_seg_legacy_boundary.retry");
    let seg_id = "seg_legacy_boundary_f2";
    let object_key =
        format!("segments/tenant=default/class=3002/day=2026-12-11/node=ingest-p003-leg/{seg_id}.seg");
    let (meta, _) = write_segment_atomic_with_sidecar(
        &spill_path,
        vec![rec_b1.clone(), rec_b2.clone()],
        WriterConfig {
            segment_id: seg_id.to_string(),
            tenant_id: "default".to_string(),
            logical_path: Some(object_key.clone()),
            ..WriterConfig::default()
        },
    )
    .unwrap();
    let spill_bytes = fs::read(&spill_path).unwrap();
    let spill_record = CatalogSegmentRecord {
        segment_id: seg_id.to_string(),
        node_id: "ingest-p003-leg".to_string(),
        object_key: object_key.clone(),
        object_uri: format!("mem://p003-leg/{object_key}"),
        format: SegmentFormat::Seg,
        sha256: nano_spool::storage::hex_encode(&nano_spool::storage::sha256(&spill_bytes)),
        class_uid: 3002,
        ocsf_version: OcsfVersion::V1_10,
        min_event_time_ms: meta.min_event_time_ms,
        max_event_time_ms: meta.max_event_time_ms,
        row_count: 2,
        bytes: spill_bytes.len() as u64,
        raw_wire_bytes: meta.raw_wire_bytes,
        source_type_ids: meta.source_type_ids,
        source_type_names: meta.source_type_names,
        source_type_counts: std::collections::BTreeMap::new(),
        tenant_ids: vec!["default".to_string()],
        tier: CatalogTier::Hot,
        compaction_level: 0,
        created_at_ms: base_ts,
        tombstoned_at_ms: None,
        flush_id: None,
    };
    let meta_json = json!({
        "record": spill_record,
        "utc_day": base_ts.div_euclid(86_400_000),
        "wal_seqs": [wal_seq],
        "wal_refs": [],
        "had_wal": true,
        "uploaded_awaiting_registration": false
    });
    fs::write(
        spill_dir.join("000001_seg_legacy_boundary.retry.meta.json"),
        serde_json::to_vec_pretty(&meta_json).unwrap(),
    )
    .unwrap();

    // Cleanly truncate the WAL file right at `frame2_offset` (EXACT frame 1/2 boundary ->
    // `wal_stream` reports NO torn-tail and NO corruption, yet frame 2 is GONE from WAL!).
    let wal_file = fs::OpenOptions::new().write(true).open(&wal_path).unwrap();
    wal_file.set_len(frame2_offset).unwrap();
    wal_file.sync_all().unwrap();

    let mut cfg = MultiVmFlusherConfig::new("ingest-p003-leg", dir.path());
    cfg.uri_base = "mem://p003-leg".to_string();
    cfg.wal_enabled = true;

    // Boot 1: MUST recover BOTH frame 1 (from WAL) AND frame 2 (from legacy spill)!
    let flusher1 = MultiVmIngestFlusher::open(cfg.clone(), store.clone(), catalog.clone()).unwrap();
    let rep1 = flusher1.recover_from_wal().await.unwrap();
    assert!(rep1.is_recovery_healthy());
    assert_eq!(rep1.rows_flushed, 4);

    let active1 = catalog
        .list_active_segments(&CatalogFilter::default())
        .await
        .unwrap();
    let mut expected = vec![
        "frame1-a@example.com".to_string(),
        "frame1-b@example.com".to_string(),
        "frame2-spilled-a@example.com".to_string(),
        "frame2-spilled-b@example.com".to_string(),
    ];
    expected.sort();
    assert_eq!(
        collect_sorted_catalog_emails(store.as_ref(), &active1),
        expected,
        "clean frame-boundary WAL truncation must NOT discard legacy spill rows"
    );

    // Boot 2: idempotent, ZERO duplicates!
    let flusher2 = MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap();
    let rep2 = flusher2.recover_from_wal().await.unwrap();
    assert_eq!(rep2.rows_flushed, 0);
    let active2 = catalog
        .list_active_segments(&CatalogFilter::default())
        .await
        .unwrap();
    assert_eq!(
        collect_sorted_catalog_emails(store.as_ref(), &active2),
        expected
    );
}

/// NEW-P1-01 (R2): When a WAL file holds frames A and B in the same bucket, a `.retry` spill
/// covers BOTH frames A+B (`wal_refs=[A, B]`), and ONLY frame B is corrupted in the WAL:
/// - Boot 1 MUST publish `{A, B}` EXACTLY ONCE (no double-publish of intact frame A from both WAL
///   salvage and the A+B spill!), unlink the spill before WAL quarantine, and mark recovery unhealthy.
/// - Boot 2 MUST remain idempotent (ZERO duplicates) AND keep reporting unhealthy while quarantine
///   is unresolved.
#[tokio::test]
async fn astra_r2_new_p1_01_damaged_b_and_intact_ab_spill_zero_duplicates_across_two_boots() {
    use nano_spool::storage::catalog::{CatalogSegmentRecord, CatalogTier};
    use nano_spool::storage::live_store::write_segment_atomic_with_sidecar;
    use nano_spool::storage::WriterConfig;

    let base_ts = now_ms();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemoryObjectStore::new());
    let catalog = Arc::new(InMemorySegmentCatalog::new());

    let rec_a = make_record(base_ts, 3002, "frame-a-intact@example.com", 21);
    let rec_b = make_record(base_ts + 10, 3002, "frame-b-corrupt-in-wal@example.com", 22);
    let rec_c = make_record(base_ts + 20, 3002, "frame-c-wal-only@example.com", 23);

    let (t_a, t_b, wal_path) = {
        let wal = WalWriter::open(dir.path())
            .unwrap()
            .with_group_commit(Duration::ZERO, 1);
        let ta = wal.append_batch_with_token(&[rec_a.clone()]).unwrap();
        let tb = wal.append_batch_with_token(&[rec_b.clone()]).unwrap();
        let tc = wal.append_batch_with_token(&[rec_c.clone()]).unwrap();
        assert_eq!(ta.file_seq, tb.file_seq);
        assert_eq!(tb.file_seq, tc.file_seq);
        (ta, tb, wal.current_wal_path())
    };

    // Write intact `.retry` spill covering BOTH A and B with exact `wal_refs=[t_a, t_b]`.
    let spill_dir = dir.path().join(WAL_DIR_NAME).join("retry_spill");
    fs::create_dir_all(&spill_dir).unwrap();
    let spill_path = spill_dir.join("000001_seg_ab_spill.retry");
    let seg_id = "seg_new_p1_01_ab";
    let object_key =
        format!("segments/tenant=default/class=3002/day=2026-12-11/node=ingest-np101/{seg_id}.seg");
    let (meta, _) = write_segment_atomic_with_sidecar(
        &spill_path,
        vec![rec_a.clone(), rec_b.clone()],
        WriterConfig {
            segment_id: seg_id.to_string(),
            tenant_id: "default".to_string(),
            logical_path: Some(object_key.clone()),
            ..WriterConfig::default()
        },
    )
    .unwrap();
    let spill_bytes = fs::read(&spill_path).unwrap();
    let spill_record = CatalogSegmentRecord {
        segment_id: seg_id.to_string(),
        node_id: "ingest-np101".to_string(),
        object_key: object_key.clone(),
        object_uri: format!("mem://np101/{object_key}"),
        format: SegmentFormat::Seg,
        sha256: nano_spool::storage::hex_encode(&nano_spool::storage::sha256(&spill_bytes)),
        class_uid: 3002,
        ocsf_version: OcsfVersion::V1_10,
        min_event_time_ms: meta.min_event_time_ms,
        max_event_time_ms: meta.max_event_time_ms,
        row_count: 2,
        bytes: spill_bytes.len() as u64,
        raw_wire_bytes: meta.raw_wire_bytes,
        source_type_ids: meta.source_type_ids,
        source_type_names: meta.source_type_names,
        source_type_counts: std::collections::BTreeMap::new(),
        tenant_ids: vec!["default".to_string()],
        tier: CatalogTier::Hot,
        compaction_level: 0,
        created_at_ms: base_ts,
        tombstoned_at_ms: None,
        flush_id: None,
    };
    let meta_json = json!({
        "record": spill_record,
        "utc_day": base_ts.div_euclid(86_400_000),
        "wal_seqs": [t_a.file_seq],
        "wal_refs": [
            [t_a.file_seq, t_a.frame_offset, t_a.frame_checksum],
            [t_b.file_seq, t_b.frame_offset, t_b.frame_checksum]
        ],
        "had_wal": true,
        "uploaded_awaiting_registration": false
    });
    fs::write(
        spill_dir.join("000001_seg_ab_spill.retry.meta.json"),
        serde_json::to_vec_pretty(&meta_json).unwrap(),
    )
    .unwrap();

    // Corrupt ONLY frame B inside the WAL (leaving frame A intact before it and frame C after it!).
    let mut wal_bytes = fs::read(&wal_path).unwrap();
    let corrupt_pos = (t_b.frame_offset as usize) + WAL_FRAME_HEADER_LEN + 2;
    wal_bytes[corrupt_pos] ^= 0xFF;
    fs::write(&wal_path, &wal_bytes).unwrap();

    let mut cfg = MultiVmFlusherConfig::new("ingest-np101", dir.path());
    cfg.uri_base = "mem://np101".to_string();
    cfg.wal_enabled = true;

    // Boot 1: A+B published from spill (A skipped during WAL salvage!), C salvaged from WAL -> exact {A, B, C}!
    let flusher1 = MultiVmIngestFlusher::open(cfg.clone(), store.clone(), catalog.clone()).unwrap();
    let rep1 = flusher1.recover_from_wal().await.unwrap();
    assert!(!rep1.is_recovery_healthy(), "corrupt WAL frame must surface unhealthy recovery");
    assert!(flusher1.recovery_unhealthy_reason().is_some());
    assert!(!spill_path.exists(), "published spill must be unlinked before WAL quarantine");

    let active1 = catalog
        .list_active_segments(&CatalogFilter::default())
        .await
        .unwrap();
    let mut expected = vec![
        "frame-a-intact@example.com".to_string(),
        "frame-b-corrupt-in-wal@example.com".to_string(),
        "frame-c-wal-only@example.com".to_string(),
    ];
    expected.sort();
    assert_eq!(
        collect_sorted_catalog_emails(store.as_ref(), &active1),
        expected,
        "frame A must NEVER be double-published from both WAL salvage and A+B spill!"
    );

    // Boot 2: zero duplicates AND unresolved WAL quarantine keeps reporting unhealthy!
    let flusher2 = MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap();
    assert!(
        flusher2.recovery_unhealthy_reason().is_some(),
        "second boot must report unhealthy while WAL quarantine has unresolved files"
    );
    let rep2 = flusher2.recover_from_wal().await.unwrap();
    assert_eq!(rep2.rows_flushed, 0);
    assert!(!rep2.is_recovery_healthy());
    let active2 = catalog
        .list_active_segments(&CatalogFilter::default())
        .await
        .unwrap();
    assert_eq!(
        collect_sorted_catalog_emails(store.as_ref(), &active2),
        expected
    );
}

/// P1-04 (R2):
/// - Part A: Retried uploads (`flush_ready` retrying failed uploads) MUST pass non-empty exact
///   `WalFrameReceipt`s into `register_segment_with_wal_receipts` (NOT `&[]`!).
/// - Part B: Chunked WAL recovery MUST persist exact per-chunk `WalFrameReceipt`s on every chunk
///   so a crash/failure on chunk 2 before WAL prune skips chunk 1 on reboot with zero duplicates.
#[tokio::test]
async fn astra_r2_p1_04_retry_upload_and_chunked_recovery_persist_wal_receipts() {
    use nano_spool::storage::catalog::{CatalogChanges, CatalogSegmentRecord, WalFrameReceipt};
    use std::collections::HashSet;

    struct CapturingCatalog {
        inner: InMemorySegmentCatalog,
        registered_receipts: Mutex<Vec<(String, Vec<WalFrameReceipt>)>>,
    }

    impl CapturingCatalog {
        fn new() -> Self {
            Self {
                inner: InMemorySegmentCatalog::new(),
                registered_receipts: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait::async_trait]
    impl SegmentCatalog for CapturingCatalog {
        async fn ensure_schema(&self) -> Result<()> {
            self.inner.ensure_schema().await
        }
        async fn register_segment(&self, record: CatalogSegmentRecord) -> Result<()> {
            self.inner.register_segment(record).await
        }
        async fn register_segment_with_wal_receipts(
            &self,
            record: CatalogSegmentRecord,
            wal_receipts: &[WalFrameReceipt],
        ) -> Result<()> {
            self.registered_receipts
                .lock()
                .unwrap()
                .push((record.segment_id.clone(), wal_receipts.to_vec()));
            self.inner
                .register_segment_with_wal_receipts(record, wal_receipts)
                .await
        }
        async fn list_wal_frame_receipts_for_node(
            &self,
            node_id: &str,
            wal_seqs: &[u64],
        ) -> Result<Vec<WalFrameReceipt>> {
            self.inner
                .list_wal_frame_receipts_for_node(node_id, wal_seqs)
                .await
        }
        async fn retire_wal_frame_receipts(&self, node_id: &str, wal_seqs: &[u64]) -> Result<usize> {
            self.inner.retire_wal_frame_receipts(node_id, wal_seqs).await
        }
        async fn list_active_segments(
            &self,
            filter: &CatalogFilter,
        ) -> Result<Vec<CatalogSegmentRecord>> {
            self.inner.list_active_segments(filter).await
        }
        async fn list_changes_since(&self, since_seq: u64) -> Result<CatalogChanges> {
            self.inner.list_changes_since(since_seq).await
        }
        async fn commit_compaction(
            &self,
            old_ids: &[String],
            new_seg: CatalogSegmentRecord,
            tombstoned_at_ms: i64,
        ) -> Result<usize> {
            self.inner
                .commit_compaction(old_ids, new_seg, tombstoned_at_ms)
                .await
        }
        async fn mark_expired_tombstones_at(
            &self,
            cutoff_ms: i64,
            tombstoned_at_ms: i64,
        ) -> Result<usize> {
            self.inner
                .mark_expired_tombstones_at(cutoff_ms, tombstoned_at_ms)
                .await
        }
        async fn list_reclaimable_tombstones(
            &self,
            tombstoned_before_ms: i64,
        ) -> Result<Vec<CatalogSegmentRecord>> {
            self.inner
                .list_reclaimable_tombstones(tombstoned_before_ms)
                .await
        }
        async fn delete_tombstones(&self, ids: &[String]) -> Result<usize> {
            self.inner.delete_tombstones(ids).await
        }
        async fn all_known_object_uris(&self) -> Result<HashSet<String>> {
            self.inner.all_known_object_uris().await
        }
        async fn all_known_object_keys(&self) -> Result<HashSet<String>> {
            self.inner.all_known_object_keys().await
        }
        async fn key_exists(&self, key_or_uri: &str) -> Result<bool> {
            self.inner.key_exists(key_or_uri).await
        }
        async fn try_advisory_lock_fenced(&self, holder_id: &str) -> Result<Option<u64>> {
            self.inner.try_advisory_lock_fenced(holder_id).await
        }
        async fn verify_fencing_epoch(&self, holder_id: &str, expected_epoch: u64) -> Result<bool> {
            self.inner
                .verify_fencing_epoch(holder_id, expected_epoch)
                .await
        }
        async fn commit_compaction_fenced(
            &self,
            holder_id: &str,
            fencing_epoch: u64,
            old_ids: &[String],
            new_seg: CatalogSegmentRecord,
            tombstoned_at_ms: i64,
        ) -> Result<usize> {
            self.inner
                .commit_compaction_fenced(holder_id, fencing_epoch, old_ids, new_seg, tombstoned_at_ms)
                .await
        }
        async fn mark_expired_tombstones_fenced(
            &self,
            holder_id: &str,
            fencing_epoch: u64,
            cutoff_ms: i64,
            tombstoned_at_ms: i64,
        ) -> Result<usize> {
            self.inner
                .mark_expired_tombstones_fenced(holder_id, fencing_epoch, cutoff_ms, tombstoned_at_ms)
                .await
        }
        async fn delete_tombstones_fenced(
            &self,
            holder_id: &str,
            fencing_epoch: u64,
            ids: &[String],
        ) -> Result<usize> {
            self.inner
                .delete_tombstones_fenced(holder_id, fencing_epoch, ids)
                .await
        }
        async fn release_advisory_lock(&self, holder_id: &str) -> Result<bool> {
            self.inner.release_advisory_lock(holder_id).await
        }
    }

    let base_ts = now_ms();

    // --- Part A: Retried upload passes non-empty exact WalFrameReceipts ---
    {
        let dir = tempfile::tempdir().unwrap();
        let inner_store = Arc::new(InMemoryObjectStore::new());
        let flaky = Arc::new(FlakyObjectStore {
            inner: Arc::clone(&inner_store),
            fail_puts: AtomicBool::new(true),
        });
        let catalog = Arc::new(CapturingCatalog::new());

        let mut cfg = MultiVmFlusherConfig::new("ingest-p104-retry", dir.path());
        cfg.uri_base = "mem://p104-retry".to_string();
        cfg.wal_enabled = true;
        cfg.max_upload_retries = 1;
        cfg.retry_backoff_ms = 0;

        let flusher = MultiVmIngestFlusher::open(cfg, flaky.clone(), catalog.clone()).unwrap();
        flusher
            .ingest_batch(vec![make_record(base_ts, 3002, "retry-rcpt@example.com", 31)])
            .unwrap();
        let rep1 = flusher.flush_ready(true).await.unwrap();
        assert_eq!(rep1.segments_flushed, 0);
        assert_eq!(flusher.pending_retry_count(), 1);

        // Heal object store and retry via `flush_ready`.
        flaky.fail_puts.store(false, Ordering::SeqCst);
        let rep2 = flusher.flush_ready(true).await.unwrap();
        assert_eq!(rep2.segments_flushed, 1);
        assert_eq!(flusher.pending_retry_count(), 0);

        let recorded = catalog.registered_receipts.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert!(
            !recorded[0].1.is_empty(),
            "retried upload MUST pass exact WalFrameReceipts into register_segment_with_wal_receipts, got empty!"
        );
        assert_eq!(recorded[0].1[0].node_id, "ingest-p104-retry");
        assert_eq!(recorded[0].1[0].class_uid, 3002);
    }

    // --- Part B: Chunked WAL recovery persists per-chunk receipts; crash on chunk 2 yields zero dups ---
    {
        struct FailSecondPutStore {
            inner: Arc<InMemoryObjectStore>,
            puts: AtomicUsize,
            fail_on_second: AtomicBool,
        }
        impl ObjectStore for FailSecondPutStore {
            fn put(&self, key: &str, data: &[u8]) -> std::result::Result<ObjectMeta, StorageError> {
                let n = self.puts.fetch_add(1, Ordering::SeqCst);
                if n == 1 && self.fail_on_second.load(Ordering::SeqCst) {
                    return Err(StorageError::ObjectStore {
                        backend: "fail-second",
                        detail: "simulated crash on recovery chunk 2".to_string(),
                    });
                }
                self.inner.put(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> std::result::Result<ObjectMeta, StorageError> {
                self.inner.put_if_match(key, data, expected_etag)
            }
            fn get_all(&self, key: &str) -> std::result::Result<Vec<u8>, StorageError> {
                self.inner.get_all(key)
            }
            fn get_range(
                &self,
                key: &str,
                offset: u64,
                length: usize,
            ) -> std::result::Result<Vec<u8>, StorageError> {
                self.inner.get_range(key, offset, length)
            }
            fn head(&self, key: &str) -> std::result::Result<ObjectMeta, StorageError> {
                self.inner.head(key)
            }
            fn delete(&self, key: &str) -> std::result::Result<(), StorageError> {
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> std::result::Result<Vec<ObjectMeta>, StorageError> {
                self.inner.list_prefix(prefix)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        {
            let wal = WalWriter::open(dir.path())
                .unwrap()
                .with_group_commit(Duration::ZERO, 1);
            wal.append_batch(&[
                make_record(base_ts, 3002, "chunk1-a@example.com", 41),
                make_record(base_ts + 1, 3002, "chunk1-b@example.com", 42),
            ])
            .unwrap();
            wal.append_batch(&[
                make_record(base_ts + 2, 3002, "chunk2-a@example.com", 43),
                make_record(base_ts + 3, 3002, "chunk2-b@example.com", 44),
            ])
            .unwrap();
        }

        let inner_store = Arc::new(InMemoryObjectStore::new());
        let flaky = Arc::new(FailSecondPutStore {
            inner: Arc::clone(&inner_store),
            puts: AtomicUsize::new(0),
            fail_on_second: AtomicBool::new(true),
        });
        let catalog = Arc::new(CapturingCatalog::new());

        let mut cfg = MultiVmFlusherConfig::new("ingest-p104-chunk", dir.path());
        cfg.uri_base = "mem://p104-chunk".to_string();
        cfg.wal_enabled = true;
        cfg.flush_rows = 2; // Force chunk 1 and chunk 2 to flush separately!
        cfg.max_upload_retries = 1;
        cfg.retry_backoff_ms = 0;

        // Boot 1: chunk 1 commits with durable catalog WAL receipt, chunk 2 fails before WAL prune!
        let flusher1 = MultiVmIngestFlusher::open(cfg.clone(), flaky.clone(), catalog.clone()).unwrap();
        let err = flusher1.recover_from_wal().await;
        assert!(err.is_err(), "chunk 2 failure must abort recovery before WAL prune");

        {
            let recorded = catalog.registered_receipts.lock().unwrap();
            assert_eq!(recorded.len(), 1, "chunk 1 must have registered with durable WAL receipt");
            assert!(
                !recorded[0].1.is_empty(),
                "chunked recovery MUST record non-empty WalFrameReceipts on chunk 1"
            );
        }

        // Delete any local receipt shards to prove recovery relies on DURABLE catalog receipts!
        let wal_dir = dir.path().join(WAL_DIR_NAME);
        for ent in fs::read_dir(&wal_dir).unwrap().flatten() {
            if ent.file_name().to_string_lossy().starts_with("committed_frames_") {
                let _ = fs::remove_file(ent.path());
            }
        }

        // Boot 2: store healed -> skips chunk 1 via catalog receipt, publishes ONLY chunk 2!
        flaky.fail_on_second.store(false, Ordering::SeqCst);
        let flusher2 = MultiVmIngestFlusher::open(cfg, flaky.clone(), catalog.clone()).unwrap();
        let rep2 = flusher2.recover_from_wal().await.unwrap();
        assert!(rep2.is_recovery_healthy());
        assert_eq!(
            rep2.rows_flushed, 2,
            "Boot 2 must skip chunk 1 via durable catalog receipts and flush ONLY chunk 2"
        );

        let active = catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap();
        let mut expected = vec![
            "chunk1-a@example.com".to_string(),
            "chunk1-b@example.com".to_string(),
            "chunk2-a@example.com".to_string(),
            "chunk2-b@example.com".to_string(),
        ];
        expected.sort();
        assert_eq!(collect_sorted_catalog_emails(inner_store.as_ref(), &active), expected);
    }
}

/// P1-13 (R2): Native `.seg` seal failure AND blocking worker panic MUST BOTH preserve the owned
/// `BufferedBucket` intact in memory (both with and without WAL), surface `failed_seal_count() == 1`,
/// and recover cleanly on the next in-process `flush_ready(true)` with zero restart and zero data loss.
#[tokio::test]
async fn astra_r2_p1_13_native_seg_seal_error_and_worker_panic_preserve_bucket_in_process() {
    let base_ts = now_ms();
    for wal_enabled in [true, false] {
        for panic_worker in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let store = Arc::new(InMemoryObjectStore::new());
            let catalog = Arc::new(InMemorySegmentCatalog::new());

            let mut cfg = MultiVmFlusherConfig::new(
                format!("ingest-p113-w{wal_enabled}-p{panic_worker}"),
                dir.path(),
            );
            cfg.uri_base = "mem://p113".to_string();
            cfg.wal_enabled = wal_enabled;
            cfg.format = SegmentFormat::Seg;

            let flusher = MultiVmIngestFlusher::open(cfg, store.clone(), catalog.clone()).unwrap();
            flusher
                .ingest_batch(vec![
                    make_record(base_ts, 3002, "seg-preserve-1@example.com", 51),
                    make_record(base_ts + 1, 3002, "seg-preserve-2@example.com", 52),
                ])
                .unwrap();

            // Inject one-shot native `.seg` seal error or worker panic!
            flusher.inject_next_seal_failure_for_test(panic_worker);
            let res = flusher.flush_ready(true).await;
            assert!(
                res.is_err(),
                "injected native .seg failure (wal={wal_enabled}, panic={panic_worker}) must return Err"
            );
            assert_eq!(
                flusher.failed_seal_count(),
                1,
                "failed_seal_count must reflect preserved failed bucket (wal={wal_enabled}, panic={panic_worker})"
            );
            assert_eq!(
                catalog
                    .list_active_segments(&CatalogFilter::default())
                    .await
                    .unwrap()
                    .len(),
                0
            );

            // Automatic in-process retry WITHOUT restart MUST flush the preserved bucket cleanly!
            let ok_rep = flusher.flush_ready(true).await.unwrap();
            assert_eq!(ok_rep.segments_flushed, 1);
            assert_eq!(ok_rep.rows_flushed, 2);
            assert_eq!(flusher.failed_seal_count(), 0);

            let active = catalog
                .list_active_segments(&CatalogFilter::default())
                .await
                .unwrap();
            let mut expected = vec![
                "seg-preserve-1@example.com".to_string(),
                "seg-preserve-2@example.com".to_string(),
            ];
            expected.sort();
            assert_eq!(
                collect_sorted_catalog_emails(store.as_ref(), &active),
                expected,
                "native .seg in-process recovery lost rows (wal={wal_enabled}, panic={panic_worker})"
            );
        }
    }
}

/// P1-25 (R2):
/// - Part A: A corrupt/malformed existing `.retry.meta.json` MUST be quarantined (both `.retry` and
///   `.retry.meta.json`) rather than falling through to legacy sidecarless inference.
/// - Part B: A genuine sidecarless legacy `.retry` spill with a same-length body bit-flip MUST fail
///   full-stripe validation and be quarantined.
/// - Part C: Quarantine health MUST persist across restarts (`MultiVmIngestFlusher::open` AND
///   `recover_from_wal` on Boot 2 still return `recovery_unhealthy_reason().is_some()` until
///   quarantine directories are manually cleared).
#[tokio::test]
async fn astra_r2_p1_25_malformed_sidecar_quarantined_and_quarantine_health_persists_across_restarts() {
    use nano_spool::storage::live_store::write_segment_atomic_with_sidecar;
    use nano_spool::storage::WriterConfig;

    let base_ts = now_ms();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemoryObjectStore::new());
    let catalog = Arc::new(InMemorySegmentCatalog::new());

    let spill_dir = dir.path().join(WAL_DIR_NAME).join("retry_spill");
    fs::create_dir_all(&spill_dir).unwrap();

    // 1. Valid `.retry` payload paired with a MALFORMED JSON `.retry.meta.json` sidecar!
    let malformed_spill = spill_dir.join("000001_malformed_sidecar.retry");
    let malformed_meta = spill_dir.join("000001_malformed_sidecar.retry.meta.json");
    write_segment_atomic_with_sidecar(
        &malformed_spill,
        vec![make_record(base_ts, 3002, "malformed-meta@example.com", 61)],
        WriterConfig {
            segment_id: "seg_malformed_meta".to_string(),
            tenant_id: "default".to_string(),
            ..WriterConfig::default()
        },
    )
    .unwrap();
    fs::write(&malformed_meta, b"{not-valid-json-truncated").unwrap();

    // 2. Genuine sidecarless legacy `.retry` whose stripe body has a same-length bit-flip!
    let flipped_spill = spill_dir.join("000002_flipped_legacy.retry");
    write_segment_atomic_with_sidecar(
        &flipped_spill,
        vec![make_record(base_ts + 10, 3002, "flipped-legacy@example.com", 62)],
        WriterConfig {
            segment_id: "seg_flipped_legacy".to_string(),
            tenant_id: "default".to_string(),
            ..WriterConfig::default()
        },
    )
    .unwrap();
    let mut flipped_bytes = fs::read(&flipped_spill).unwrap();
    // Flip a byte right inside the stripe body (past the 64-byte header, well before footer).
    let flip_idx = 96.min(flipped_bytes.len() / 2);
    flipped_bytes[flip_idx] ^= 0xFF;
    fs::write(&flipped_spill, &flipped_bytes).unwrap();

    let mut cfg = MultiVmFlusherConfig::new("ingest-p125-r2", dir.path());
    cfg.uri_base = "mem://p125-r2".to_string();
    cfg.wal_enabled = false;

    // Boot 1: BOTH spills quarantined, ZERO uploaded/registered, recovery unhealthy!
    let flusher1 = MultiVmIngestFlusher::open(cfg.clone(), store.clone(), catalog.clone()).unwrap();
    let rep1 = flusher1.recover_from_wal().await.unwrap();
    assert!(!rep1.is_recovery_healthy());
    assert_eq!(rep1.rows_flushed, 0);
    assert_eq!(
        catalog
            .list_active_segments(&CatalogFilter::default())
            .await
            .unwrap()
            .len(),
        0,
        "neither malformed-sidecar nor bit-flipped spill may be uploaded or registered"
    );
    assert!(
        store.list_prefix("").unwrap().is_empty(),
        "no object may be uploaded from quarantined spills"
    );

    let qdir = spill_dir.join(WAL_QUARANTINE_DIR_NAME);
    assert!(qdir.is_dir(), "retry_spill quarantine dir must exist");
    let qfiles: Vec<String> = fs::read_dir(&qdir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    assert!(
        qfiles.iter().any(|n| n.contains("000001_malformed_sidecar.retry") && !n.ends_with(".meta.json")),
        "malformed sidecar .retry payload must be quarantined: {qfiles:?}"
    );
    assert!(
        qfiles.iter().any(|n| n.contains("000001_malformed_sidecar.retry.meta.json")),
        "malformed sidecar .retry.meta.json must be quarantined: {qfiles:?}"
    );
    assert!(
        qfiles.iter().any(|n| n.contains("000002_flipped_legacy.retry")),
        "bit-flipped legacy .retry must be quarantined: {qfiles:?}"
    );

    // Boot 2 (restart with unresolved quarantine files): MUST STILL report unhealthy on BOTH
    // `open()` AND `recover_from_wal()`!
    let flusher2 = MultiVmIngestFlusher::open(cfg.clone(), store.clone(), catalog.clone()).unwrap();
    let reason_on_open = flusher2.recovery_unhealthy_reason();
    assert!(
        reason_on_open.is_some(),
        "second boot open() MUST detect unresolved quarantine files persistently!"
    );
    let rep2 = flusher2.recover_from_wal().await.unwrap();
    assert!(
        !rep2.is_recovery_healthy(),
        "second boot recover_from_wal() MUST remain unhealthy while quarantine is unresolved"
    );
    assert!(flusher2.recovery_unhealthy_reason().is_some());

    // Once operator resolves/clears quarantine dir, Boot 3 returns healthy!
    fs::remove_dir_all(&qdir).unwrap();
    let flusher3 = MultiVmIngestFlusher::open(cfg, store, catalog).unwrap();
    assert!(flusher3.recovery_unhealthy_reason().is_none());
    let rep3 = flusher3.recover_from_wal().await.unwrap();
    assert!(rep3.is_recovery_healthy());
}
