// SPDX-License-Identifier: AGPL-3.0-or-later

//! Automated Chaos & Durability Integration Suite for `nano-spool` (`Wave 2D`).
//!
//! Covers end-to-end crash durability, mid-file WAL corruption salvage, disk-pressure emergency
//! backpressure without untiered data loss, `xxh3_64` segment bitrot detection & quarantine,
//! physical GDPR erasure with tenant isolation, and HTTP idempotency + per-tenant quota isolation.

use nano_spool::ingest::{
    serve_with_config, EnrichmentGrant, FallibleIngestSink, IngestServerConfig, ParserRegistry,
};
use nano_spool::query::{DuckDbConfig, QueryEngine};
use nano_spool::storage::live_store::{
    compact_l0_segments_with_options, evict_fifo_for_disk_pressure_with_fs_stats,
    load_gdpr_erasure_rules, read_all_records_from_segment, read_wal_file, recover_wal_dir,
    save_gdpr_erasure_rules, wal_corrupt_frames_total, write_segment_atomic_with_sidecar,
    CompactionOptions, DiskPressureConfig, DiskPressureStatus, FsDiskStats, GdprErasureMode,
    GdprErasureRule, LiveIngestConfig, LiveIngestPipeline, LiveOcsfStore, ManifestCoordinator,
    ManifestSegmentEntry, WalWriter, DEFAULT_DISK_EMERGENCY_PAUSE_PCT, DEFAULT_DISK_HIGH_WATER_PCT,
    DEFAULT_DISK_LOW_WATER_PCT, TIER_L0, TIER_L1, WAL_DIR_NAME, WAL_FRAME_HEADER_LEN,
    WAL_QUARANTINE_DIR_NAME,
};
use nano_spool::storage::{SegmentReader, StorageError, WriterConfig};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};
use reqwest::header::RETRY_AFTER;
use reqwest::StatusCode;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MS_PER_DAY: i64 = 86_400_000;

/// RAII subprocess guard guaranteeing no orphaned `nano-spool` processes remain if a test fails.
struct ChildGuard {
    child: Option<Child>,
    reader_thread: Option<std::thread::JoinHandle<()>>,
}

impl ChildGuard {
    fn spawn_serve(
        data_dir: &Path,
        parsers_dir: &Path,
        ingest_token: &str,
    ) -> (Self, String) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_nano-spool"))
            .args([
                "serve",
                "--addr",
                "127.0.0.1:0",
                "--data-dir",
                data_dir.to_str().expect("utf8 data_dir"),
                "--parsers-dir",
                parsers_dir.to_str().expect("utf8 parsers_dir"),
                "--flush-secs",
                "60",
                "--flush-rows",
                "65536",
                "--wal",
                "true",
            ])
            .env("NANO_INGEST_TOKEN", ingest_token)
            .env("NANO_OCSF_DISK_HIGH_WATER_PCT", "0")
            .env("NANO_OCSF_DISK_EMERGENCY_PAUSE_PCT", "0")
            .env("RUST_LOG", "warn")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn nano-spool serve subprocess");

        let stdout = child.stdout.take().expect("take child stdout");
        let (url_tx, url_rx) = mpsc::channel::<String>();
        let reader_thread = std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            let mut sent = false;
            for line in reader.lines().map_while(Result::ok) {
                if !sent {
                    if let Some(rest) = line.strip_prefix("Auto-OCSF front door listening on ") {
                        let url = rest.trim().to_string();
                        let _ = url_tx.send(url);
                        sent = true;
                    }
                }
            }
        });

        let guard = Self {
            child: Some(child),
            reader_thread: Some(reader_thread),
        };

        let base_url = url_rx
            .recv_timeout(Duration::from_secs(15))
            .expect("timed out waiting for nano-spool serve to print listening URL");

        (guard, base_url)
    }

    /// Immediately terminate the child with `SIGKILL` (simulated hard power loss) and reap it.
    fn sigkill_and_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(th) = self.reader_thread.take() {
            let _ = th.join();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.sigkill_and_wait();
    }
}

async fn wait_for_readyz(client: &reqwest::Client, base_url: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    let url = format!("{base_url}/readyz");
    loop {
        if let Ok(resp) = client.get(&url).send().await {
            if resp.status() == StatusCode::OK {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {url} to return 200 OK"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn make_ocsf_record(
    event_time_ms: i64,
    class_uid: u32,
    seed: u64,
    hostname: &str,
    user_email: &str,
    msg: &str,
) -> OcsfRecord {
    let payload = json!({
        "class_uid": class_uid,
        "category_uid": if class_uid == 3002 { 3 } else { 1 },
        "activity_id": 1,
        "time": event_time_ms,
        "device": { "hostname": hostname },
        "user": { "name": format!("user_{seed}"), "email_addr": user_email },
        "actor": { "user": { "name": format!("user_{seed}"), "email_addr": user_email } },
        "process": { "name": "chaos_worker", "cmd_line": format!("chaos_worker --seed={seed} {msg}") },
        "src_endpoint": { "ip": "10.99.0.10" },
        "dst_endpoint": { "ip": "198.51.100.42" },
        "message": msg,
        "raw_data": format!("host={hostname} email={user_email} seed={seed} msg={msg}"),
        "unmapped": { "chaos_seed": seed, "notes": format!("contact {user_email}") },
        "metadata": { "version": "1.10.0", "log_source": "chaos_test" }
    });
    let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
    OcsfRecord {
        id: mint_uuidv8(event_time_ms, class_uid, 1, seed),
        event_time_ms,
        ingest_time_ms: event_time_ms + 5,
        class_uid,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 1,
        source_type: "chaos_test".to_string(),
        payload,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn chaos_sigkill_crash_recovery_zero_loss_zero_dupes() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let parsers_dir = tmp.path().join("empty_parsers");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&parsers_dir).unwrap();

    let token = "chaos-sigkill-token";
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    // 1. Spawn real `nano-spool serve` subprocess with `--flush-secs 60` so events sit in WAL.
    let (mut proc1, base_url_1) = ChildGuard::spawn_serve(&data_dir, &parsers_dir, token);
    wait_for_readyz(&client, &base_url_1).await;

    // 2. POST 120 real JSON events across 3 batches with unique Idempotency-Keys.
    let base_ts = chrono::Utc::now().timestamp_millis() - 5_000;
    for batch_idx in 0..3usize {
        let mut ndjson = String::new();
        for offset in 0..40usize {
            let seq = batch_idx * 40 + offset;
            let ev = json!({
                "chaos_seq": seq,
                "event_time_ms": base_ts + (seq as i64) * 10,
                "hostname": format!("chaos-node-{}", batch_idx + 1),
                "process_name": "sigkill_probe",
                "cmd_line": format!("sigkill_probe --seq={seq}"),
                "detail": format!("sigkill durability event #{seq}")
            });
            ndjson.push_str(&serde_json::to_string(&ev).unwrap());
            ndjson.push('\n');
        }

        let resp = client
            .post(format!("{base_url_1}/ingest"))
            .header("X-Nano-Ingest-Token", token)
            .header("Idempotency-Key", format!("chaos-sigkill-batch-{batch_idx}"))
            .body(ndjson)
            .send()
            .await
            .expect("POST /ingest batch");
        assert_eq!(resp.status(), StatusCode::OK, "batch {batch_idx} must succeed");
        let body: Value = resp.json().await.expect("parse ingest response JSON");
        assert_eq!(
            body["accepted"], 40,
            "batch {batch_idx} must accept exactly 40 events: {body}"
        );
    }

    // Confirm events are buffered in WAL and NOT yet flushed to `.seg` before SIGKILL!
    let pre_kill_segs = fs::read_dir(&data_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("seg"))
        .count();
    assert_eq!(
        pre_kill_segs, 0,
        "events must sit exclusively in WAL prior to 60s flush"
    );
    let wal_dir = data_dir.join(WAL_DIR_NAME);
    let pre_kill_wals = fs::read_dir(&wal_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.path().is_file())
        .count();
    assert!(pre_kill_wals >= 1, "expected at least 1 fsynced WAL file before SIGKILL");

    // 3. Hard SIGKILL before periodic flush (simulated power loss!).
    proc1.sigkill_and_wait();

    // 4. Restart `nano-spool serve` on the same `--data-dir` and wait for `/readyz` 200 OK.
    let (mut proc2, base_url_2) = ChildGuard::spawn_serve(&data_dir, &parsers_dir, token);
    wait_for_readyz(&client, &base_url_2).await;

    // 5. Verify via `LiveOcsfStore::open` + full record scan: EXACTLY 120 rows (0 lost, 0 dupes)!
    let store = LiveOcsfStore::open(&data_dir).expect("open LiveOcsfStore after WAL boot recovery");
    assert_eq!(
        store.total_rows(),
        120,
        "must recover exactly 120 rows after SIGKILL"
    );

    let snap = store.snapshot();
    let mut recovered_seqs = BTreeSet::new();
    let mut total_scanned = 0usize;
    for seg in &snap.open_segments().expect("open segments") {
        let recs = read_all_records_from_segment(seg).expect("read recovered segment records");
        for rec in recs {
            total_scanned += 1;
            let seq = rec.payload["unmapped"]["chaos_seq"]
                .as_u64()
                .expect("chaos_seq present in recovered record");
            assert!(
                recovered_seqs.insert(seq),
                "duplicate record detected after SIGKILL WAL recovery: seq={seq}"
            );
        }
    }
    assert_eq!(total_scanned, 120, "expected 120 scanned rows");
    assert_eq!(
        recovered_seqs.len(),
        120,
        "expected 120 unique event sequences (0 lost, 0 duplicated)"
    );
    for expected_seq in 0..120u64 {
        assert!(
            recovered_seqs.contains(&expected_seq),
            "missing event seq={expected_seq} after SIGKILL recovery"
        );
    }

    proc2.sigkill_and_wait();
}

#[test]
fn chaos_mid_file_wal_corruption_salvages_subsequent_batches() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path();
    let base_ts = 1_795_900_000_000i64;

    let wal = WalWriter::open(data_dir).unwrap();
    let make_batch = |batch_num: u64, class_uid: u32| -> Vec<OcsfRecord> {
        (0..10u64)
            .map(|i| {
                let seed = batch_num * 100 + i;
                make_ocsf_record(
                    base_ts + (seed as i64) * 50,
                    class_uid,
                    seed,
                    &format!("wal-host-b{batch_num}"),
                    &format!("wal{seed}@example.com"),
                    &format!("batch-{batch_num}-row-{i}"),
                )
            })
            .collect()
    };

    let b1 = make_batch(1, 1007);
    let b2 = make_batch(2, 1007);
    let b3 = make_batch(3, 3002);

    let r1 = wal.append_batch_with_token(&b1).unwrap();
    let r2 = wal.append_batch_with_token(&b2).unwrap();
    let r3 = wal.append_batch_with_token(&b3).unwrap();
    assert_eq!(r1.file_seq, r2.file_seq);
    assert_eq!(r2.file_seq, r3.file_seq);
    let wal_path = wal.current_wal_path();
    drop(wal);

    // Flip bytes strictly inside batch #2's compressed frame payload on disk.
    {
        let mut raw = fs::read(&wal_path).unwrap();
        let corrupt_pos = (r2.frame_offset as usize) + WAL_FRAME_HEADER_LEN + 2;
        assert!(corrupt_pos + 2 < raw.len());
        raw[corrupt_pos] ^= 0xFF;
        raw[corrupt_pos + 1] ^= 0xA5;
        fs::write(&wal_path, &raw).unwrap();
    }

    let before_corrupt_metric = wal_corrupt_frames_total();
    let read_res = read_wal_file(&wal_path).expect("read_wal_file must not panic or error");
    assert!(read_res.has_mid_file_corruption);
    assert!(!read_res.truncated_tail);
    assert_eq!(read_res.corrupt_frames, 1);
    assert_eq!(read_res.batches.len(), 2, "must salvage batches #1 and #3");
    assert_eq!(read_res.records_count, 20);
    assert!(wal_corrupt_frames_total() > before_corrupt_metric);

    // Boot WAL recovery salvages batches #1 & #3 and quarantines the damaged WAL file.
    let rep = recover_wal_dir(data_dir).expect("recover_wal_dir must salvage intact frames");
    assert_eq!(rep.frames_recovered, 2);
    assert_eq!(rep.records_recovered, 20);
    assert_eq!(rep.wal_corrupt_frames, 1);
    assert_eq!(rep.wal_files_quarantined, 1);
    assert_eq!(rep.wal_files_removed, 0, "corrupt WAL must be quarantined, not deleted");
    assert!(!wal_path.exists(), "corrupt WAL moved out of active wal/ dir");

    let quarantine_dir = data_dir.join(WAL_DIR_NAME).join(WAL_QUARANTINE_DIR_NAME);
    let quarantined: Vec<PathBuf> = fs::read_dir(&quarantine_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(quarantined.len(), 1, "damaged WAL must be preserved in wal/quarantine/");

    // Open LiveOcsfStore and verify exact 20 intact records from batches #1 & #3 survived.
    let store = LiveOcsfStore::open(data_dir).unwrap();
    assert_eq!(store.total_rows(), 20);
    let mut seeds = BTreeSet::new();
    for seg in &store.snapshot().open_segments().expect("open segments") {
        for rec in read_all_records_from_segment(seg).unwrap() {
            seeds.insert(rec.payload["unmapped"]["chaos_seed"].as_u64().unwrap());
        }
    }
    assert_eq!(seeds.len(), 20);
    for i in 0..10u64 {
        assert!(seeds.contains(&(100 + i)), "batch #1 row {i} must survive");
        assert!(!seeds.contains(&(200 + i)), "corrupted batch #2 row {i} must be skipped");
        assert!(seeds.contains(&(300 + i)), "batch #3 row {i} must survive");
    }
}

#[test]
fn chaos_disk_pressure_90pct_pauses_ingest_without_deleting_untiered_data() {
    assert_eq!(DEFAULT_DISK_HIGH_WATER_PCT, 80);
    assert_eq!(DEFAULT_DISK_LOW_WATER_PCT, 75);
    assert_eq!(DEFAULT_DISK_EMERGENCY_PAUSE_PCT, 90);

    let cfg = DiskPressureConfig {
        allow_untiered_fifo_eviction: false,
        ..DiskPressureConfig::default()
    };
    assert!(!cfg.allow_untiered_fifo_eviction);
    assert_eq!(cfg.high_water_pct, 80);
    assert_eq!(cfg.emergency_pause_pct, 90);

    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path();
    let coord = ManifestCoordinator::open(data_dir).unwrap();
    let status = DiskPressureStatus::new();
    let now = 1_795_950_000_000i64;

    // Write 3 hot untiered `.seg` files (25 rows each = 75 rows total, `cold_uri = None`).
    for idx in 1..=3i64 {
        let seg_id = format!("chaos_untiered_seg_{idx}");
        let file_name = format!("{seg_id}.seg");
        let ts = now - (4 - idx) * MS_PER_DAY;
        let recs: Vec<OcsfRecord> = (0..25u64)
            .map(|r| {
                make_ocsf_record(
                    ts + (r as i64) * 1_000,
                    1007,
                    (idx as u64) * 100 + r,
                    &format!("hot-host-{idx}"),
                    "ops@example.com",
                    &format!("untiered-payload-{idx}-{r}-{}", "x".repeat(64)),
                )
            })
            .collect();
        let (meta, _) = write_segment_atomic_with_sidecar(
            data_dir.join(&file_name),
            recs,
            WriterConfig {
                segment_id: seg_id,
                ..WriterConfig::default()
            },
        )
        .unwrap();
        let entry = ManifestSegmentEntry::from_meta(&meta, file_name, TIER_L0);
        assert!(entry.cold_uri.is_none());
        coord.commit_segment(entry, None).unwrap();
    }

    let total_data = coord.snapshot().total_data_bytes();
    let fs_total = total_data * 20; // nanostore accounts for 5% of volume (>= 1% threshold).

    // 1. Trigger 82% disk pressure (>= 80% alert, < 90% pause): alerts, 0 deletions, not paused.
    let fs_82 = FsDiskStats {
        total_bytes: fs_total,
        available_bytes: (fs_total * 18) / 100,
    };
    let rep_82 = evict_fifo_for_disk_pressure_with_fs_stats(
        &coord,
        &cfg,
        Some(&status),
        Some(fs_82),
        0,
        now,
    )
    .unwrap();
    assert_eq!(rep_82.segments_evicted, 0, "untiered segments MUST NOT be deleted at 82%");
    assert!(!rep_82.ingest_paused);
    assert!(!status.is_ingest_backpressured());
    assert!(
        status
            .warning_banner()
            .as_deref()
            .unwrap_or("")
            .contains("DISK PRESSURE ALERT"),
        "80% threshold must emit DISK PRESSURE ALERT banner, got {:?}",
        status.warning_banner()
    );

    // 2. Trigger 91% disk pressure (>= 90% emergency pause): pauses ingest, 0 untiered deletions.
    let fs_91 = FsDiskStats {
        total_bytes: fs_total,
        available_bytes: (fs_total * 9) / 100,
    };
    let rep_91 = evict_fifo_for_disk_pressure_with_fs_stats(
        &coord,
        &cfg,
        Some(&status),
        Some(fs_91),
        0,
        now,
    )
    .unwrap();
    assert_eq!(rep_91.segments_evicted, 0, "untiered segments MUST NEVER be deleted at 91%");
    assert!(rep_91.ingest_paused);
    assert!(status.is_ingest_paused());
    assert!(status.is_ingest_backpressured());

    // 3. Verify 100% of untiered `.seg` rows remain readable and intact on disk!
    let store = LiveOcsfStore::open(data_dir).unwrap();
    assert_eq!(store.segment_count(), 3);
    assert_eq!(store.total_rows(), 75);
    let mut surviving_rows = 0usize;
    for seg in &store.snapshot().open_segments().expect("open segments") {
        surviving_rows += read_all_records_from_segment(seg).unwrap().len();
    }
    assert_eq!(surviving_rows, 75, "100% of untiered rows must survive emergency pause");
}

#[test]
fn chaos_bitrot_segment_xxh3_detection_and_quarantine_preserves_siblings() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path();
    let coord = ManifestCoordinator::open(data_dir).unwrap();
    let now = 1_795_960_000_000i64;

    let write_seg = |seg_id: &str, host: &str, seed_base: u64| -> PathBuf {
        let file_name = format!("{seg_id}.seg");
        let path = data_dir.join(&file_name);
        let recs: Vec<OcsfRecord> = (0..12u64)
            .map(|i| {
                make_ocsf_record(
                    now + ((seed_base + i) as i64) * 100,
                    1007,
                    seed_base + i,
                    host,
                    "secops@example.com",
                    &format!("bitrot-test-{seg_id}-row-{i}"),
                )
            })
            .collect();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &path,
            recs,
            WriterConfig {
                segment_id: seg_id.to_string(),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, file_name, TIER_L0), None)
            .unwrap();
        path
    };

    let seg1_path = write_seg("seg_bitrot_1", "corrupted-sibling", 100);
    let _seg2_path = write_seg("seg_healthy_2", "healthy-sibling", 200);

    // Sanity check: both segments start healthy and readable via LiveOcsfStore.
    let store_before = LiveOcsfStore::open(data_dir).unwrap();
    assert_eq!(store_before.segment_count(), 2);
    assert_eq!(store_before.total_rows(), 24);
    drop(store_before);

    // Flip 1 single bit strictly inside segment #1's compressed stripe payload on disk!
    {
        let rdr = SegmentReader::open_local(&seg1_path).unwrap();
        let sdir = rdr.stripe_dir(0).expect("stripe 0 exists");
        assert!(
            sdir.xxh3_64.is_some(),
            "modern segments must carry xxh3_64 stripe payload checksums"
        );
        let flip_offset = (sdir.data_offset as usize) + ((sdir.data_len as usize) / 2).max(1);
        drop(rdr);

        let mut disk_bytes = fs::read(&seg1_path).unwrap();
        assert!(flip_offset < disk_bytes.len());
        disk_bytes[flip_offset] ^= 0x01;
        fs::write(&seg1_path, &disk_bytes).unwrap();
    }

    // 1. Direct stripe verification and decode MUST catch the 1-bit flip via xxh3_64 as Corrupt!
    let corrupt_rdr = SegmentReader::open_local(&seg1_path).expect("footer still intact");
    let verify_err = corrupt_rdr
        .verify_stripe_checksum(0)
        .expect_err("1-bit flip in stripe payload MUST fail xxh3_64 verification");
    match verify_err {
        StorageError::Corrupt { ref detail, .. } => {
            assert!(
                detail.contains("xxh3_64"),
                "expected xxh3_64 checksum error, got: {detail}"
            );
        }
        other => panic!("expected StorageError::Corrupt for bitrot, got: {other:?}"),
    }
    let read_err = read_all_records_from_segment(&corrupt_rdr)
        .expect_err("reading bitrotted stripe payload must fail");
    assert!(
        format!("{read_err:#}").contains("xxh3_64"),
        "expected xxh3_64 mismatch error on decode, got: {read_err:#}"
    );

    // 2. Compaction detects the bitrot, quarantines ONLY segment #1, and preserves segment #2!
    let comp_opts = CompactionOptions {
        gc_grace_secs: 0,
        sparse_promote_age_secs: Some(0),
        ..CompactionOptions::default()
    };
    let comp_rep = compact_l0_segments_with_options(&coord, 2, &comp_opts).unwrap();
    assert_eq!(comp_rep.corrupt_segments_quarantined, 1);
    assert_eq!(
        comp_rep.quarantined_segment_ids,
        vec!["seg_bitrot_1".to_string()]
    );
    assert!(coord.is_segment_quarantined("seg_bitrot_1"));
    assert!(!coord.is_segment_quarantined("seg_healthy_2"));

    // 3. Segment #2 remains 100% queryable via LiveOcsfStore + native nPL QueryEngine!
    let store_after = LiveOcsfStore::open(data_dir).unwrap();
    let healthy_reader = store_after
        .get_or_open_reader("seg_healthy_2.seg")
        .expect("healthy sibling segment #2 must open cleanly");
    healthy_reader
        .verify_stripe_checksum(0)
        .expect("healthy sibling checksum intact");
    let engine = QueryEngine::new(DuckDbConfig::default());
    let (res, _stats) = engine
        .execute_npl(
            r#"class_uid=1007 device.hostname="healthy-sibling""#,
            &[healthy_reader],
            &RbacScope::default(),
        )
        .expect("query healthy sibling segment");
    assert_eq!(
        res.rows.len(),
        12,
        "all 12 rows of healthy sibling segment #2 must remain 100% queryable"
    );
}

#[test]
fn chaos_physical_gdpr_erasure_removes_raw_bytes_from_disk_with_tenant_isolation() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let coord = ManifestCoordinator::open(dir).unwrap();
    let base_ts = 1_795_970_000_000i64;

    let target_email = "alice.secret@example.com";
    let keep_email = "bob.keep@example.com";

    let write_tenant_seg = |seg_id: &str, tenant_id: &str, recs: Vec<OcsfRecord>| -> PathBuf {
        let file_name = format!("{seg_id}.seg");
        let path = dir.join(&file_name);
        let cfg = WriterConfig {
            segment_id: seg_id.to_string(),
            tenant_id: tenant_id.to_string(),
            logical_path: Some(path.to_string_lossy().into_owned()),
            ..WriterConfig::default()
        };
        let (meta, _) = write_segment_atomic_with_sidecar(&path, recs, cfg).unwrap();
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, file_name, TIER_L1), None)
            .unwrap();
        path
    };

    let old_alpha_path = write_tenant_seg(
        "gdpr_alpha_seg",
        "tenant-alpha",
        vec![
            make_ocsf_record(
                base_ts,
                3002,
                1,
                "alpha-auth-1",
                target_email,
                "sensitive login for alice.secret@example.com",
            ),
            make_ocsf_record(
                base_ts + 1_000,
                3002,
                2,
                "alpha-auth-2",
                keep_email,
                "benign login for bob.keep@example.com",
            ),
        ],
    );
    let beta_path = write_tenant_seg(
        "gdpr_beta_seg",
        "tenant-beta",
        vec![make_ocsf_record(
            base_ts,
            3002,
            3,
            "beta-auth-1",
            target_email,
            "tenant-beta record for alice.secret@example.com",
        )],
    );

    // Persist and execute physical GDPR erasure strictly for `tenant-alpha`.
    let rules = vec![GdprErasureRule { rule_id: String::new(), subject_lengths: Vec::new(),
        tenant_id: "tenant-alpha".to_string(),
        subject_values: vec![target_email.to_string()],
        subject_hashes: Vec::new(),
        created_at_ms: base_ts + 5_000,
        mode: GdprErasureMode::DropMatchingRows,
        subject_hash_alg: None,
    }];
    save_gdpr_erasure_rules(dir, &rules).unwrap();
    let loaded_rules = load_gdpr_erasure_rules(dir).unwrap();
    // Round 3 #7: the rules file holds digests + lengths, never the plaintext subject; the
    // purge below runs on these hash-only rules.
    let persisted: Vec<GdprErasureRule> = rules.iter().map(GdprErasureRule::to_persisted).collect();
    assert_eq!(loaded_rules, persisted);
    let on_disk = std::fs::read_to_string(dir.join("gdpr_erasure_rules.json")).unwrap();
    assert!(!on_disk.contains(target_email), "plaintext subject on disk: {on_disk}");

    let purge = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &loaded_rules, 0).unwrap();
    assert_eq!(purge.segments_scanned, 1, "only tenant-alpha segment scanned");
    assert_eq!(purge.segments_rewritten, 1);
    assert_eq!(purge.segments_unchanged, 1, "tenant-beta segment untouched");
    assert_eq!(purge.rows_dropped, 1);
    assert_eq!(purge.old_segments_unlinked, 1);
    assert!(
        !old_alpha_path.exists(),
        "superseded tenant-alpha .seg must be physically unlinked from disk"
    );
    assert!(beta_path.exists(), "tenant-beta .seg must remain untouched");

    // Inspect EVERY `.seg` file belonging to `tenant-alpha` (and any non-beta `.seg` on disk)
    // as BOTH raw bytes AND decoded records: `alice.secret@example.com` MUST be 100% gone!
    let snap = coord.snapshot();
    let alpha_entries: Vec<&ManifestSegmentEntry> = snap
        .segments
        .iter()
        .filter(|s| s.tenant_id == "tenant-alpha")
        .collect();
    assert_eq!(alpha_entries.len(), 1);
    assert_eq!(alpha_entries[0].row_count, 1);

    for entry in &alpha_entries {
        let p = dir.join(&entry.file_name);
        let raw_bytes = fs::read(&p).unwrap();
        assert!(
            !contains_subslice(&raw_bytes, target_email.as_bytes()),
            "erased email raw bytes leaked into tenant-alpha segment {}",
            p.display()
        );
        let rdr = SegmentReader::open_local(&p).unwrap();
        let recs = read_all_records_from_segment(&rdr).unwrap();
        assert_eq!(recs.len(), 1);
        let serialized = serde_json::to_string(&recs).unwrap();
        assert!(
            !serialized.contains(target_email),
            "erased email appeared in decoded tenant-alpha records"
        );
        assert!(
            serialized.contains(keep_email),
            "unrelated tenant-alpha row must survive purge"
        );
    }

    // Also scan ALL non-beta `.seg` files in `dir` on disk to guarantee zero stale leftovers.
    for ent in fs::read_dir(dir).unwrap().filter_map(Result::ok) {
        let path = ent.path();
        if path.extension().and_then(|s| s.to_str()) == Some("seg") && path != beta_path {
            let bytes = fs::read(&path).unwrap();
            assert!(
                !contains_subslice(&bytes, target_email.as_bytes()),
                "erased subject bytes found on disk in {}",
                path.display()
            );
        }
    }

    // Verify `tenant-beta` is 100% untouched (strict tenant isolation)!
    let beta_rdr = SegmentReader::open_local(&beta_path).unwrap();
    let beta_recs = read_all_records_from_segment(&beta_rdr).unwrap();
    assert_eq!(beta_recs.len(), 1);
    assert_eq!(beta_recs[0].payload["user"]["email_addr"], target_email);
}

#[tokio::test]
async fn chaos_idempotency_dedup_and_tenant_quota_isolation() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("store");
    fs::create_dir_all(&data_dir).unwrap();

    // Wire a real LiveIngestPipeline so we verify exact stored rows on disk (0 duplicates!).
    let mut pipe_cfg = LiveIngestConfig::new(&data_dir);
    pipe_cfg.flush_rows = 10_000;
    pipe_cfg.flush_secs = 60;
    pipe_cfg.wal_enabled = true;
    pipe_cfg.compact_threshold = 0;
    pipe_cfg.l2_compact_threshold = 0;
    pipe_cfg.disk_pressure.high_water_pct = 0;
    pipe_cfg.disk_pressure.emergency_pause_pct = 0;

    let (pipe_sink, pipe_handle) =
        LiveIngestPipeline::start_fallible(pipe_cfg, None, EnrichmentGrant::disabled()).unwrap();
    let fallible_sink: FallibleIngestSink =
        Arc::new(move |batch| pipe_sink(batch).map_err(anyhow::Error::msg));

    let registry = Arc::new(ParserRegistry::new());
    let server_cfg = IngestServerConfig {
        ingest_tokens: vec!["chaos-quota-token".to_string()],
        allow_unauthenticated_ingest: false,
        internal_control_token: Some("chaos-ctrl-token".to_string()),
        allow_unauthenticated_internal: false,
        allow_static_key_tenant_header: true,
        fallible_sink: Some(fallible_sink),
        idempotency_ttl: Duration::from_secs(900),
        idempotency_max_keys: 1024,
        // Per-tenant quota: 5 EPS * 1s burst = 5 events burst capacity per tenant.
        tenant_max_eps: 5,
        tenant_max_bytes_per_sec: 0,
        tenant_burst_secs: 1,
        ..IngestServerConfig::for_unauthenticated_tests()
    };

    let server = serve_with_config("127.0.0.1:0".parse().unwrap(), registry, None, server_cfg)
        .await
        .unwrap();
    let client = reqwest::Client::new();
    let base_ts = chrono::Utc::now().timestamp_millis();

    let make_ndjson = |prefix: &str, count: usize| -> String {
        let mut out = String::new();
        for i in 0..count {
            let ev = json!({
                "class_uid": 1007,
                "category_uid": 1,
                "activity_id": 1,
                "time": base_ts + (i as i64),
                "process": { "name": "quota_probe", "cmd_line": format!("{prefix}-{i}") },
                "metadata": { "version": "1.10.0", "log_source": "chaos_quota" }
            });
            out.push_str(&serde_json::to_string(&ev).unwrap());
            out.push('\n');
        }
        out
    };

    // 1. Initial POST for `tenant-noisy` (5 events) with Idempotency-Key -> 200 OK, accepted=5.
    let noisy_body = make_ndjson("noisy-b1", 5);
    let r1 = client
        .post(format!("{}/ingest", server.base_url()))
        .header("X-Nano-Ingest-Token", "chaos-quota-token")
        .header("X-Tenant-Id", "tenant-noisy")
        .header("Idempotency-Key", "idem-noisy-001")
        .body(noisy_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let b1: Value = r1.json().await.unwrap();
    assert_eq!(b1["accepted"], 5);
    assert!(b1.get("deduplicated").is_none());

    // 2. Duplicate POST with the SAME Idempotency-Key -> 200 OK, deduplicated=true, 0 dupes!
    let r_dup = client
        .post(format!("{}/ingest", server.base_url()))
        .header("X-Nano-Ingest-Token", "chaos-quota-token")
        .header("X-Tenant-Id", "tenant-noisy")
        .header("Idempotency-Key", "idem-noisy-001")
        .body(noisy_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r_dup.status(), StatusCode::OK);
    let b_dup: Value = r_dup.json().await.unwrap();
    assert_eq!(b_dup["deduplicated"], true);
    assert_eq!(b_dup["accepted"], 0);
    assert_eq!(b_dup["original_accepted"], 5);

    // 3. `tenant-noisy` exhausted its 5-event burst bucket -> next new batch gets 429 + Retry-After!
    let r_429 = client
        .post(format!("{}/ingest", server.base_url()))
        .header("X-Nano-Ingest-Token", "chaos-quota-token")
        .header("X-Tenant-Id", "tenant-noisy")
        .header("Idempotency-Key", "idem-noisy-002")
        .body(make_ndjson("noisy-b2", 3))
        .send()
        .await
        .unwrap();
    assert_eq!(r_429.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        r_429
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );

    // 4. Sibling `tenant-quiet` MUST NOT be blocked by `tenant-noisy`'s 429 -> 200 OK!
    let r_quiet = client
        .post(format!("{}/ingest", server.base_url()))
        .header("X-Nano-Ingest-Token", "chaos-quota-token")
        .header("X-Tenant-Id", "tenant-quiet")
        .header("Idempotency-Key", "idem-quiet-001")
        .body(make_ndjson("quiet-b1", 4))
        .send()
        .await
        .unwrap();
    assert_eq!(r_quiet.status(), StatusCode::OK);
    let b_quiet: Value = r_quiet.json().await.unwrap();
    assert_eq!(b_quiet["accepted"], 4);

    // 5. Gracefully drain HTTP server + LiveIngestPipeline and verify exact stored rows on disk!
    server.shutdown().await;
    pipe_handle.shutdown().unwrap();

    let store = LiveOcsfStore::open(&data_dir).unwrap();
    assert_eq!(
        store.total_rows(),
        9,
        "expected exactly 9 persisted rows (5 tenant-noisy + 4 tenant-quiet; 0 dupes, 0 from 429)"
    );
    let mut alpha_rows = 0u64;
    let mut beta_rows = 0u64;
    for entry in store.manifest_segments().iter() {
        match entry.tenant_id.as_str() {
            "tenant-noisy" => alpha_rows += entry.row_count,
            "tenant-quiet" => beta_rows += entry.row_count,
            other => panic!("unexpected tenant_id stored on disk: {other}"),
        }
    }
    assert_eq!(alpha_rows, 5, "tenant-noisy must have 5 unique stored rows (0 dupes)");
    assert_eq!(beta_rows, 4, "tenant-quiet must have 4 stored rows unaffected by noisy neighbor");
}
