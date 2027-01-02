// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 3 #11 (R2 E3-2): every on-disk format records the writer version and the minimum
//! reader version, and a binary that is too old fails loudly instead of misreading the file.
//! Packfile and prevalence snapshot coverage lives next to their code (unit tests).

use nano_spool::storage::live_store::{
    write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, SegmentManifest,
    MANIFEST_READER_VERSION, MANIFEST_VERSION, MANIFEST_VERSION_WAL_WATERMARKS, TIER_L0,
};
use nano_spool::storage::{
    MemoryByteReader, SegV3Directory, SegmentReader, StorageError, WriterConfig,
    SEG3_MIN_READER_REVISION, SEG3_READER_REVISION, SEG3_WRITER_REVISION,
    SEGMENT_FORMAT_VERSION, SEGMENT_FORMAT_VERSION_V3, SEGMENT_MAX_SUPPORTED_FORMAT_VERSION,
    SEGMENT_MIN_READER_REVISION, SEGMENT_READER_REVISION, SEGMENT_WRITER_REVISION,
};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;

const TRAILER: usize = 52;

fn records(n: u64) -> Vec<OcsfRecord> {
    (0..n)
        .map(|i| OcsfRecord {
            id: mint_uuidv8(1_790_000_000_000 + i as i64, 1007, 1, i + 1),
            event_time_ms: 1_790_000_000_000 + i as i64,
            ingest_time_ms: 1_790_000_000_000 + i as i64,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "r3".into(),
            payload: json!({ "class_uid": 1007, "process": { "name": "p", "cmd_line": format!("c{i}") } }),
            wire_bytes: 64,
            matched_rule_ids: Vec::new(),
        })
        .collect()
}

fn write_seg_v2(path: &Path, id: &str) -> Vec<u8> {
    write_segment_atomic_with_sidecar(
        path,
        records(32),
        WriterConfig { segment_id: id.into(), ..WriterConfig::default() }
            .with_format_version(SEGMENT_FORMAT_VERSION),
    )
    .unwrap();
    std::fs::read(path).unwrap()
}

/// Replace the tail footer payload bytes (works for both v2 Zstd JSON and v3 `SEG3` envelopes).
fn with_raw_footer_bytes(bytes: &[u8], footer_payload: &[u8]) -> Vec<u8> {
    let n = bytes.len();
    let tr = &bytes[n - TRAILER..];
    let footer_offset = u64::from_le_bytes(tr[0..8].try_into().unwrap()) as usize;
    let mut b = bytes[..footer_offset].to_vec();
    b.extend_from_slice(footer_payload);
    b.extend_from_slice(&(footer_offset as u64).to_le_bytes());
    b.extend_from_slice(&(footer_payload.len() as u32).to_le_bytes());
    b.extend_from_slice(&bytes[n - 40..]);
    b
}

/// Replace the zstd JSON footer (no checksum: the version probe runs before it).
fn with_footer(bytes: &[u8], footer: &Value) -> Vec<u8> {
    let comp = zstd::bulk::compress(&serde_json::to_vec(footer).unwrap(), 3).unwrap();
    with_raw_footer_bytes(bytes, &comp)
}

fn open(bytes: Vec<u8>) -> Result<SegmentReader, StorageError> {
    SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes)))
}

#[test]
fn r3_11_segment_footer_records_revisions_and_newer_files_fail_loudly() {
    let tmp = tempfile::tempdir().unwrap();
    let bytes = write_seg_v2(&tmp.path().join("a.seg"), "a");
    let rd = open(bytes.clone()).unwrap();
    assert_eq!(rd.footer().format_version, SEGMENT_FORMAT_VERSION);
    assert_eq!(rd.footer().writer_revision, SEGMENT_WRITER_REVISION);
    assert_eq!(rd.footer().min_reader_revision, SEGMENT_MIN_READER_REVISION);
    let mut footer = serde_json::to_value(rd.footer()).unwrap();
    footer.as_object_mut().unwrap().remove("footer_xxh3");

    let mut newer = footer.clone();
    newer["min_reader_revision"] = json!(SEGMENT_READER_REVISION + 1);
    newer["writer_revision"] = json!(SEGMENT_READER_REVISION + 1);
    newer["some_future_field"] = json!({ "x": 1 });
    match open(with_footer(&bytes, &newer)) {
        Err(StorageError::NewerFormat { found, supported, .. }) => {
            assert_eq!(found, SEGMENT_READER_REVISION + 1);
            assert_eq!(supported, SEGMENT_READER_REVISION);
        }
        other => panic!("expected NewerFormat, got {:?}", other.map(|_| ())),
    }

    let future_format = SEGMENT_MAX_SUPPORTED_FORMAT_VERSION + 1;
    let mut v_future = footer.clone();
    v_future["format_version"] = json!(future_format);
    let err = open(with_footer(&bytes, &v_future)).err().expect("future format segment refused");
    assert!(
        matches!(
            err,
            StorageError::NewerFormat {
                found,
                supported,
                ..
            } if found == future_format && supported == SEGMENT_MAX_SUPPORTED_FORMAT_VERSION
        ),
        "{err}"
    );
    assert!(err.to_string().contains("Upgrade this binary"), "{err}");

    // A newer writer that only adds optional fields (min_reader_revision still 1) is read.
    let mut compatible = footer.clone();
    compatible["writer_revision"] = json!(SEGMENT_WRITER_REVISION + 5);
    compatible["some_future_field"] = json!([1, 2, 3]);
    let rd = open(with_footer(&bytes, &compatible)).expect("forward-compatible footer reads");
    assert_eq!(rd.footer().meta.row_count, 32);

    // Default writer emits SEG3 binary envelope (`format_version == 3`, `min_reader_revision == 1`).
    let v3_path = tmp.path().join("a_v3.seg");
    write_segment_atomic_with_sidecar(
        &v3_path,
        records(32),
        WriterConfig { segment_id: "a_v3".into(), ..WriterConfig::default() },
    )
    .unwrap();
    let v3_bytes = std::fs::read(&v3_path).unwrap();
    let rd_v3 = open(v3_bytes.clone()).unwrap();
    assert_eq!(rd_v3.footer().format_version, SEGMENT_FORMAT_VERSION_V3);
    assert_eq!(rd_v3.footer().writer_revision, SEG3_WRITER_REVISION);
    assert_eq!(rd_v3.footer().min_reader_revision, SEG3_MIN_READER_REVISION);
    let base_dir = SegV3Directory::from_footer(rd_v3.footer()).unwrap();

    // SEG3 envelope with format_version = 4 (SEGMENT_MAX_SUPPORTED_FORMAT_VERSION + 1) -> NewerFormat.
    let mut dir_v4 = base_dir.clone();
    dir_v4.format_version = future_format;
    let err_v4 = open(with_raw_footer_bytes(&v3_bytes, &dir_v4.encode_envelope(3).unwrap()))
        .err()
        .expect("SEG3 v4 refused");
    assert!(
        matches!(
            err_v4,
            StorageError::NewerFormat {
                found,
                supported,
                ..
            } if found == future_format && supported == SEGMENT_FORMAT_VERSION_V3
        ),
        "{err_v4}"
    );
    assert!(err_v4.to_string().contains("Upgrade this binary"), "{err_v4}");

    // SEG3 envelope with min_reader_revision = SEG3_READER_REVISION + 1 -> NewerFormat.
    let mut dir_rev = base_dir.clone();
    dir_rev.min_reader_revision = SEG3_READER_REVISION + 1;
    dir_rev.writer_revision = SEG3_READER_REVISION + 1;
    let err_rev = open(with_raw_footer_bytes(&v3_bytes, &dir_rev.encode_envelope(3).unwrap()))
        .err()
        .expect("SEG3 newer min_reader_revision refused");
    assert!(
        matches!(
            err_rev,
            StorageError::NewerFormat {
                found,
                supported,
                ..
            } if found == SEG3_READER_REVISION + 1 && supported == SEG3_READER_REVISION
        ),
        "{err_rev}"
    );
    assert!(err_rev.to_string().contains("Upgrade this binary"), "{err_rev}");

    // Forward-compatible SEG3 writer (newer writer_revision, same min_reader_revision) still opens.
    let mut dir_compat = base_dir;
    dir_compat.writer_revision = SEG3_WRITER_REVISION + 5;
    let rd_compat = open(with_raw_footer_bytes(&v3_bytes, &dir_compat.encode_envelope(3).unwrap()))
        .expect("forward-compatible SEG3 footer reads");
    assert_eq!(rd_compat.footer().meta.row_count, 32);
}

fn commit(dir: &Path, coord: &ManifestCoordinator, id: &str) {
    let file = format!("{id}.seg");
    let (meta, _) = write_segment_atomic_with_sidecar(
        dir.join(&file),
        records(8),
        WriterConfig { segment_id: id.into(), ..WriterConfig::default() },
    )
    .unwrap();
    coord.commit_segment(ManifestSegmentEntry::from_meta(&meta, file, TIER_L0), None).unwrap();
}

fn manifest_json(dir: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).unwrap()).unwrap()
}

#[test]
fn r3_11_manifest_version_marks_wal_watermarks_and_newer_manifests_fail_loudly() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let coord = ManifestCoordinator::open(dir).unwrap();
    commit(dir, &coord, "s1");
    coord.checkpoint().unwrap();
    let m = manifest_json(dir);
    assert_eq!(m["version"], json!(MANIFEST_VERSION), "no watermarks yet: v1 readers stay compatible");
    assert!(m["writer_version"].as_u64().unwrap() >= 2);

    // A manifest that holds committed WAL batch watermarks is v2, so a v1 binary (which accepts
    // exactly version 1) refuses it instead of replaying those batches.
    let mut with_marks: SegmentManifest = serde_json::from_value(m.clone()).unwrap();
    with_marks.record_committed_wal_batch(1, 42);
    assert_eq!(with_marks.version, MANIFEST_VERSION_WAL_WATERMARKS);
    with_marks.save_atomic(dir).unwrap();
    assert_eq!(manifest_json(dir)["version"], json!(2));
    let loaded = SegmentManifest::load(dir).unwrap().unwrap();
    assert!(loaded.is_wal_batch_committed(1, 42));
    assert_eq!(loaded.version, 2);

    // Newer than this build: clear error naming the version and asking for an upgrade.
    let mut future = manifest_json(dir);
    future["version"] = json!(MANIFEST_READER_VERSION + 1);
    std::fs::write(dir.join("manifest.json"), serde_json::to_vec(&future).unwrap()).unwrap();
    let err = SegmentManifest::load(dir).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("needs a reader of v3") && msg.contains("Upgrade this binary"), "{msg}");

    // A delta line that needs a newer reader is refused the same way, not taken as a torn tail.
    with_marks.save_atomic(dir).unwrap();
    let delta = json!({
        "generation": with_marks.generation + 1,
        "updated_at_ms": 1,
        "op": { "set_prevalence": { "prevalence_file": "p.snap" } },
        "min_reader_version": MANIFEST_READER_VERSION + 1
    });
    let mut line = serde_json::to_vec(&delta).unwrap();
    line.push(b'\n');
    let mut tail = serde_json::to_vec(&json!({
        "generation": with_marks.generation + 2,
        "updated_at_ms": 2,
        "op": { "set_prevalence": { "prevalence_file": "q.snap" } }
    }))
    .unwrap();
    tail.push(b'\n');
    line.extend_from_slice(&tail);
    std::fs::write(dir.join("manifest.deltas.jsonl"), line).unwrap();
    let msg = format!("{:#}", SegmentManifest::load(dir).unwrap_err());
    assert!(msg.contains("needs manifest reader v3"), "{msg}");
}

#[test]
fn r3_11_first_watermark_commit_upgrades_manifest_json_on_disk_immediately() {
    use nano_spool::storage::live_store::{LiveIngestConfig, LiveIngestPipeline};
    use nano_spool::ingest::EnrichmentGrant;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    // A v1 data dir (as an older binary leaves it).
    {
        let coord = ManifestCoordinator::open(dir).unwrap();
        commit(dir, &coord, "old");
        coord.checkpoint().unwrap();
    }
    assert_eq!(manifest_json(dir)["version"], json!(1));
    let mut cfg = LiveIngestConfig::new(dir);
    cfg.wal_enabled = true;
    cfg.flush_secs = 3600;
    cfg.disk_pressure.high_water_pct = 0;
    cfg.disk_pressure.emergency_pause_pct = 0;
    let (sink, handle) = LiveIngestPipeline::start_fallible(cfg, None, EnrichmentGrant::disabled()).unwrap();
    sink(records(4)).unwrap();
    handle.flush_now().unwrap();
    // The flush commits WAL watermarks; manifest.json itself (not only a delta line that a v1
    // binary would ignore) must now say v2.
    assert_eq!(manifest_json(dir)["version"], json!(2), "{}", manifest_json(dir));
    drop(sink);
    handle.shutdown().unwrap();
    assert_eq!(manifest_json(dir)["version"], json!(2));
}
