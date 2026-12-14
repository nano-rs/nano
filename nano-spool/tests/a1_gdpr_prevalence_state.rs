// SPDX-License-Identifier: AGPL-3.0-or-later

//! Lane A1 (P0-1): GDPR erasure must scrub the lossless prevalence builder state
//! (`prevalence.snap.state` on Single-VM, `<snapshot key>.state` in the Multi-VM object store),
//! not just the snapshot, and no restart may resurrect an erased subject from it.

use nano_spool::ingest::enrich::{DecodedPrevalenceState, PREVALENCE_BUILDER_STATE_SUFFIX};
use nano_spool::ingest::{EnrichmentGrant, PrevalenceBuilder};
use nano_spool::storage::catalog::{
    CompactorGcConfig, DistributedCompactorGc, InMemorySegmentCatalog, SegmentCatalog,
};
use nano_spool::storage::live_store::{
    decode_prevalence_snapshot_bytes, load_prevalence_snapshot, prevalence_state_file_name,
    save_gdpr_erasure_rules, GdprErasureMode, GdprErasureRule, LiveIngestConfig,
    LiveIngestPipeline, LiveOcsfStore,
};
use nano_spool::storage::multivm::{MultiVmFlusherConfig, MultiVmIngestFlusher};
use nano_spool::storage::object_store::{InMemoryObjectStore, ObjectStore};
use nano_spool::storage::DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY;
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, PrevalenceEntityKind};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

const TENANT: &str = "tenant-a1-gdpr";
const IP: &str = "44.203.77.91";
const OTHER_IP: &str = "52.10.20.30";

fn watchdog(secs: u64) {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(secs));
        eprintln!("A1 watchdog: test exceeded {secs}s, aborting");
        std::process::abort();
    });
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn net_rec(ts: i64, seed: u64, ip: &str) -> OcsfRecord {
    let payload = json!({
        "class_uid": 4001, "category_uid": 4, "activity_id": 1, "time": ts,
        "device": { "hostname": format!("host-{}", seed % 5) },
        "dst_endpoint": { "ip": ip },
        "metadata": { "version": "1.10.0" }
    });
    let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
    OcsfRecord {
        id: mint_uuidv8(ts, 4001, 1, seed),
        event_time_ms: ts,
        ingest_time_ms: ts,
        class_uid: 4001,
        ocsf_version: OcsfVersion::V1_10,
        source_type_id: 12,
        source_type: "a1_net".to_string(),
        payload,
        wire_bytes,
        matched_rule_ids: Vec::new(),
    }
}

fn erase_rule(tenant: &str) -> GdprErasureRule {
    GdprErasureRule {
        rule_id: String::new(),
        subject_lengths: Vec::new(),
        tenant_id: tenant.to_string(),
        subject_values: vec![IP.to_string()],
        subject_hashes: vec![],
        created_at_ms: 0,
        mode: GdprErasureMode::DropMatchingRows,
        subject_hash_alg: None,
    }
}

/// Seed a fresh builder from a state blob exactly like a restart does and probe it.
fn state_lists(bytes: &[u8], tenant: &str, ip: &str) -> bool {
    let mut pb = PrevalenceBuilder::new(30);
    pb.seed_from_state_bytes(bytes).expect("state decodes");
    pb.build_snapshot("probe", now_ms())
        .lookup_for_tenant(tenant, PrevalenceEntityKind::DestIp, ip)
        .is_some()
}

fn pipe_cfg(dir: &Path) -> LiveIngestConfig {
    let mut cfg = LiveIngestConfig::new(dir);
    cfg.tenant_id = TENANT.to_string();
    cfg.flush_rows = 1_000_000;
    cfg.flush_secs = 3600;
    cfg.wal_enabled = true;
    cfg.compact_threshold = 0;
    cfg.l2_compact_threshold = 0;
    cfg.retention_days = 0;
    cfg.gc_grace_secs = 0;
    cfg.disk_pressure.high_water_pct = 0;
    cfg.disk_pressure.emergency_pause_pct = 0;
    cfg
}

#[test]
fn a1_single_vm_gdpr_scrubs_state_and_restart_never_resurrects() {
    watchdog(240);
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("data");
    fs::create_dir_all(&dir).unwrap();
    let state_path = dir.join(prevalence_state_file_name());

    let (sink, handle) =
        LiveIngestPipeline::start_fallible(pipe_cfg(&dir), None, EnrichmentGrant::disabled()).unwrap();
    let coord = Arc::clone(handle.manifest_coordinator());
    let ts = now_ms() - 60_000;
    let mut recs: Vec<OcsfRecord> = (0..20).map(|i| net_rec(ts + i as i64, i, IP)).collect();
    recs.extend((20..40).map(|i| net_rec(ts + i as i64, i, OTHER_IP)));
    sink(recs).unwrap();
    handle.flush_now().unwrap();
    let before = fs::read(&state_path).expect("Single-VM publishes the lossless state next to the snapshot");
    assert!(state_lists(&before, TENANT, IP), "setup: the state must hold the subject");

    let rules = vec![erase_rule(TENANT)];
    save_gdpr_erasure_rules(&dir, &rules).unwrap();
    let rep = LiveOcsfStore::purge_gdpr_erased_segments(&coord, &rules, 0).unwrap();
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);
    let _ = handle.flush_now();
    drop(sink);
    handle.shutdown().unwrap();

    let after = fs::read(&state_path).unwrap();
    assert!(!state_lists(&after, TENANT, IP), "GDPR erasure left the subject in prevalence.snap.state");
    assert!(state_lists(&after, TENANT, OTHER_IP), "unrelated prevalence must survive");

    // Restart (seeds from the state), ingest unrelated traffic, publish: still no subject.
    let (sink, handle) =
        LiveIngestPipeline::start_fallible(pipe_cfg(&dir), None, EnrichmentGrant::disabled()).unwrap();
    let ts2 = now_ms() - 30_000;
    sink((40..45).map(|i| net_rec(ts2 + i as i64, i, OTHER_IP)).collect()).unwrap();
    handle.flush_now().unwrap();
    drop(sink);
    handle.shutdown().unwrap();
    let state = fs::read(&state_path).unwrap();
    assert!(!state_lists(&state, TENANT, IP), "restart resurrected the erased subject in .state");
    let snap = load_prevalence_snapshot(dir.join("prevalence.snap")).unwrap();
    assert!(
        snap.lookup_for_tenant(TENANT, PrevalenceEntityKind::DestIp, IP).is_none(),
        "restart resurrected the erased subject in prevalence.snap"
    );
    assert!(snap.lookup_for_tenant(TENANT, PrevalenceEntityKind::DestIp, OTHER_IP).is_some());
    assert!(DecodedPrevalenceState::decode(&state).unwrap().is_current_for(Some(&snap)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a1_multivm_gdpr_scrubs_state_and_compactor_never_resurrects() {
    watchdog(240);
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
    let node_dir = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let mut cfg = MultiVmFlusherConfig::new("ingest-a1", node_dir.path());
    cfg.uri_base = "rustfs://nanostore".into();
    let node = MultiVmIngestFlusher::open(cfg, Arc::clone(&store), Arc::clone(&catalog)).unwrap();
    let ts = now_ms() - 120_000;
    for batch in 0..2u64 {
        node.ingest_and_flush(
            (0..4)
                .map(|i| net_rec(ts + (batch * 10 + i) as i64, batch * 10 + i, if i % 2 == 0 { IP } else { OTHER_IP }))
                .collect(),
        )
        .await
        .unwrap();
    }

    let compactor = |id: &str| {
        let mut c = CompactorGcConfig::new(id, scratch.path()).with_prevalence_upload_interval_secs(0);
        c.uri_base = "rustfs://nanostore".into();
        c.min_segments_to_compact = 2;
        c.orphan_sweep_interval_secs = 0;
        DistributedCompactorGc::new(c, Arc::clone(&catalog), Arc::clone(&store))
    };
    let comp = compactor("compactor-a1");
    let rep = comp.run_cycle(now_ms()).await.unwrap();
    assert_eq!(rep.prevalence_snapshots_uploaded, 1, "setup: compactor publishes prevalence");
    let state_key = format!("{DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY}{PREVALENCE_BUILDER_STATE_SUFFIX}");
    assert!(state_lists(&store.get_all(&state_key).unwrap(), "default", IP), "setup: .state holds the subject");

    let res = node.gdpr_erase(erase_rule("default")).await.unwrap();
    assert_eq!(res["complete"], true, "{res}");
    assert!(
        !state_lists(&store.get_all(&state_key).unwrap(), "default", IP),
        "gdpr_erase left the subject in the shared .state (compactor restart would resurrect it)"
    );
    assert!(state_lists(&store.get_all(&state_key).unwrap(), "default", OTHER_IP));

    let remote_has_subject = || {
        let snap = decode_prevalence_snapshot_bytes(&store.get_all(DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY).unwrap()).unwrap();
        snap.lookup_for_tenant("default", PrevalenceEntityKind::DestIp, IP).is_some()
            || state_lists(&store.get_all(&state_key).unwrap(), "default", IP)
    };

    // The still-running compactor (subject in memory) folds new traffic and publishes again.
    for batch in 2..4u64 {
        node.ingest_and_flush((0..2).map(|i| net_rec(ts + (batch * 10 + i) as i64, batch * 10 + i, OTHER_IP)).collect())
            .await
            .unwrap();
    }
    for _ in 0..2 {
        comp.run_cycle(now_ms()).await.unwrap();
        assert!(!remote_has_subject(), "running compactor re-published the erased subject");
    }

    // Restarted compactor (seeds from .state).
    drop(comp);
    for batch in 4..6u64 {
        node.ingest_and_flush((0..2).map(|i| net_rec(ts + (batch * 10 + i) as i64, batch * 10 + i, OTHER_IP)).collect())
            .await
            .unwrap();
    }
    let comp2 = compactor("compactor-a1b");
    for _ in 0..2 {
        comp2.run_cycle(now_ms()).await.unwrap();
        assert!(!remote_has_subject(), "restarted compactor resurrected the erased subject");
    }
    let snap = decode_prevalence_snapshot_bytes(&store.get_all(DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY).unwrap()).unwrap();
    assert!(snap.lookup_for_tenant("default", PrevalenceEntityKind::DestIp, OTHER_IP).is_some());
}
