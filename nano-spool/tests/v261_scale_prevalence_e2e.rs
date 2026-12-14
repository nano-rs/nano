// SPDX-License-Identifier: AGPL-3.0-or-later

//! End-to-end Multi-VM integration test for v2.6.1 8-kind scale prevalence + disk-backed `.prev`:
//! 1. Multi-VM ingest flusher writes 3 L1 segments spanning all 8 entity kinds (`FileHash`,
//!    `Domain`, `RegisteredDomain`, `DestIp`, `SrcIp`, `WebSrcIp`, `ProcessName`,
//!    `ParentChildProcess`) + 1,350 unique `FileHash`es (> 1,000 RAM cap) to force `.psr` disk
//!    spilling on NVMe while per-kind quotas protect all 7 other kinds.
//! 2. Multi-VM compactor k-way merges `.psr` spill runs + hot RAM into an immutable sorted `.prev`
//!    SSTable and publishes chunked `.zst` parts + CAS `.prev.manifest` alongside `prevalence.snap`.
//! 3. Stateless ingest `PrevalenceSyncLoop` (`.with_disk_cache_dir(...)`) downloads & mmaps `.prev`
//!    and hot-swaps a two-tier `PrevalenceSnapshot` into `IngestEnricher`.
//! 4. `IngestEnricher` stamps all 8 kinds (including spilled disk-only keys!) with fail-closed
//!    tenant isolation.
//! 5. `QueryEngine` Gear-1 `| prevalence` resolves `process.name` and `src_endpoint.ip` (with
//!    `WebSrcIp` fallback!) via the attached `.prev` disk index.
//! 6. Multi-VM GDPR erasure scrubs `.snap`, `.state`, AND `.prev.manifest` + deletes `.zst` parts;
//!    `PrevalenceSyncLoop` drops the local `.prev` mmap on next poll.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use nano_spool::ingest::{EnrichmentGrant, IngestEnricher, PrevalenceBuilder};
use nano_spool::query::{DuckDbConfig, QueryEngine};
use nano_spool::storage::catalog::{
    CompactorGcConfig, DistributedCompactorGc, InMemorySegmentCatalog, SegmentCatalog,
};
use nano_spool::storage::live_store::{
    append_gdpr_erasure_rule, GdprErasureMode, GdprErasureRule, LiveIngestConfig,
    LiveIngestPipeline, LiveOcsfStore,
};
use nano_spool::storage::multivm::{
    MultiVmFlusherConfig, MultiVmIngestFlusher, PrevalenceSyncLoop,
};
use nano_spool::storage::object_store::{InMemoryObjectStore, ObjectStore};
use nano_spool::storage::prevalence_disk::{
    prevalence_disk_manifest_object_key, prevalence_disk_parts_prefix, upload_disk_index_chunked,
    PrevalenceDiskCompactor, PrevalenceDiskIndex, PrevalenceDiskManifest, PrevalenceDiskPart,
    PrevalenceSpillDir, PREVALENCE_DISK_FILE_NAME, PREVALENCE_DISK_VERSION,
};
use nano_spool::storage::writer::{SegmentWriter, WriterConfig};
use nano_spool::storage::{SegmentReader, DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY};
use nano_spool::types::{
    mint_uuidv8, OcsfRecord, OcsfVersion, PrevalenceDiskLookup, PrevalenceEntityKind,
    PrevalenceObservation, RbacScope, SegmentPrevalenceSidecar,
};
use serde_json::json;

fn env_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

struct EnvVarGuard {
    key: &'static str,
    prev: Option<String>,
}

impl EnvVarGuard {
    fn set(key: &'static str, val: &str) -> Self {
        let prev = std::env::var(key).ok();
        std::env::set_var(key, val);
        Self { key, prev }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        match &self.prev {
            Some(v) => std::env::set_var(self.key, v),
            None => std::env::remove_var(self.key),
        }
    }
}

fn make_record(ts: i64, class_uid: u32, seq: u64, payload: serde_json::Value) -> OcsfRecord {
    OcsfRecord {
        id: mint_uuidv8(ts, class_uid, 0, seq),
        class_uid,
        ocsf_version: OcsfVersion::V1_10,
        event_time_ms: ts,
        ingest_time_ms: ts,
        source_type_id: 1,
        source_type: "sysmon".to_string(),
        wire_bytes: 256,
        matched_rule_ids: Vec::new(),
        payload,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v261_multivm_eight_kinds_disk_spill_sync_stamp_query_and_gdpr_clear() {
    let _env_guard_lock = env_lock().lock().await;
    let _max_ent_guard = EnvVarGuard::set("NANO_PREVALENCE_MAX_ENTITIES", "1000");
    let tmp = tempfile::tempdir().unwrap();
    let compactor_scratch = tmp.path().join("compactor_scratch");
    let ingest_cache = tmp.path().join("ingest_prev_disk");
    let ingest_work = tmp.path().join("ingest_work");
    std::fs::create_dir_all(&compactor_scratch).unwrap();
    std::fs::create_dir_all(&ingest_cache).unwrap();
    std::fs::create_dir_all(&ingest_work).unwrap();

    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());

    let base_ts = 1_770_000_000_000i64;
    let tenant = "tenant-v261";

    let mut fcfg = MultiVmFlusherConfig::new("ingest-v261", &ingest_work);
    fcfg.tenant_id = tenant.to_string();
    fcfg.uri_base = "mem://v261".to_string();
    fcfg.wal_enabled = false;
    let flusher =
        MultiVmIngestFlusher::open(fcfg, Arc::clone(&store), Arc::clone(&catalog)).unwrap();

    let target_hash_early = format!("{:064x}", 0x1000u64);
    let target_domain = "c2-beaconing.sub.rare-v261.co.uk";
    let target_reg_domain = "rare-v261.co.uk";
    let target_dst_ip = "198.51.100.42";
    let target_src_ip = "203.0.113.19";
    let target_web_src_ip = "192.0.2.77";
    let target_proc = "evilhelper.exe";
    let target_parent_child = "winword.exe->evilhelper.exe";

    let mut seg_seq = 1u64;
    for seg_idx in 0..3u64 {
        let mut recs = Vec::new();
        let seg_ts = base_ts + (seg_idx as i64) * 60_000;
        let host = format!("wkstn-{seg_idx:02}.corp");
        recs.push(make_record(
            seg_ts,
            1007,
            seg_seq,
            json!({
                "class_uid": 1007,
                "device": { "hostname": host },
                "process": {
                    "name": "C:\\Users\\Public\\EvilHelper.exe",
                    "parent_process": { "name": "C:\\Program Files\\Microsoft Office\\WINWORD.EXE" },
                    "cmd_line": format!("evilhelper.exe --nonce-{seg_idx}"),
                    "file": {
                        "hashes": [{ "algorithm_id": 3, "value": target_hash_early }]
                    }
                },
                "src_endpoint": { "ip": target_src_ip },
                "dst_endpoint": { "ip": target_dst_ip },
                "query": { "hostname": target_domain },
                "metadata": { "version": "1.10.0" }
            }),
        ));
        seg_seq += 1;

        recs.push(make_record(
            seg_ts + 500,
            4002,
            seg_seq,
            json!({
                "class_uid": 4002,
                "device": { "hostname": host },
                "http_request": {
                    "http_method": "GET",
                    "x_forwarded_for": format!("{target_web_src_ip}, 10.0.0.1"),
                    "url": { "hostname": target_domain, "path": format!("/unique/{seg_idx}") }
                },
                "src_endpoint": { "ip": "10.0.0.1" },
                "metadata": { "version": "1.10.0" }
            }),
        ));
        seg_seq += 1;

        // 450 distinct newer FileHashes per segment (1,350 total > 1,000 RAM cap) -> spills to `.psr`!
        for h_i in 0..450u64 {
            let hash_val = format!("{:064x}", 0xA000_0000u64 + seg_idx * 10_000 + h_i);
            recs.push(make_record(
                seg_ts + 1_000 + (h_i as i64),
                1007,
                seg_seq,
                json!({
                    "class_uid": 1007,
                    "device": { "hostname": format!("flood-host-{seg_idx}") },
                    "file": {
                        "hashes": [{ "algorithm_id": 3, "value": hash_val }]
                    },
                    "metadata": { "version": "1.10.0" }
                }),
            ));
            seg_seq += 1;
        }
        flusher.ingest_and_flush(recs).await.unwrap();
    }

    // Cap hot RAM at 1,000 entities in this isolated integration binary so 1,350+ unique keys
    // genuinely spill to `.psr` runs and publish a chunked `.prev.manifest`.
    let mut ccfg = CompactorGcConfig::new("compactor-v261-live", &compactor_scratch)
        .with_prevalence_upload_interval_secs(0);
    ccfg.uri_base = "mem://v261".to_string();
    ccfg.min_segments_to_compact = 2;
    ccfg.prevalence_enabled = true;
    ccfg.prevalence_object_key = DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY.to_string();
    ccfg.orphan_sweep_interval_secs = 0;
    ccfg.orphan_grace_secs = 0;
    let compactor = DistributedCompactorGc::new(ccfg, Arc::clone(&catalog), Arc::clone(&store));

    let rep = compactor.run_cycle(base_ts + 400_000).await.unwrap();
    assert!(rep.acquired_leadership);
    assert_eq!(rep.prevalence_snapshots_uploaded, 1);

    let manifest_key =
        prevalence_disk_manifest_object_key(DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY);
    assert!(
        store.head(&manifest_key).is_ok(),
        "expected chunked .prev.manifest at {manifest_key} after RAM spill"
    );
    let parts_prefix = prevalence_disk_parts_prefix(DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY);
    let parts = store.list_prefix(&parts_prefix).unwrap();
    assert!(
        parts.iter().any(|o| o.key.ends_with(".zst")),
        "expected at least one .zst disk part under {parts_prefix}"
    );

    let prom = compactor.render_prometheus_metrics();
    assert!(prom.contains("nanostore_compactor_prevalence_disk_entries "));
    assert!(prom.contains("nanostore_compactor_prevalence_disk_uploads_total 1"));

    // Stateless ingest pod syncs BOTH `prevalence.snap` AND `.prev.manifest` -> mmaps `.prev`!
    let sync_loop = PrevalenceSyncLoop::new(Arc::clone(&store), "", Duration::from_millis(50))
        .with_disk_cache_dir(&ingest_cache);
    let ingest_builder = Arc::new(Mutex::new(PrevalenceBuilder::new(30)));
    let enricher = Arc::new(IngestEnricher::demo_builtin());
    let _outcome = sync_loop
        .sync_once_into_builder(Arc::clone(&ingest_builder), Some(Arc::clone(&enricher)))
        .await
        .unwrap();

    let installed = enricher
        .prevalence_snapshot()
        .expect("enricher must have hot-swapped two-tier PrevalenceSnapshot");
    let active_disk = installed
        .active_disk_index()
        .expect("PrevalenceSyncLoop must attach mmap .prev disk_index onto PrevalenceSnapshot");
    let disk_entries = active_disk.entry_count();
    assert!(
        disk_entries >= 1_350,
        "disk index must retain ALL spilled + hot keys (>= 1,350), got {disk_entries}"
    );

    // Stamp all 8 kinds on a fresh event via two-tier RAM + mmap `.prev` lookup.
    let first_flood_hash = format!("{:064x}", 0xA000_0000u64);
    let mut spilled_probe = vec![make_record(
        base_ts + 500_000,
        1007,
        9001,
        json!({
            "class_uid": 1007,
            "device": { "hostname": "probe-host" },
            "process": {
                "name": target_proc,
                "parent_process": { "name": "winword.exe" },
                "file": {
                    "hashes": [{ "algorithm_id": 3, "value": target_hash_early }]
                }
            },
            "src_endpoint": { "ip": target_src_ip },
            "dst_endpoint": { "ip": target_dst_ip },
            "query": { "hostname": target_domain },
            "metadata": { "version": "1.10.0" }
        }),
    )];
    enricher.enrich_batch_for_tenant(tenant, &mut spilled_probe, &EnrichmentGrant::all_enabled());
    let p = &spilled_probe[0].payload;
    assert_eq!(p["prevalence_file_hash"], json!(3));
    assert_eq!(p["prevalence_domain"], json!(3));
    assert_eq!(p["prevalence_registered_domain"], json!(3));
    assert_eq!(p["prevalence_dst_ip"], json!(3));
    assert_eq!(p["prevalence_src_ip"], json!(3));
    assert_eq!(p["prevalence_process_name"], json!(3));
    assert_eq!(p["prevalence_parent_child"], json!(3));
    assert_eq!(p["prevalence_min"], json!(3));

    assert_eq!(
        installed
            .lookup_record_for_tenant(tenant, PrevalenceEntityKind::FileHash, &first_flood_hash)
            .map(|r| r.host_count),
        Some(1),
        "spilled flood hash must remain queryable in disk index"
    );
    assert!(
        installed
            .lookup_record_for_tenant("other-tenant", PrevalenceEntityKind::ProcessName, target_proc)
            .is_none(),
        "disk index must fail closed across tenant boundaries"
    );
    assert_eq!(
        installed
            .lookup_record_for_tenant(tenant, PrevalenceEntityKind::WebSrcIp, target_web_src_ip)
            .map(|r| r.host_count),
        Some(3),
    );
    assert_eq!(
        installed
            .lookup_record_for_tenant(
                tenant,
                PrevalenceEntityKind::RegisteredDomain,
                target_reg_domain
            )
            .map(|r| r.host_count),
        Some(3),
    );
    assert_eq!(
        installed
            .lookup_record_for_tenant(
                tenant,
                PrevalenceEntityKind::ParentChildProcess,
                target_parent_child
            )
            .map(|r| r.host_count),
        Some(3),
    );

    // Gear-1 `| prevalence` query against segments using the two-tier snapshot!
    let mut probe_wcfg_1007 = WriterConfig::default();
    probe_wcfg_1007.segment_id = "probe-v261-1007".to_string();
    probe_wcfg_1007.tenant_id = tenant.to_string();
    let (probe_seg_1007, _) = SegmentWriter::write_to_vec(
        vec![make_record(
            base_ts + 600_000,
            1007,
            9002,
            json!({
                "class_uid": 1007,
                "device": { "hostname": "probe-host" },
                "process": { "name": target_proc },
                "src_endpoint": { "ip": target_src_ip },
                "metadata": { "version": "1.10.0" }
            }),
        )],
        probe_wcfg_1007,
    )
    .unwrap();
    let mut probe_wcfg_4002 = WriterConfig::default();
    probe_wcfg_4002.segment_id = "probe-v261-4002".to_string();
    probe_wcfg_4002.tenant_id = tenant.to_string();
    let (probe_seg_4002, _) = SegmentWriter::write_to_vec(
        vec![make_record(
            base_ts + 601_000,
            4002,
            9003,
            json!({
                "class_uid": 4002,
                "device": { "hostname": "probe-waf" },
                "http_request": { "http_method": "GET" },
                "src_endpoint": { "ip": target_web_src_ip },
                "metadata": { "version": "1.10.0" }
            }),
        )],
        probe_wcfg_4002,
    )
    .unwrap();
    let probe_path_1007 = tmp.path().join("probe-v261-1007.seg");
    let probe_path_4002 = tmp.path().join("probe-v261-4002.seg");
    std::fs::write(&probe_path_1007, &probe_seg_1007).unwrap();
    std::fs::write(&probe_path_4002, &probe_seg_4002).unwrap();
    let probe_readers = vec![
        Arc::new(SegmentReader::open_local(&probe_path_1007).unwrap()),
        Arc::new(SegmentReader::open_local(&probe_path_4002).unwrap()),
    ];
    let qeng = QueryEngine::new(DuckDbConfig::default()).with_prevalence_snapshot(installed);
    let rbac = RbacScope::for_tenant_allowlist(tenant, vec![1]);
    let (proc_res, _) = qeng
        .execute_npl(
            r#"class_uid=1007 | prevalence process.name | table prevalence_host_count, prevalence_rarity"#,
            &probe_readers,
            &rbac,
        )
        .unwrap();
    assert_eq!(proc_res.rows.len(), 1);
    assert_eq!(proc_res.rows[0]["prevalence_host_count"], json!(3));
    assert_eq!(proc_res.rows[0]["prevalence_rarity"], json!("rare"));

    // `| prevalence src_endpoint.ip` resolves `SrcIp` on non-web rows and `WebSrcIp` on HTTP/WAF rows!
    let (src_res, _) = qeng
        .execute_npl(
            r#"class_uid=1007 | prevalence src_endpoint.ip | table prevalence_host_count, prevalence_rarity"#,
            &probe_readers,
            &rbac,
        )
        .unwrap();
    assert_eq!(src_res.rows.len(), 1);
    assert_eq!(src_res.rows[0]["prevalence_host_count"], json!(3));

    let (web_res, _) = qeng
        .execute_npl(
            r#"class_uid=4002 | prevalence src_endpoint.ip | table prevalence_host_count, prevalence_rarity"#,
            &probe_readers,
            &rbac,
        )
        .unwrap();
    assert_eq!(web_res.rows.len(), 1);
    assert_eq!(web_res.rows[0]["prevalence_host_count"], json!(3));

    // GDPR erasure scrubs `.prev.manifest` + deletes `.zst` parts, and `PrevalenceSyncLoop` drops
    // the local mmap `.prev` index on next sync!
    let gdpr_rule = GdprErasureRule {
        rule_id: "rule-v261-gdpr".to_string(),
        subject_lengths: Vec::new(),
        tenant_id: tenant.to_string(),
        subject_values: vec![target_dst_ip.to_string()],
        subject_hashes: Vec::new(),
        created_at_ms: base_ts + 700_000,
        mode: GdprErasureMode::DropMatchingRows,
        subject_hash_alg: None,
    };
    let gdpr_res = flusher.gdpr_erase(gdpr_rule).await.unwrap();
    assert_eq!(gdpr_res["complete"], true, "{gdpr_res}");
    let parts_after = store.list_prefix(&parts_prefix).unwrap();
    assert!(
        parts_after.iter().all(|o| !o.key.ends_with(".zst")),
        "GDPR erasure must delete all .zst .prev parts under {parts_prefix}"
    );

    let _ = sync_loop
        .sync_once_into_builder(Arc::clone(&ingest_builder), Some(Arc::clone(&enricher)))
        .await
        .unwrap();
    let post_gdpr = enricher.prevalence_snapshot().unwrap();
    assert!(
        post_gdpr.active_disk_index().is_none(),
        "PrevalenceSyncLoop must drop local mmap .prev disk_index after GDPR scrub"
    );
    assert!(
        post_gdpr
            .lookup_record_for_tenant(tenant, PrevalenceEntityKind::DestIp, target_dst_ip)
            .is_none(),
        "erased IP must be absent from both hot RAM and disk index after GDPR scrub"
    );
}

/// P0 #2 regression: A restarted Multi-VM compactor whose local `prevalence_spill/` (`base.psr` /
/// `run-*.psr`) survived across a GDPR erasure MUST wipe stale spill files on bootstrap and MUST
/// NOT resurrect the erased subject on the next publish cycle!
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v261_compactor_restart_wipes_pre_gdpr_spill_dir_and_never_resurrects() {
    let _env_guard_lock = env_lock().lock().await;
    let _max_ent_guard = EnvVarGuard::set("NANO_PREVALENCE_MAX_ENTITIES", "1000");
    let tmp = tempfile::tempdir().unwrap();
    let compactor_scratch = tmp.path().join("compactor_scratch");
    let ingest_cache = tmp.path().join("ingest_prev_disk");
    let ingest_work = tmp.path().join("ingest_work");
    std::fs::create_dir_all(&compactor_scratch).unwrap();
    std::fs::create_dir_all(&ingest_cache).unwrap();
    std::fs::create_dir_all(&ingest_work).unwrap();

    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
    let base_ts = 1_771_000_000_000i64;
    let tenant = "tenant-p0-2";

    let mut fcfg = MultiVmFlusherConfig::new("ingest-p0-2", &ingest_work);
    fcfg.tenant_id = tenant.to_string();
    fcfg.uri_base = "mem://p0-2".to_string();
    fcfg.wal_enabled = false;
    let flusher =
        MultiVmIngestFlusher::open(fcfg, Arc::clone(&store), Arc::clone(&catalog)).unwrap();

    let erased_hash = format!("{:064x}", 0xDEAD_BEEFu64);
    let mut seq = 1u64;
    for seg_idx in 0..2u64 {
        let seg_ts = base_ts + (seg_idx as i64) * 60_000;
        let mut recs = Vec::new();
        if seg_idx == 0 {
            // Early observation so `erased_hash` is evicted from hot RAM into `.psr` / `.prev`.
            recs.push(make_record(
                seg_ts,
                1007,
                seq,
                json!({
                    "class_uid": 1007,
                    "device": { "hostname": "victim-host" },
                    "file": { "hashes": [{ "algorithm_id": 3, "value": erased_hash }] },
                    "metadata": { "version": "1.10.0" }
                }),
            ));
            seq += 1;
        }
        // 700 distinct hashes per segment (1,400 total > 1,000 min RAM cap) -> spills to `.psr`!
        for i in 0..700u64 {
            let h = format!("{:064x}", 0x5000_0000u64 + seg_idx * 10_000 + i);
            recs.push(make_record(
                seg_ts + 5_000 + (i as i64) * 10,
                1007,
                seq,
                json!({
                    "class_uid": 1007,
                    "device": { "hostname": format!("flood-{seg_idx}") },
                    "file": { "hashes": [{ "algorithm_id": 3, "value": h }] },
                    "metadata": { "version": "1.10.0" }
                }),
            ));
            seq += 1;
        }
        flusher.ingest_and_flush(recs).await.unwrap();
    }

    let make_compactor = |holder: &str| {
        let mut ccfg = CompactorGcConfig::new(holder, &compactor_scratch)
            .with_prevalence_upload_interval_secs(0);
        ccfg.uri_base = "mem://p0-2".to_string();
        ccfg.min_segments_to_compact = 2;
        ccfg.prevalence_enabled = true;
        ccfg.prevalence_object_key = DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY.to_string();
        ccfg.orphan_sweep_interval_secs = 0;
        ccfg.orphan_grace_secs = 0;
        DistributedCompactorGc::new(ccfg, Arc::clone(&catalog), Arc::clone(&store))
    };

    // Compactor #1 spills and publishes `.prev` + local `prevalence_spill/base.psr` +
    // `spill_meta.json`, then crashes (dropped without `release_leadership`, simulating SIGKILL /
    // OOMKill where `emptyDir` / PVC scratch files survive pod container restart!).
    let compactor1 = make_compactor("compactor-boot-1");
    let rep1 = compactor1.run_cycle(base_ts + 300_000).await.unwrap();
    assert!(rep1.acquired_leadership);
    assert_eq!(rep1.prevalence_snapshots_uploaded, 1);
    let spill_base = compactor_scratch.join("prevalence_spill").join("base.psr");
    let spill_meta = compactor_scratch
        .join("prevalence_spill")
        .join("spill_meta.json");
    assert!(
        spill_base.is_file() && spill_meta.is_file(),
        "expected compactor #1 to persist local base.psr and spill_meta.json in scratch_dir"
    );
    drop(compactor1);
    assert!(
        spill_base.is_file(),
        "pre-GDPR base.psr must survive crash on disk before compactor #2 boots"
    );

    // GDPR erasure runs while compactor is restarting: increments erasure_generation and scrubs
    // `.snap`, `.state`, `.prev.manifest`, and `.zst` parts!
    let gdpr_rule = GdprErasureRule {
        rule_id: "rule-p0-2-gdpr".to_string(),
        subject_lengths: Vec::new(),
        tenant_id: tenant.to_string(),
        subject_values: vec![erased_hash.clone()],
        subject_hashes: Vec::new(),
        created_at_ms: base_ts + 600_000,
        mode: GdprErasureMode::DropMatchingRows,
        subject_hash_alg: None,
    };
    let gdpr_res = flusher.gdpr_erase(gdpr_rule).await.unwrap();
    assert_eq!(gdpr_res["complete"], true, "{gdpr_res}");

    // Ingest 2 fresh non-erased segments (>= min_segments_to_compact) so compactor #2 compacts
    // and publishes a new cycle.
    let fresh_domain = "post-gdpr-clean.example.com";
    for j in 0..2u64 {
        flusher
            .ingest_and_flush(vec![make_record(
                base_ts + 700_000 + (j as i64) * 1_000,
                4003,
                seq + j,
                json!({
                    "class_uid": 4003,
                    "device": { "hostname": "clean-host" },
                    "query": { "hostname": fresh_domain },
                    "metadata": { "version": "1.10.0" }
                }),
            )])
            .await
            .unwrap();
    }

    // Compactor #2 restarts on the EXACT SAME `compactor_scratch` containing pre-GDPR `base.psr`.
    let compactor2 = make_compactor("compactor-boot-2");
    let rep2 = compactor2.run_cycle(base_ts + 800_000).await.unwrap();
    assert!(rep2.acquired_leadership);
    assert!(
        !spill_base.exists(),
        "compactor #2 MUST wipe pre-GDPR base.psr on bootstrap (P0 #2)"
    );

    // Verify via PrevalenceSyncLoop that the erased subject is NEVER resurrected in RAM or `.prev`!
    let sync_loop = PrevalenceSyncLoop::new(Arc::clone(&store), "", Duration::from_millis(50))
        .with_disk_cache_dir(&ingest_cache);
    let ingest_builder = Arc::new(Mutex::new(PrevalenceBuilder::new(30)));
    let enricher = Arc::new(IngestEnricher::demo_builtin());
    let _ = sync_loop
        .sync_once_into_builder(Arc::clone(&ingest_builder), Some(Arc::clone(&enricher)))
        .await
        .unwrap();
    let snap = enricher.prevalence_snapshot().unwrap();
    assert!(
        snap.lookup_record_for_tenant(tenant, PrevalenceEntityKind::FileHash, &erased_hash)
            .is_none(),
        "erased subject MUST NEVER be resurrected from surviving compactor prevalence_spill/"
    );
    assert_eq!(
        snap.lookup_record_for_tenant(tenant, PrevalenceEntityKind::Domain, fresh_domain)
            .map(|r| r.host_count),
        Some(1),
        "post-GDPR clean entity must still publish normally"
    );
}

/// P0 #1 regression: Single-VM GDPR erasure of a spilled-only subject (evicted from hot RAM into
/// `prevalence.prev`) while `IngestEnricher` holds an active `.prev` mmap MUST drop the mmap and
/// stop serving the erased subject immediately!
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v261_single_vm_gdpr_drops_live_prev_mmap_for_spilled_only_subject() {
    let _env_guard_lock = env_lock().lock().await;
    let _max_ent_guard = EnvVarGuard::set("NANO_PREVALENCE_MAX_ENTITIES", "1000");
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("singlevm_data");
    std::fs::create_dir_all(&data_dir).unwrap();

    let tenant = "tenant-single-gdpr";
    let base_ts = 1_772_000_000_000i64;
    let enricher = Arc::new(IngestEnricher::demo_builtin());

    let mut cfg = LiveIngestConfig::new(&data_dir);
    cfg.tenant_id = tenant.to_string();
    cfg.flush_rows = 2000;
    cfg.flush_secs = 60;
    cfg.prevalence_publish_secs = Some(0);

    let (sink, handle) = LiveIngestPipeline::start(
        cfg,
        Some(Arc::clone(&enricher)),
        EnrichmentGrant::all_enabled(),
    )
    .unwrap();

    // 1. Ingest early `spilled_target_hash` followed by 1,350 newer flood hashes (> 1,000 min
    //    RAM cap) so `spilled_target_hash` is evicted from hot RAM into `.psr` and compacted into
    //    `prevalence.prev`!
    let spilled_target_hash = format!("{:064x}", 0x1111_2222u64);
    let mut batch = Vec::with_capacity(1_360);
    batch.push(make_record(
        base_ts,
        1007,
        1,
        json!({
            "class_uid": 1007,
            "device": { "hostname": "victim-single-host" },
            "file": { "hashes": [{ "algorithm_id": 3, "value": spilled_target_hash }] },
            "metadata": { "version": "1.10.0" }
        }),
    ));
    for i in 0..1_350u64 {
        let flood_hash = format!("{:064x}", 0x9000_0000u64 + i);
        batch.push(make_record(
            base_ts + 10_000 + (i as i64) * 100,
            1007,
            2 + i,
            json!({
                "class_uid": 1007,
                "device": { "hostname": format!("flood-host-{}", i % 3) },
                "file": { "hashes": [{ "algorithm_id": 3, "value": flood_hash }] },
                "metadata": { "version": "1.10.0" }
            }),
        ));
    }
    sink(batch);
    handle.flush_now().unwrap();

    let pre_snap = enricher
        .prevalence_snapshot()
        .expect("Single-VM pipeline must hot-swap PrevalenceSnapshot into IngestEnricher");
    assert!(
        pre_snap.active_disk_index().is_some(),
        "Single-VM must attach local prevalence.prev mmap after spill"
    );
    assert!(
        pre_snap
            .lookup_for_tenant(tenant, PrevalenceEntityKind::FileHash, &spilled_target_hash)
            .is_none(),
        "test precondition: erased subject must be evicted from hot RAM (spilled-only)"
    );
    assert_eq!(
        pre_snap
            .lookup_record_for_tenant(tenant, PrevalenceEntityKind::FileHash, &spilled_target_hash)
            .map(|r| r.host_count),
        Some(1),
        "test precondition: spilled-only subject must be served via active .prev mmap before GDPR"
    );
    assert!(data_dir.join(PREVALENCE_DISK_FILE_NAME).is_file());

    // 2. Run Single-VM GDPR erasure targeting the spilled-only subject while pipeline is live!
    let rule = GdprErasureRule {
        rule_id: "rule-single-p0-1".to_string(),
        subject_lengths: Vec::new(),
        tenant_id: tenant.to_string(),
        subject_values: vec![spilled_target_hash.clone()],
        subject_hashes: Vec::new(),
        created_at_ms: base_ts + 100_000,
        mode: GdprErasureMode::DropMatchingRows,
        subject_hash_alg: None,
    };
    append_gdpr_erasure_rule(&data_dir, rule.clone()).unwrap();
    let rep =
        LiveOcsfStore::purge_gdpr_erased_segments(handle.manifest_coordinator(), &[rule], 0)
            .unwrap();
    assert!(rep.errors.is_empty(), "GDPR purge errors: {:?}", rep.errors);

    // 3. Assert live `IngestEnricher` IMMEDIATELY dropped its `.prev` mmap and stops serving the
    //    erased spilled-only subject (even though `removed == 0` in hot RAM)!
    assert!(
        !data_dir.join(PREVALENCE_DISK_FILE_NAME).exists(),
        "prevalence.prev must be unlinked on Single-VM GDPR scrub"
    );
    assert!(
        !data_dir.join("prevalence_spill").join("base.psr").exists(),
        "prevalence_spill/base.psr must be wiped on Single-VM GDPR scrub"
    );
    let post_snap = enricher.prevalence_snapshot().unwrap();
    assert!(
        post_snap.active_disk_index().is_none(),
        "live IngestEnricher MUST drop active .prev mmap immediately on GDPR scrub (P0 #1)"
    );
    assert!(
        post_snap
            .lookup_record_for_tenant(tenant, PrevalenceEntityKind::FileHash, &spilled_target_hash)
            .is_none(),
        "erased spilled-only subject must NOT be served from live IngestEnricher after GDPR scrub"
    );

    drop(sink);
    handle.shutdown().unwrap();
}

/// P0 #3 regression: A spilled entity (`host_count = 15` in `.prev`) re-observed later in hot RAM
/// (`host_count = 1`) MUST return merged `host_count >= 15` and original `first_seen_ms` (never
/// shadowed back to `novel = 1`)!
#[test]
fn v261_reappearing_spilled_entity_in_hot_ram_does_not_shadow_prev_count() {
    let tmp = tempfile::tempdir().unwrap();
    let spill_dir = Arc::new(PrevalenceSpillDir::new(tmp.path().join("spill")).unwrap());
    let prev_path = tmp.path().join(PREVALENCE_DISK_FILE_NAME);
    let tenant = "tenant-p0-3";
    let day1_ms = 1_773_000_000_000i64;
    let day2_ms = day1_ms + 86_400_000;
    let day11_ms = day1_ms + 10 * 86_400_000;
    let target_domain = "common-service.internal.corp";

    let mut pb = PrevalenceBuilder::new(30)
        .with_max_entities(40)
        .with_spill_sink(Arc::clone(&spill_dir) as Arc<dyn nano_spool::types::PrevalenceSpillSink>);

    // Day 1: observe `target_domain` on 15 distinct hosts.
    let mut day1_obs = Vec::new();
    for h in 0..15u64 {
        day1_obs.push(PrevalenceObservation {
            kind: PrevalenceEntityKind::Domain,
            value: target_domain.to_string(),
            host_hash: 1_000 + h,
            event_time_ms: day1_ms,
            count: 2,
        });
    }
    pb.fold_sidecar(&SegmentPrevalenceSidecar {
        segment_id: "seg-day1".to_string(),
        tenant_id: tenant.to_string(),
        min_event_time_ms: day1_ms,
        max_event_time_ms: day1_ms,
        observations: day1_obs,
    });

    // Day 2: flood 120 newer multi-event (Tier-1, same tier as `target_domain`, newer timestamp)
    // domains so `target_domain` (older Day 1) evicts out of hot RAM into `.psr`!
    let mut flood_obs = Vec::new();
    for i in 0..120u64 {
        flood_obs.push(PrevalenceObservation {
            kind: PrevalenceEntityKind::Domain,
            value: format!("flood-{i:04}.example.net"),
            host_hash: 2_000,
            event_time_ms: day2_ms + (i as i64) * 1_000,
            count: 2,
        });
    }
    pb.fold_sidecar(&SegmentPrevalenceSidecar {
        segment_id: "seg-day2".to_string(),
        tenant_id: tenant.to_string(),
        min_event_time_ms: day2_ms,
        max_event_time_ms: day2_ms + 120_000,
        observations: flood_obs,
    });
    assert!(
        !pb.contains_entity_key(&(
            tenant.to_string(),
            PrevalenceEntityKind::Domain,
            target_domain.to_string()
        )),
        "test precondition: target_domain must have spilled out of hot RAM"
    );

    // Compact `.psr` + hot RAM into `.prev` (holding `target_domain` with `host_count = 15`).
    let summary = PrevalenceDiskCompactor::compact_to_disk_index(
        &spill_dir,
        pb.export_spill_records(),
        &prev_path,
        30,
        day2_ms + 120_000,
        day2_ms + 120_000,
        0,
    )
    .unwrap();
    assert!(summary.entry_count >= 120);
    let disk_idx: Arc<dyn PrevalenceDiskLookup> =
        Arc::new(PrevalenceDiskIndex::open(&prev_path).unwrap());

    // Day 11: `target_domain` reappears on ONE host -> hot RAM now has an incomplete fragment
    // (`host_count = 1, first_seen_ms = day11_ms`)!
    pb.fold_sidecar(&SegmentPrevalenceSidecar {
        segment_id: "seg-day11".to_string(),
        tenant_id: tenant.to_string(),
        min_event_time_ms: day11_ms,
        max_event_time_ms: day11_ms,
        observations: vec![PrevalenceObservation {
            kind: PrevalenceEntityKind::Domain,
            value: target_domain.to_string(),
            host_hash: 99_999,
            event_time_ms: day11_ms,
            count: 1,
        }],
    });
    let base_snap = pb.build_snapshot("reappear-test", day11_ms);
    assert_eq!(
        base_snap
            .lookup_for_tenant(tenant, PrevalenceEntityKind::Domain, target_domain)
            .map(|r| r.host_count),
        Some(1),
        "test precondition: hot RAM fragment has host_count=1"
    );

    // Verify BOTH static `with_disk_index` AND wait-free `with_shared_disk_index`!
    let snap_static = Arc::new((*base_snap).clone().with_disk_index(Some(Arc::clone(&disk_idx))));
    let slot = Arc::new(arc_swap::ArcSwap::from_pointee(Some(Arc::clone(&disk_idx))));
    let snap_shared = Arc::new((*base_snap).clone().with_shared_disk_index(slot));

    for snap in [snap_static, snap_shared] {
        let merged = snap
            .lookup_record_for_tenant(tenant, PrevalenceEntityKind::Domain, target_domain)
            .expect("merged lookup must find target_domain");
        assert!(
            merged.host_count >= 15,
            "hot-RAM fragment MUST NOT shadow .prev host_count=15 down to {}",
            merged.host_count
        );
        assert_eq!(
            merged.first_seen_ms, day1_ms,
            "merged first_seen_ms must retain earliest Day-1 timestamp"
        );
        assert_eq!(merged.last_seen_ms, day11_ms);
        assert_ne!(merged.rarity_label(), "novel");

        // Verify ingest stamping ALSO stamps `>= 15` instead of `novel = 1`!
        let enricher = IngestEnricher::demo_builtin();
        enricher.hot_swap_prevalence(snap);
        let mut recs = vec![make_record(
            day11_ms + 1_000,
            4003,
            1,
            json!({
                "class_uid": 4003,
                "device": { "hostname": "probe-host" },
                "query": { "hostname": target_domain },
                "metadata": { "version": "1.10.0" }
            }),
        )];
        enricher.enrich_batch_for_tenant(tenant, &mut recs, &EnrichmentGrant::all_enabled());
        let stamped = recs[0].payload["prevalence_domain"].as_u64().unwrap();
        assert!(
            stamped >= 15,
            "ingest enricher must stamp merged prevalence_domain >= 15, got {stamped}"
        );
    }
}

/// P0 #6 regression: An oversized `.prev.manifest` at a higher `erasure_generation` MUST drop any
/// older-generation local `.prev` mmap and unlink local `.prev` files fail-closed!
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v261_oversized_prev_manifest_at_higher_erasure_gen_drops_stale_local_mmap() {
    let _env_guard_lock = env_lock().lock().await;
    let _max_disk_guard = EnvVarGuard::set("NANO_PREVALENCE_DISK_MAX_BYTES", "1048576");
    let tmp = tempfile::tempdir().unwrap();
    let spill_dir = PrevalenceSpillDir::new(tmp.path().join("spill")).unwrap();
    let local_prev = tmp.path().join("gen0.prev");
    let reader_cache = tmp.path().join("reader_cache");
    std::fs::create_dir_all(&reader_cache).unwrap();

    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let tenant = "tenant-p0-6";
    let base_ts = 1_774_000_000_000i64;
    let erased_domain = "gdpr-erased-gen0.example.org";

    // Build and upload a small gen=0 `.prev` disk index containing `erased_domain`.
    let mut pb = PrevalenceBuilder::new(30);
    pb.fold_sidecar(&SegmentPrevalenceSidecar {
        segment_id: "seg-gen0".to_string(),
        tenant_id: tenant.to_string(),
        min_event_time_ms: base_ts,
        max_event_time_ms: base_ts,
        observations: vec![PrevalenceObservation {
            kind: PrevalenceEntityKind::Domain,
            value: erased_domain.to_string(),
            host_hash: 42,
            event_time_ms: base_ts,
            count: 3,
        }],
    });
    PrevalenceDiskCompactor::compact_to_disk_index(
        &spill_dir,
        pb.export_spill_records(),
        &local_prev,
        30,
        base_ts,
        base_ts,
        0,
    )
    .unwrap();
    let (_man_v0, meta_v0) = upload_disk_index_chunked(
        store.as_ref(),
        DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY,
        &local_prev,
        "rev-gen0",
        30,
        base_ts,
        0,
        None,
    )
    .unwrap();

    let sync_loop = PrevalenceSyncLoop::new(Arc::clone(&store), "", Duration::from_millis(50))
        .with_disk_cache_dir(&reader_cache);
    let ingest_builder = Arc::new(Mutex::new(PrevalenceBuilder::new(30)));
    let enricher = Arc::new(IngestEnricher::demo_builtin());

    // Poll 1: syncs gen=0 `.prev` (disk-only, even without `prevalence.snap`!).
    let _ = sync_loop
        .sync_once_into_builder(Arc::clone(&ingest_builder), Some(Arc::clone(&enricher)))
        .await
        .unwrap();
    let snap_gen0 = enricher
        .prevalence_snapshot()
        .expect("disk-only gen=0 snapshot must be installed");
    assert_eq!(
        snap_gen0
            .active_disk_index()
            .expect("gen=0 .prev mmap must be active")
            .erasure_generation(),
        0
    );
    assert_eq!(
        snap_gen0
            .lookup_record_for_tenant(tenant, PrevalenceEntityKind::Domain, erased_domain)
            .map(|r| r.host_count),
        Some(1)
    );

    // Poll 2: Publish an OVERSIZED `.prev.manifest` (> 1 MiB cap) at `erasure_generation = 1`!
    let manifest_key =
        prevalence_disk_manifest_object_key(DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY);
    let parts_prefix = prevalence_disk_parts_prefix(DEFAULT_MULTI_VM_PREVALENCE_OBJECT_KEY);
    let oversized_bytes = 50 * 1024 * 1024u64; // 50 MiB > 1 MiB cap
    let oversized_manifest = PrevalenceDiskManifest {
        version: PREVALENCE_DISK_VERSION,
        revision: "rev-gen1-oversized".to_string(),
        built_at_ms: base_ts + 60_000,
        window_days: 30,
        erasure_generation: 1,
        entry_count: 500_000,
        kind_counts: [500_000, 0, 0, 0, 0, 0, 0, 0],
        uncompressed_bytes: oversized_bytes,
        file_sha256: "c".repeat(64),
        parts: vec![PrevalenceDiskPart {
            key: format!("{parts_prefix}rev-gen1-oversized/part-0000.zst"),
            compressed_bytes: 10 * 1024 * 1024,
            uncompressed_bytes: oversized_bytes,
            sha256: "d".repeat(64),
        }],
    };
    let manifest_json = serde_json::to_vec(&oversized_manifest).unwrap();
    store
        .put_if_match(&manifest_key, &manifest_json, Some(&meta_v0.etag))
        .unwrap();

    let _ = sync_loop
        .sync_once_into_builder(Arc::clone(&ingest_builder), Some(Arc::clone(&enricher)))
        .await
        .unwrap();
    let snap_gen1 = enricher.prevalence_snapshot().unwrap();
    assert!(
        snap_gen1.active_disk_index().is_none(),
        "oversized manifest at higher erasure_generation MUST drop older local .prev mmap fail-closed (P0 #6)"
    );
    assert!(
        snap_gen1
            .lookup_record_for_tenant(tenant, PrevalenceEntityKind::Domain, erased_domain)
            .is_none(),
        "pre-GDPR gen=0 entity MUST NOT remain queryable after oversized gen=1 manifest"
    );
    let remaining_prev: Vec<_> = std::fs::read_dir(&reader_cache)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".prev"))
        .collect();
    assert!(
        remaining_prev.is_empty(),
        "local .prev files must be unlinked on oversized higher-gen drop, found: {remaining_prev:?}"
    );
}
