// SPDX-License-Identifier: AGPL-3.0-or-later

//! A small on-disk nano/spool store for tests that need to choose arrival times and segments.

use std::path::PathBuf;
use std::sync::Arc;

use nano_spool::ingest::deterministic_source_type_id;
use nano_spool::storage::{
    write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, WriterConfig,
};
use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
use serde_json::{json, Value};

pub(crate) struct NanoTestStore {
    pub dir: PathBuf,
    tenant: &'static str,
    seq: u64,
}

impl NanoTestStore {
    pub fn new(tenant: &'static str) -> Self {
        let dir = std::env::temp_dir().join(format!("nano_b15_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir, tenant, seq: 0 }
    }

    pub fn record(
        &mut self,
        class_uid: u32,
        source_type: &str,
        event_ms: i64,
        arrival_ms: i64,
        payload: Value,
    ) -> OcsfRecord {
        self.seq += 1;
        let source_type_id = deterministic_source_type_id(source_type);
        OcsfRecord {
            id: mint_uuidv8(event_ms, class_uid, source_type_id, self.seq),
            event_time_ms: event_ms,
            ingest_time_ms: arrival_ms,
            class_uid,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id,
            source_type: source_type.to_string(),
            wire_bytes: 128,
            payload,
            matched_rule_ids: Vec::new(),
        }
    }

    /// A failed logon of `user`.
    pub fn logon(&mut self, user: &str, event_ms: i64, arrival_ms: i64) -> OcsfRecord {
        let payload = json!({
            "class_uid": 3002, "status_id": 2, "time": event_ms, "user": { "name": user },
        });
        self.record(3002, "windows_security", event_ms, arrival_ms, payload)
    }

    /// Write `records` as one segment.
    pub fn put(&self, name: &str, tier: &str, records: Vec<OcsfRecord>) {
        let coord = ManifestCoordinator::open(&self.dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &self.dir.join(format!("{name}.seg")),
            records,
            WriterConfig {
                segment_id: name.to_string(),
                tenant_id: self.tenant.to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, format!("{name}.seg"), tier),
                None,
            )
            .unwrap();
    }

    pub fn open(&self) -> Arc<nanosiem_search::NanoOcsfBackend> {
        Arc::new(nanosiem_search::NanoOcsfBackend::open(&self.dir).unwrap())
    }
}

impl Drop for NanoTestStore {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
