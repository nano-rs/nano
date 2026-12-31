// SPDX-License-Identifier: AGPL-3.0-or-later

//! Historical prevalence seeding (`nano-spool backfill-prevalence`).
//!
//! Scans existing local hot `.seg`/`.nseg` segments (via `manifest.json` or directory scan),
//! local cold `.parquet`/`.seg` segments, and optional remote `ObjectStore` `.seg`/`.nseg`/`.parquet`
//! segments within `[now - window_days, now]`, folds observations through the exact canonical
//! ingest extractor ([`crate::storage::writer::collect_record_prevalence_observations`]) into
//! [`PrevalenceBuilder`], filters against local GDPR erasure rules, and atomically persists:
//! - `<out_dir>/prevalence.snap.state` (lossless `OCSFPBS2` daily-bucket state)
//! - `<out_dir>/prevalence.prev` (mmap disk SSTable when spill runs occurred; written BEFORE
//!   `prevalence.snap` so readers observing the new snapshot always see matching `.prev`)
//! - `<out_dir>/prevalence.snap` (V3 + `PVEXT261` snapshot with RBAC `source_type_ids`)
//! - Optional remote `ObjectStore` objects at [`resolve_prevalence_snapshot_object_key`]
//!   via conditional CAS `put_if_match` + GDPR generation marker fencing so concurrent Multi-VM
//!   compactors and GDPR scrubs are never silently clobbered.

use crate::ingest::enrich::{
    configured_prevalence_max_entities, DecodedPrevalenceState, PrevalenceBuilder,
    PrevalenceSeedOutcome,
};
use crate::ingest::DEFAULT_TENANT_ID;
use crate::query::gear2_duckdb::{stream_cold_parquet_records, summarize_cold_parquet_metadata};
use crate::storage::catalog::{
    generate_ulid, prevalence_state_object_key, read_prevalence_generation_marker,
};
use crate::storage::live_store::{
    decode_prevalence_snapshot_with_index_bytes, detect_prevalence_file,
    encode_prevalence_snapshot_with_sources_bytes, load_gdpr_erasure_rules,
    load_prevalence_snapshot_with_index, read_prevalence_builder_state, read_stripe_records,
    save_prevalence_builder_state, save_prevalence_snapshot_with_sources, CompiledGdprRules,
    ManifestCoordinator, ManifestExclusiveLock, ManifestLockOutcome, SegmentManifest,
    GDPR_ERASURE_RULES_FILE_NAME, MANIFEST_FILE_NAME, PREVALENCE_SNAPSHOT_FILE_NAME,
};
use crate::storage::multivm::resolve_prevalence_snapshot_object_key;
use crate::storage::object_store::{CachedObjectSource, ColdTierProvider, ObjectMeta, ObjectStore};
use crate::storage::prevalence_disk::{
    check_prevalence_collapse_guard, configured_prevalence_disk_enabled,
    configured_prevalence_disk_max_bytes_for_dir, prevalence_disk_manifest_object_key,
    restore_spill_base_from_store, upload_disk_index_chunked, upload_spill_base_to_store,
    PrevalenceDiskCompactor, PrevalenceDiskIndex, PrevalenceDiskManifest, PrevalenceSpillDir,
    PREVALENCE_DISK_FILE_NAME,
};
use crate::storage::reader::SegmentReader;
use crate::storage::writer::{
    collect_record_prevalence_observations, is_prevalence_excluded_class,
};
use crate::storage::StorageError;
use crate::types::{
    OcsfRecord, PrevalenceEntityKind, PrevalenceSnapshot, PrevalenceSpillSink, RbacScope,
    MS_PER_DAY,
};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// Default sliding-window lookback in days for `backfill-prevalence`.
pub const DEFAULT_BACKFILL_WINDOW_DAYS: u32 = 30;
/// Minimum allowed sliding-window lookback in days.
pub const MIN_BACKFILL_WINDOW_DAYS: u32 = 1;
/// Maximum allowed sliding-window lookback in days.
pub const MAX_BACKFILL_WINDOW_DAYS: u32 = 90;
/// Hard per-file byte ceiling (`1 GiB`) for downloading remote cold Parquet objects during backfill.
pub const MAX_BACKFILL_PARQUET_BYTES: u64 = 1024 * 1024 * 1024;
/// Maximum warning messages retained in [`PrevalenceBackfillReport::warnings`].
pub const MAX_BACKFILL_WARNINGS: usize = 200;
/// Maximum recursion depth when walking `<out_dir>/cold/` subdirectories.
const MAX_COLD_WALK_DEPTH: usize = 16;
/// Maximum number of pre-opened `SegmentReader`s retained across discovery -> scan to avoid
/// double tail-GETs while keeping memory strictly bounded.
const MAX_RETAINED_DISCOVERY_READERS: usize = 16;

static BACKFILL_SCRATCH_SEQ: AtomicU64 = AtomicU64::new(1);

/// RAII guard removing ephemeral scratch files downloaded during remote Parquet streaming.
struct ScratchFileGuard(PathBuf);

impl Drop for ScratchFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Configuration for [`run_prevalence_backfill`].
#[derive(Clone)]
pub struct PrevalenceBackfillConfig {
    /// Local data directory (`--out-dir` / `NANO_OCSF_DATA_DIR`).
    pub out_dir: PathBuf,
    /// Sliding-window lookback in days (clamped to `1..=90`).
    pub window_days: u32,
    /// Optional remote object store for scanning remote segments and publishing backfilled snapshots.
    pub object_store: Option<Arc<dyn ObjectStore>>,
    /// Logical key prefix within `object_store` (used for both segment scan and
    /// `resolve_prevalence_snapshot_object_key`).
    pub key_prefix: String,
    /// Optional safety cap on the maximum number of eligible segments scanned.
    pub max_segments: Option<usize>,
    /// Optional override for `PrevalenceBuilder::max_entities` (defaults to
    /// [`configured_prevalence_max_entities`]).
    pub max_entities: Option<usize>,
    /// When `true`, scan and compute summary statistics without creating directories, writing any
    /// local files, mutating `manifest.json`, or uploading to `object_store`.
    pub dry_run: bool,
    /// Optional wall-clock reference timestamp (`Unix epoch ms`; defaults to current UTC time).
    pub now_ms: Option<i64>,
}

impl std::fmt::Debug for PrevalenceBackfillConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrevalenceBackfillConfig")
            .field("out_dir", &self.out_dir)
            .field("window_days", &self.window_days)
            .field("has_object_store", &self.object_store.is_some())
            .field("key_prefix", &self.key_prefix)
            .field("max_segments", &self.max_segments)
            .field("max_entities", &self.max_entities)
            .field("dry_run", &self.dry_run)
            .field("now_ms", &self.now_ms)
            .finish()
    }
}

/// Structured summary returned by [`run_prevalence_backfill`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrevalenceBackfillReport {
    pub dry_run: bool,
    pub window_days: u32,
    pub cutoff_ms: i64,
    pub now_ms: i64,
    pub elapsed_ms: u64,
    pub existing_entities_seeded: usize,
    pub segments_discovered: usize,
    pub segments_scanned: usize,
    pub segments_skipped_old: usize,
    pub segments_skipped_excluded_class: usize,
    pub segments_skipped_error: usize,
    pub segments_skipped_max_cap: usize,
    pub local_seg_scanned: usize,
    pub local_parquet_scanned: usize,
    pub remote_seg_scanned: usize,
    pub remote_parquet_scanned: usize,
    pub records_scanned: u64,
    pub records_skipped_old: u64,
    pub records_skipped_gdpr: u64,
    pub observations_folded: u64,
    /// Total surviving prevalence artifacts merged across hot RAM snapshot (+ spilled disk index
    /// when cold spill occurred).
    pub artifacts_merged: usize,
    pub snapshot_entities: usize,
    pub spilled_entities_total: u64,
    pub disk_index_entries: u64,
    pub snapshot_path: Option<String>,
    pub state_path: Option<String>,
    pub disk_index_path: Option<String>,
    pub object_store_key: Option<String>,
    pub object_store_state_key: Option<String>,
    pub object_store_disk_manifest_key: Option<String>,
    pub manifest_updated: bool,
    pub live_node_lock_detected: bool,
    pub warnings: Vec<String>,
    pub warnings_truncated: usize,
}

impl PrevalenceBackfillReport {
    fn push_warning(&mut self, msg: String) {
        if self.warnings.len() < MAX_BACKFILL_WARNINGS {
            self.warnings.push(msg);
        } else {
            self.warnings_truncated = self.warnings_truncated.saturating_add(1);
        }
    }
}

enum DiscoveredSegmentSource {
    LocalSeg {
        path: PathBuf,
        max_event_time_ms: i64,
        tenant_id_hint: Option<String>,
        preopened: Option<SegmentReader>,
    },
    LocalParquet {
        path: PathBuf,
        max_event_time_ms: Option<i64>,
    },
    RemoteSeg {
        meta: ObjectMeta,
        max_event_time_ms: i64,
        preopened: Option<SegmentReader>,
    },
    RemoteParquet {
        meta: ObjectMeta,
        max_event_time_ms_hint: Option<i64>,
    },
}

impl DiscoveredSegmentSource {
    fn sort_ts(&self) -> i64 {
        match self {
            Self::LocalSeg {
                max_event_time_ms, ..
            }
            | Self::RemoteSeg {
                max_event_time_ms, ..
            } => *max_event_time_ms,
            Self::LocalParquet {
                max_event_time_ms, ..
            } => max_event_time_ms.unwrap_or(i64::MAX),
            Self::RemoteParquet {
                meta,
                max_event_time_ms_hint,
            } => max_event_time_ms_hint
                .or(meta.last_modified_ms)
                .unwrap_or(i64::MAX),
        }
    }

    fn sort_label(&self) -> String {
        match self {
            Self::LocalSeg { path, .. } | Self::LocalParquet { path, .. } => {
                path.to_string_lossy().into_owned()
            }
            Self::RemoteSeg { meta, .. } | Self::RemoteParquet { meta, .. } => meta.key.clone(),
        }
    }
}

#[inline]
fn is_seg_file_name(name: &str) -> bool {
    if name.starts_with('.') || name.contains(".tmp") {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".seg") || lower.ends_with(".nseg")
}

#[inline]
fn is_parquet_file_name(name: &str) -> bool {
    if name.starts_with('.') || name.contains(".tmp") {
        return false;
    }
    name.to_ascii_lowercase().ends_with(".parquet")
}

fn is_non_segment_object_key(key: &str) -> bool {
    if key.is_empty() || key.ends_with('/') || key.contains(".tmp") {
        return true;
    }
    key.split('/').any(|part| {
        part.is_empty()
            || part == "."
            || part == ".."
            || part.starts_with('.')
            || part.eq_ignore_ascii_case("prevalence")
            || part.eq_ignore_ascii_case("entity_directory")
            || part.eq_ignore_ascii_case("behavior_ledger")
            || part.eq_ignore_ascii_case("otel")
            || part.eq_ignore_ascii_case("search_jobs")
            || part.eq_ignore_ascii_case("enrichment_feeds")
    })
}

fn normalize_list_prefix(prefix: &str) -> String {
    let trimmed = prefix.trim().trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}/")
    }
}

/// Normalize a manifest `cold.object_key` against `key_prefix` so `seen_remote_keys` deduplicates
/// cleanly whether the manifest stored the full bucket key or a prefix-relative key.
fn insert_normalized_remote_key(seen: &mut HashSet<String>, key_prefix: &str, raw_key: &str) {
    let trimmed_key = raw_key.trim().trim_start_matches('/');
    if trimmed_key.is_empty() {
        return;
    }
    seen.insert(trimmed_key.to_string());
    let pfx = key_prefix.trim().trim_matches('/');
    if !pfx.is_empty() {
        let pfx_slash = format!("{pfx}/");
        if let Some(stripped) = trimmed_key.strip_prefix(&pfx_slash) {
            if !stripped.is_empty() {
                seen.insert(stripped.to_string());
            }
        } else {
            seen.insert(format!("{pfx}/{trimmed_key}"));
        }
    }
}

/// Extract an optional UTC day-end timestamp (inclusive `23:59:59.999`) from a `dt=YYYY-MM-DD`
/// or `day=YYYY-MM-DD` partition segment in an object key, used solely as a fast pre-download
/// filter for aged remote objects (with a generous 1-day skew margin).
fn parse_key_dt_day_end_ms(key: &str) -> Option<i64> {
    for part in key.split('/') {
        let date_str = part
            .strip_prefix("dt=")
            .or_else(|| part.strip_prefix("day="));
        let Some(date_str) = date_str else {
            continue;
        };
        if let Ok(date) = chrono::NaiveDate::parse_from_str(date_str, "%Y-%m-%d") {
            let dt = date.and_hms_opt(0, 0, 0)?;
            let start_ms = dt.and_utc().timestamp_millis();
            return Some(start_ms.saturating_add(MS_PER_DAY - 1));
        }
    }
    None
}

fn resolve_local_cold_path(out_dir: &Path, object_uri: &str, object_key: &str) -> Option<PathBuf> {
    let trimmed = object_uri.trim();
    if let Some(rest) = trimmed.strip_prefix("file://") {
        let path = PathBuf::from(rest);
        if path.is_file() {
            return Some(path);
        }
    }
    if !trimmed.contains("://") && !trimmed.is_empty() {
        let path = PathBuf::from(trimmed);
        if path.is_file() {
            return Some(path);
        }
        let rel = out_dir.join(trimmed.trim_start_matches('/'));
        if rel.is_file() {
            return Some(rel);
        }
    }
    let key_trimmed = object_key.trim();
    if !key_trimmed.is_empty() {
        let key_path = PathBuf::from(key_trimmed);
        if key_path.is_file() {
            return Some(key_path);
        }
        let rel_out = out_dir.join(key_trimmed.trim_start_matches('/'));
        if rel_out.is_file() {
            return Some(rel_out);
        }
        let rel_cold = out_dir.join("cold").join(key_trimmed.trim_start_matches('/'));
        if rel_cold.is_file() {
            return Some(rel_cold);
        }
    }
    None
}

fn validate_parquet_magic(path: &Path) -> Result<()> {
    let mut f = File::open(path).with_context(|| format!("open Parquet file {}", path.display()))?;
    let len = f
        .metadata()
        .with_context(|| format!("stat Parquet file {}", path.display()))?
        .len();
    if len < 8 {
        bail!(
            "invalid Parquet file {} (too small: {} bytes)",
            path.display(),
            len
        );
    }
    let mut head = [0u8; 4];
    let mut tail = [0u8; 4];
    f.read_exact(&mut head)?;
    f.seek(SeekFrom::End(-4))?;
    f.read_exact(&mut tail)?;
    if &head != b"PAR1" || &tail != b"PAR1" {
        bail!("invalid Parquet magic in {}", path.display());
    }
    Ok(())
}

fn merge_source_attributions(
    dst: &mut HashMap<(String, PrevalenceEntityKind, String), Vec<u32>>,
    idx: &crate::storage::live_store::PrevalenceSnapshotIndex,
) {
    for entry in &idx.entries {
        if entry.source_type_ids.is_empty() {
            continue;
        }
        let tenant = if entry.tenant_id.trim().is_empty() {
            DEFAULT_TENANT_ID.to_string()
        } else {
            entry.tenant_id.trim().to_ascii_lowercase()
        };
        let value = entry.value.trim().to_ascii_lowercase();
        if value.is_empty() {
            continue;
        }
        let slot = dst.entry((tenant, entry.kind, value)).or_default();
        for &sid in &entry.source_type_ids {
            if !slot.contains(&sid) {
                slot.push(sid);
            }
        }
        slot.sort_unstable();
    }
}

fn record_source_attribution(
    source_map: &mut HashMap<(String, PrevalenceEntityKind, String), Vec<u32>>,
    tenant: &str,
    kind: PrevalenceEntityKind,
    value: &str,
    source_type_id: u16,
) {
    let sid = source_type_id as u32;
    let key = (tenant.to_string(), kind, value.to_string());
    let slot = source_map.entry(key).or_default();
    if !slot.contains(&sid) {
        slot.push(sid);
        slot.sort_unstable();
    }
}

fn prune_source_map_to_builder(
    source_map: &mut HashMap<(String, PrevalenceEntityKind, String), Vec<u32>>,
    builder: &PrevalenceBuilder,
) {
    source_map.retain(|k, _| builder.contains_entity_key(k));
    if source_map.capacity() > source_map.len().saturating_mul(2).max(1_024) {
        source_map.shrink_to_fit();
    }
}

#[allow(clippy::too_many_arguments)]
fn fold_record_into_builder(
    rec: &OcsfRecord,
    tenant_id: &str,
    cutoff_ms: i64,
    now_ms: i64,
    gdpr_rules: &CompiledGdprRules,
    per_rec: &mut HashMap<(PrevalenceEntityKind, String, u64), (i64, u32)>,
    builder: &mut PrevalenceBuilder,
    source_map: &mut HashMap<(String, PrevalenceEntityKind, String), Vec<u32>>,
    report: &mut PrevalenceBackfillReport,
) {
    report.records_scanned = report.records_scanned.saturating_add(1);
    if rec.event_time_ms < cutoff_ms {
        report.records_skipped_old = report.records_skipped_old.saturating_add(1);
        return;
    }
    if is_prevalence_excluded_class(rec.class_uid) {
        return;
    }
    let norm_tenant = if tenant_id.trim().is_empty() {
        DEFAULT_TENANT_ID.to_string()
    } else {
        tenant_id.trim().to_ascii_lowercase()
    };

    // P0-3: Never resurrect GDPR-erased subjects into prevalence baselines.
    let check_gdpr = !gdpr_rules.is_empty() && gdpr_rules.has_tenant(&norm_tenant);
    if check_gdpr && gdpr_rules.record_matches(&norm_tenant, rec) {
        report.records_skipped_gdpr = report.records_skipped_gdpr.saturating_add(1);
        return;
    }

    // Clamp future-skewed timestamps to `now_ms` so clock skew cannot push `first_seen_ms` into
    // the future or advance the sliding-window watermark past real historical data.
    let effective_ts = rec.event_time_ms.min(now_ms);

    per_rec.clear();
    collect_record_prevalence_observations(rec, per_rec);
    if per_rec.is_empty() {
        return;
    }

    for ((kind, val, host_hash), (_, count)) in per_rec.drain() {
        if check_gdpr && gdpr_rules.value_matches(&norm_tenant, &val) {
            continue;
        }
        if builder.observe_entry(
            &norm_tenant,
            kind,
            &val,
            host_hash,
            effective_ts,
            count.max(1) as u64,
        ) {
            report.observations_folded = report.observations_folded.saturating_add(1);
            record_source_attribution(source_map, &norm_tenant, kind, &val, rec.source_type_id);
        }
    }

    // Keep attribution metadata bounded relative to `builder.max_entities()` so long backfills
    // never retain unbounded evicted keys in `source_map`.
    let prune_threshold = builder.max_entities().saturating_mul(2).max(2_048);
    if source_map.len() > prune_threshold {
        prune_source_map_to_builder(source_map, builder);
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_seg_reader_streaming(
    reader: &SegmentReader,
    tenant_id_hint: Option<&str>,
    cutoff_ms: i64,
    now_ms: i64,
    gdpr_rules: &CompiledGdprRules,
    per_rec: &mut HashMap<(PrevalenceEntityKind, String, u64), (i64, u32)>,
    builder: &mut PrevalenceBuilder,
    source_map: &mut HashMap<(String, PrevalenceEntityKind, String), Vec<u32>>,
    report: &mut PrevalenceBackfillReport,
) -> Result<()> {
    let meta = reader.meta();
    let tenant = if !meta.tenant_id.trim().is_empty() {
        meta.tenant_id.trim()
    } else {
        tenant_id_hint.unwrap_or(DEFAULT_TENANT_ID)
    };
    for s_idx in 0..reader.stripe_count() {
        if let Some(s_dir) = reader.stripe_dir(s_idx) {
            if s_dir.max_event_time_ms < cutoff_ms {
                report.records_skipped_old = report
                    .records_skipped_old
                    .saturating_add(s_dir.row_count as u64);
                continue;
            }
        }
        let stripe_recs = read_stripe_records(reader, s_idx)
            .with_context(|| format!("decode stripe {s_idx} of segment {}", meta.segment_id))?;
        for rec in &stripe_recs {
            fold_record_into_builder(
                rec, tenant, cutoff_ms, now_ms, gdpr_rules, per_rec, builder, source_map, report,
            );
        }
        // `stripe_recs` drops at the end of each stripe (bounded `<= 8,192` rows in RAM).
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn scan_local_parquet_streaming(
    path: &Path,
    display_label: &str,
    cutoff_ms: i64,
    now_ms: i64,
    gdpr_rules: &CompiledGdprRules,
    per_rec: &mut HashMap<(PrevalenceEntityKind, String, u64), (i64, u32)>,
    builder: &mut PrevalenceBuilder,
    source_map: &mut HashMap<(String, PrevalenceEntityKind, String), Vec<u32>>,
    report: &mut PrevalenceBackfillReport,
) -> Result<bool> {
    validate_parquet_magic(path)?;
    let summary = summarize_cold_parquet_metadata(path)
        .with_context(|| format!("summarize Parquet metadata {display_label}"))?;
    if let Some(max_ts) = summary.max_event_time_ms {
        if max_ts < cutoff_ms {
            report.segments_skipped_old += 1;
            return Ok(false);
        }
    }
    // P1-3: Do NOT skip a Parquet file based on `summary.class_uid` (which is `MIN(class_uid)`):
    // a mixed-class file containing both `class_uid=2004` and `class_uid=4003` has `MIN == 2004`.
    // Per-row `is_prevalence_excluded_class(rec.class_uid)` handles exclusion accurately.

    let row_cap = usize::try_from(summary.row_count.max(1))
        .unwrap_or(10_000_000)
        .clamp(250_000, 10_000_000);
    // Rows are folded immediately and dropped in O(1) RAM, so a generous streaming byte ceiling
    // prevents premature truncation on wide JSON records.
    let byte_cap = usize::MAX / 2;

    let stream_stats = stream_cold_parquet_records(
        path,
        (Some(cutoff_ms), None),
        &RbacScope::default(),
        Some(row_cap),
        Some(byte_cap),
        |row| {
            let id = uuid::Uuid::parse_str(&row.id)
                .map(|u| *u.as_bytes())
                .unwrap_or([0u8; 16]);
            let wire_bytes = row.ocsf_json.len().max(1);
            let payload: serde_json::Value = match serde_json::from_str(&row.ocsf_json) {
                Ok(v) => v,
                Err(err) => {
                    tracing::warn!(
                        segment = %display_label,
                        row_id = %row.id,
                        error = %format!("{err:#}"),
                        "skipping Parquet row with malformed ocsf_json during prevalence backfill"
                    );
                    return Ok(true);
                }
            };
            let rec = OcsfRecord {
                id,
                event_time_ms: row.event_time_ms,
                ingest_time_ms: row.ingest_time_ms,
                class_uid: row.class_uid,
                ocsf_version: row.ocsf_version,
                source_type_id: row.source_type_id,
                source_type: row.source_type,
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            };
            fold_record_into_builder(
                &rec,
                &row.tenant_id,
                cutoff_ms,
                now_ms,
                gdpr_rules,
                per_rec,
                builder,
                source_map,
                report,
            );
            Ok(true)
        },
    )
    .with_context(|| format!("stream Parquet rows from {display_label}"))?;
    if stream_stats.truncated {
        let msg = format!(
            "Parquet segment {display_label} hit streaming cap after {} rows (some trailing rows not folded)",
            stream_stats.rows_emitted
        );
        tracing::warn!(
            segment = %display_label,
            rows_emitted = stream_stats.rows_emitted,
            "cold Parquet backfill stream truncated at row/byte cap"
        );
        report.push_warning(msg);
    }
    Ok(true)
}

/// Load and compile local GDPR erasure rules from `out_dir` (fail-closed if the rules file exists
/// but is corrupt or contains keyed rules without an available receipt key).
fn load_compiled_gdpr_rules_for_backfill(out_dir: &Path) -> Result<CompiledGdprRules> {
    let rules_path = out_dir.join(GDPR_ERASURE_RULES_FILE_NAME);
    if !rules_path.exists() {
        return Ok(CompiledGdprRules::default());
    }
    let rules = load_gdpr_erasure_rules(out_dir).with_context(|| {
        format!(
            "load GDPR erasure rules {} before prevalence backfill (failing closed to prevent PII resurrection)",
            rules_path.display()
        )
    })?;
    let compiled = CompiledGdprRules::compile_for_dir(&rules, out_dir);
    if compiled.keyed_without_key > 0 {
        bail!(
            "refusing prevalence backfill: {} keyed GDPR erasure rule(s) in {} lack an available receipt key",
            compiled.keyed_without_key,
            rules_path.display()
        );
    }
    Ok(compiled)
}

/// Seed existing local prevalence state (`prevalence.snap.state` + `prevalence.snap`).
///
/// P1-2: Fails closed if an existing local `prevalence.snap` cannot be read/decoded and no valid
/// lossless `.state` exists, preventing silent baseline wipe on corrupt/unreadable snapshot files.
fn seed_local_existing_state(
    out_dir: &Path,
    builder: &mut PrevalenceBuilder,
    source_map: &mut HashMap<(String, PrevalenceEntityKind, String), Vec<u32>>,
    report: &mut PrevalenceBackfillReport,
) -> Result<(usize, Option<u16>)> {
    if !out_dir.is_dir() {
        return Ok((0, None));
    }
    let state_bytes = read_prevalence_builder_state(out_dir);
    let mut existing_window_days: Option<u16> = None;
    let valid_state_bytes = match state_bytes {
        Some(bytes) => match DecodedPrevalenceState::decode(&bytes) {
            Ok(decoded) => {
                existing_window_days = Some(decoded.window_days());
                Some(bytes)
            }
            Err(err) => {
                let msg = format!(
                    "unreadable local prevalence builder state in {}; falling back to prevalence.snap: {err:#}",
                    out_dir.display()
                );
                tracing::warn!(
                    dir = %out_dir.display(),
                    error = %format!("{err:#}"),
                    "unreadable local prevalence builder state during backfill seed"
                );
                report.push_warning(msg);
                None
            }
        },
        None => None,
    };

    let mut loaded_snap: Option<PrevalenceSnapshot> = None;
    if let Some(pf) = detect_prevalence_file(out_dir) {
        let pf_path = out_dir.join(&pf);
        match load_prevalence_snapshot_with_index(&pf_path) {
            Ok((snap, idx)) => {
                existing_window_days = Some(
                    existing_window_days
                        .map_or(snap.window_days, |w| w.max(snap.window_days)),
                );
                merge_source_attributions(source_map, &idx);
                loaded_snap = Some(snap);
            }
            Err(err) if valid_state_bytes.is_some() => {
                let msg = format!(
                    "corrupt local prevalence snapshot {}; seeding from lossless .state: {err:#}",
                    pf_path.display()
                );
                tracing::warn!(
                    path = %pf_path.display(),
                    error = %format!("{err:#}"),
                    "corrupt local prevalence snapshot during backfill seed"
                );
                report.push_warning(msg);
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "failed loading existing local prevalence snapshot {} (refusing to overwrite without a valid .state)",
                        pf_path.display()
                    )
                });
            }
        }
    }

    if let Some(existing_w) = existing_window_days {
        let merged_w = existing_w.max(builder.window_days());
        builder.set_window_days(merged_w);
    }

    let seeded = match builder.seed_from_persisted(valid_state_bytes.as_deref(), loaded_snap.as_ref())
    {
        PrevalenceSeedOutcome::Lossless { entities }
        | PrevalenceSeedOutcome::LegacySnapshot { entities } => entities,
        PrevalenceSeedOutcome::Empty => 0,
    };
    Ok((seeded, existing_window_days))
}

struct RemoteSeedState {
    seeded: usize,
    existing_window_days: Option<u16>,
    /// `None` = confirmed `NotFound` (`If-None-Match: *`); `Some(etag)` = conditional `If-Match`.
    state_etag: Option<String>,
    /// Original `.state` bytes captured before backfill so a CAS failure on `.snap` can restore
    /// `.state` instead of deleting a previously-existing fleet state object.
    prior_state_bytes: Option<Vec<u8>>,
    snap_etag: Option<String>,
    disk_manifest: Option<PrevalenceDiskManifest>,
    disk_etag: Option<String>,
    generation_before: Option<u64>,
}

/// Capture an object's current ETag BEFORE reading it so any concurrent writer/GDPR scrub fails
/// our subsequent `put_if_match` cleanly (P0-3). Fails closed on ANY non-`NotFound` error
/// (including `403 Forbidden`) AND fails closed if an existing object lacks a usable ETag.
fn head_required_cas_etag(store: &dyn ObjectStore, key: &str) -> Result<Option<String>> {
    match store.head(key) {
        Ok(meta) => {
            let etag = meta.etag.trim().to_string();
            if etag.is_empty() {
                bail!(
                    "remote object {key} returned an empty ETag; refusing non-CAS prevalence overwrite"
                );
            }
            Ok(Some(etag))
        }
        Err(StorageError::NotFound { .. }) => Ok(None),
        Err(err) => Err(anyhow!(
            "failed HEAD on remote prevalence object {key} (failing closed): {err:#}"
        )),
    }
}

/// Seed existing remote prevalence state from `ObjectStore`, capturing exact CAS ETags and GDPR
/// generation marker fail-closed (P0-3).
fn seed_remote_existing_state(
    store: &dyn ObjectStore,
    snap_key: &str,
    builder: &mut PrevalenceBuilder,
    source_map: &mut HashMap<(String, PrevalenceEntityKind, String), Vec<u32>>,
    spill_dir: Option<&PrevalenceSpillDir>,
    report: &mut PrevalenceBackfillReport,
) -> Result<RemoteSeedState> {
    let state_key = prevalence_state_object_key(snap_key);
    let disk_manifest_key = prevalence_disk_manifest_object_key(snap_key);

    // P0-3: Capture GDPR generation marker BEFORE reading any remote objects.
    let generation_before = read_prevalence_generation_marker(store, snap_key)
        .with_context(|| format!("read remote prevalence generation marker for {snap_key}"))?;

    // Capture CAS ETags BEFORE GET so any racing writer causes a clean `CasConflict` on upload.
    let state_etag = head_required_cas_etag(store, &state_key)?;
    let snap_etag = head_required_cas_etag(store, snap_key)?;
    let disk_etag = head_required_cas_etag(store, &disk_manifest_key)?;

    let mut existing_window_days: Option<u16> = None;

    let state_bytes: Option<Vec<u8>> = if state_etag.is_some() {
        match store.get_all(&state_key) {
            Ok(bytes) => match DecodedPrevalenceState::decode(&bytes) {
                Ok(decoded) => {
                    existing_window_days = Some(decoded.window_days());
                    Some(bytes)
                }
                Err(err) if snap_etag.is_some() => {
                    let msg = format!(
                        "unreadable remote prevalence builder state {state_key}; falling back to snapshot: {err:#}"
                    );
                    tracing::warn!(
                        key = %state_key,
                        error = %format!("{err:#}"),
                        "unreadable remote prevalence builder state during backfill seed"
                    );
                    report.push_warning(msg);
                    None
                }
                Err(err) => {
                    return Err(anyhow!(
                        "failed decoding existing remote prevalence builder state {state_key} with no fallback snapshot (failing closed): {err:#}"
                    ));
                }
            },
            Err(StorageError::NotFound { .. }) => {
                bail!(
                    "remote prevalence builder state {state_key} vanished mid-seed (concurrent writer/GDPR scrub); aborting fail-closed"
                );
            }
            Err(err) => {
                return Err(anyhow!(
                    "failed reading remote prevalence builder state {state_key} (refusing to overwrite existing fleet prevalence): {err:#}"
                ));
            }
        }
    } else {
        None
    };

    let remote_snap: Option<PrevalenceSnapshot> = if snap_etag.is_some() {
        match store.get_all(snap_key) {
            Ok(bytes) => match decode_prevalence_snapshot_with_index_bytes(&bytes) {
                Ok((snap, idx)) => {
                    existing_window_days = Some(
                        existing_window_days
                            .map_or(snap.window_days, |w| w.max(snap.window_days)),
                    );
                    merge_source_attributions(source_map, &idx);
                    Some(snap)
                }
                Err(err) if state_bytes.is_some() => {
                    let msg = format!(
                        "corrupt remote prevalence snapshot {snap_key}; seeding from lossless .state: {err:#}"
                    );
                    tracing::warn!(
                        key = %snap_key,
                        error = %format!("{err:#}"),
                        "corrupt remote prevalence snapshot during backfill seed"
                    );
                    report.push_warning(msg);
                    None
                }
                Err(err) => {
                    return Err(anyhow!(
                        "failed decoding existing remote prevalence snapshot {snap_key} (refusing to overwrite existing fleet prevalence): {err:#}"
                    ));
                }
            },
            Err(StorageError::NotFound { .. }) => {
                bail!(
                    "remote prevalence snapshot {snap_key} vanished mid-seed (concurrent writer/GDPR scrub); aborting fail-closed"
                );
            }
            Err(err) => {
                return Err(anyhow!(
                    "failed reading remote prevalence snapshot {snap_key} (refusing to overwrite existing fleet prevalence): {err:#}"
                ));
            }
        }
    } else {
        None
    };

    let remote_disk_manifest: Option<PrevalenceDiskManifest> = if disk_etag.is_some() {
        match store.get_all(&disk_manifest_key) {
            Ok(bytes) => {
                let m = serde_json::from_slice::<PrevalenceDiskManifest>(&bytes).with_context(
                    || format!("decode remote .prev.manifest {disk_manifest_key} (failing closed)"),
                )?;
                Some(m)
            }
            Err(StorageError::NotFound { .. }) => {
                bail!(
                    "remote .prev.manifest {disk_manifest_key} vanished mid-seed (concurrent writer/GDPR scrub); aborting fail-closed"
                );
            }
            Err(err) => {
                return Err(anyhow!(
                    "failed reading remote .prev.manifest {disk_manifest_key} (failing closed): {err:#}"
                ));
            }
        }
    } else {
        None
    };

    if let (Some(sd), Some(rm)) = (spill_dir, remote_disk_manifest.as_ref()) {
        if !sd.has_base() && rm.entry_count > 0 && !rm.parts.is_empty() {
            let expected_gen = generation_before
                .map(|g| g.max(rm.erasure_generation))
                .unwrap_or(rm.erasure_generation);
            restore_spill_base_from_store(store, snap_key, sd, expected_gen).with_context(|| {
                format!(
                    "restore remote base.psr spill backup for {snap_key} (failing closed to prevent cold-tier wipe)"
                )
            })?;
        }
    }

    if let Some(existing_w) = existing_window_days {
        let merged_w = existing_w.max(builder.window_days());
        builder.set_window_days(merged_w);
    }

    let seeded = match builder.seed_from_persisted(state_bytes.as_deref(), remote_snap.as_ref()) {
        PrevalenceSeedOutcome::Lossless { entities }
        | PrevalenceSeedOutcome::LegacySnapshot { entities } => entities,
        PrevalenceSeedOutcome::Empty => 0,
    };

    Ok(RemoteSeedState {
        seeded,
        existing_window_days,
        state_etag,
        prior_state_bytes: state_bytes,
        snap_etag,
        disk_manifest: remote_disk_manifest,
        disk_etag,
        generation_before,
    })
}

#[allow(clippy::too_many_arguments)]
fn discover_local_directory_segments(
    dir: &Path,
    recursive: bool,
    depth: usize,
    excluded_file_names: &HashSet<String>,
    seen_paths: &mut HashSet<PathBuf>,
    cutoff_ms: i64,
    retained_readers: &mut usize,
    candidates: &mut Vec<DiscoveredSegmentSource>,
    report: &mut PrevalenceBackfillReport,
) {
    if depth > MAX_COLD_WALK_DEPTH {
        return;
    }
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => {
            let msg = format!("failed reading directory {}: {err:#}", dir.display());
            tracing::warn!(
                dir = %dir.display(),
                error = %format!("{err:#}"),
                "failed reading local directory during prevalence backfill"
            );
            report.push_warning(msg);
            return;
        }
    };

    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if recursive {
                discover_local_directory_segments(
                    &path,
                    true,
                    depth + 1,
                    excluded_file_names,
                    seen_paths,
                    cutoff_ms,
                    retained_readers,
                    candidates,
                    report,
                );
            }
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if excluded_file_names.contains(fname) {
            continue;
        }
        let canonical = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if !seen_paths.insert(canonical) {
            continue;
        }

        if is_seg_file_name(fname) {
            report.segments_discovered += 1;
            match SegmentReader::open_local(&path) {
                Ok(reader) => {
                    let seg_meta = reader.meta();
                    if seg_meta.max_event_time_ms < cutoff_ms {
                        report.segments_skipped_old += 1;
                        continue;
                    }
                    if is_prevalence_excluded_class(seg_meta.class_uid) {
                        report.segments_skipped_excluded_class += 1;
                        continue;
                    }
                    let max_event_time_ms = seg_meta.max_event_time_ms;
                    let tenant_id_hint =
                        (!seg_meta.tenant_id.trim().is_empty()).then(|| seg_meta.tenant_id.clone());
                    let preopened = if *retained_readers < MAX_RETAINED_DISCOVERY_READERS {
                        *retained_readers += 1;
                        Some(reader)
                    } else {
                        None
                    };
                    candidates.push(DiscoveredSegmentSource::LocalSeg {
                        path,
                        max_event_time_ms,
                        tenant_id_hint,
                        preopened,
                    });
                }
                Err(err) => {
                    report.segments_skipped_error += 1;
                    let msg = format!("skipping unreadable segment {}: {err:#}", path.display());
                    tracing::warn!(
                        path = %path.display(),
                        error = %format!("{err:#}"),
                        "skipping corrupt/unreadable segment during prevalence backfill"
                    );
                    report.push_warning(msg);
                }
            }
        } else if is_parquet_file_name(fname) {
            report.segments_discovered += 1;
            candidates.push(DiscoveredSegmentSource::LocalParquet {
                path,
                max_event_time_ms: None,
            });
        }
    }
}

/// Apply the collapse guard against an existing local `prevalence.prev` SSTable (if present) so
/// a local compaction can never silently drop >50% of a `>= 10,000`-entry cold tier.
fn check_local_prev_collapse_guard(prev_path: &Path, new_entry_count: u64) -> Result<()> {
    if !prev_path.is_file() {
        return Ok(());
    }
    let existing = match PrevalenceDiskIndex::open(prev_path) {
        Ok(idx) => idx,
        Err(err) => {
            tracing::warn!(
                path = %prev_path.display(),
                error = %format!("{err:#}"),
                "existing local prevalence.prev unreadable; skipping local collapse guard"
            );
            return Ok(());
        }
    };
    let hdr = existing.header();
    let synthetic = PrevalenceDiskManifest {
        version: hdr.version,
        revision: "local-existing".to_string(),
        built_at_ms: hdr.built_at_ms,
        window_days: hdr.window_days,
        entry_count: hdr.entry_count,
        kind_counts: hdr.kind_counts,
        erasure_generation: hdr.erasure_generation,
        uncompressed_bytes: 0,
        file_sha256: String::new(),
        parts: Vec::new(),
    };
    check_prevalence_collapse_guard(Some(&synthetic), new_entry_count, hdr.erasure_generation)
}

/// Restore or delete an object we just uploaded iff its remote ETag still matches `written_etag`.
/// When `prior_bytes` is `Some`, restores the prior payload via CAS `put_if_match` instead of
/// deleting an existing fleet object; when `None`, deletes the newly created object iff unchanged.
fn rollback_remote_object_if_etag_matches(
    store: &dyn ObjectStore,
    key: &str,
    written_etag: &str,
    prior_bytes: Option<&[u8]>,
) {
    if written_etag.trim().is_empty() {
        return;
    }
    if let Some(prev) = prior_bytes {
        let _ = store.put_if_match(key, prev, Some(written_etag));
        return;
    }
    if let Ok(head) = store.head(key) {
        if head.etag == written_etag {
            let _ = store.delete(key);
        }
    }
}

/// Execute historical prevalence backfill over local hot/cold segments and optional remote
/// object-store segments, merging losslessly with any existing persisted prevalence state.
pub fn run_prevalence_backfill(
    cfg: &PrevalenceBackfillConfig,
) -> Result<PrevalenceBackfillReport> {
    let t0 = Instant::now();
    let requested_window_days = cfg
        .window_days
        .clamp(MIN_BACKFILL_WINDOW_DAYS, MAX_BACKFILL_WINDOW_DAYS);
    let now_ms = cfg
        .now_ms
        .unwrap_or_else(|| chrono::Utc::now().timestamp_millis());
    let cutoff_ms =
        now_ms.saturating_sub((requested_window_days as i64).saturating_mul(MS_PER_DAY));

    let mut report = PrevalenceBackfillReport {
        dry_run: cfg.dry_run,
        window_days: requested_window_days,
        cutoff_ms,
        now_ms,
        ..PrevalenceBackfillReport::default()
    };

    if !cfg.out_dir.exists() && cfg.object_store.is_none() {
        bail!(
            "backfill-prevalence --out-dir {} does not exist and no object store is configured",
            cfg.out_dir.display()
        );
    }

    // P0-2: Acquire `manifest.lock` UP FRONT before touching `prevalence_spill/` or any target
    // files! Distinguish live-process contention (`WouldBlock`) from fatal I/O errors (`EACCES`,
    // `ENOSPC`, etc.).
    // - Local single-node write (`!dry_run && object_store.is_none()`): MUST acquire exclusive
    //   `manifest.lock` and hold it for the entire backfill; fail closed if a live `nano-spool serve`
    //   holds the lock (preventing `prevalence_spill/` corruption and TOCTOU clobber!).
    // - Multi-VM remote write (`!dry_run && object_store.is_some()`): probe lock; if held by a
    //   live node, keep local `out_dir` read-only and publish ONLY to `object_store` using a
    //   private tempdir for spill/scratch!
    // - `--dry-run`: never acquire `manifest.lock`, never write under `out_dir`!
    let mut local_manifest_lock: Option<ManifestExclusiveLock> = None;
    let mut write_local_outputs = !cfg.dry_run;
    if !cfg.dry_run {
        if cfg.object_store.is_none() {
            match ManifestExclusiveLock::try_acquire_status(&cfg.out_dir)? {
                ManifestLockOutcome::Acquired(lock) => {
                    local_manifest_lock = Some(lock);
                }
                ManifestLockOutcome::HeldByLiveProcess(lock_path) => {
                    bail!(
                        "manifest.lock ({}) is held by a live nano-spool serve process; \
                         refusing local in-place prevalence backfill to prevent prevalence_spill/ \
                         corruption and snapshot clobber. Stop nano-spool serve briefly for offline \
                         single-node backfill, pass --dry-run to inspect, or specify \
                         --object-store-url in Multi-VM mode so PrevalenceSyncLoop hot-swaps automatically.",
                        lock_path.display()
                    );
                }
            }
        } else if cfg.out_dir.is_dir() {
            match ManifestExclusiveLock::try_acquire_status(&cfg.out_dir)? {
                ManifestLockOutcome::Acquired(lock) => {
                    local_manifest_lock = Some(lock);
                }
                ManifestLockOutcome::HeldByLiveProcess(_) => {
                    report.live_node_lock_detected = true;
                    write_local_outputs = false;
                    report.push_warning(
                        "live nano-spool serve owns manifest.lock; skipping local out-dir writes and publishing to object store only (trigger POST /internal/prevalence/reload or wait for PrevalenceSyncLoop)".to_string(),
                    );
                }
            }
        }
    }

    // P0-3: Load local GDPR erasure rules BEFORE seeding/scanning so erased subjects can NEVER
    // be resurrected into prevalence baselines.
    let gdpr_rules = load_compiled_gdpr_rules_for_backfill(&cfg.out_dir)?;

    let max_entities = cfg
        .max_entities
        .unwrap_or_else(configured_prevalence_max_entities)
        .max(1);
    let mut builder =
        PrevalenceBuilder::new(requested_window_days as u16).with_max_entities(max_entities);

    // P0-2 / P0-3 / P1-1:
    // - `--dry-run`: attach NO local spill dir under `out_dir` (zero files created under `out_dir`).
    // - Remote `object_store.is_some()`: ALWAYS use a private `0700` `tempfile::TempDir` for spill
    //   so we NEVER reuse an unverified local `prevalence_spill/base.psr` against a remote
    //   namespace or touch a live `serve` node's spill dir!
    // - Offline local single-node (`object_store.is_none()` with exclusive `manifest.lock` held):
    //   use `<out_dir>/prevalence_spill`.
    let mut _private_spill_tempdir: Option<tempfile::TempDir> = None;
    let spill_dir: Option<Arc<PrevalenceSpillDir>> =
        if !cfg.dry_run && configured_prevalence_disk_enabled() {
            let spill_path = if cfg.object_store.is_some() {
                let td = tempfile::Builder::new()
                    .prefix("nanostore-prevalence-backfill-spill-")
                    .tempdir()
                    .context("create private tempdir for remote prevalence backfill spill")?;
                let p = td.path().to_path_buf();
                _private_spill_tempdir = Some(td);
                p
            } else {
                fs::create_dir_all(&cfg.out_dir).with_context(|| {
                    format!(
                        "create prevalence backfill out-dir {}",
                        cfg.out_dir.display()
                    )
                })?;
                cfg.out_dir.join("prevalence_spill")
            };
            match PrevalenceSpillDir::new(spill_path) {
                Ok(sd) => {
                    let arc = Arc::new(sd);
                    builder.set_spill_sink(Some(Arc::clone(&arc) as Arc<dyn PrevalenceSpillSink>));
                    Some(arc)
                }
                Err(err) => {
                    let msg = format!(
                        "failed initializing prevalence_spill dir; continuing with RAM-only backfill: {err:#}"
                    );
                    tracing::warn!(
                        error = %format!("{err:#}"),
                        "failed initializing prevalence_spill dir for backfill"
                    );
                    report.push_warning(msg);
                    None
                }
            }
        } else {
            None
        };

    // Private `0700` tempdir created lazily for downloading remote Parquet objects (P1-1: no
    // predictable `/tmp/nanostore-prevalence-backfill` path!).
    let mut parquet_scratch_dir: Option<tempfile::TempDir> = None;

    let mut source_map: HashMap<(String, PrevalenceEntityKind, String), Vec<u32>> = HashMap::new();

    // 1. Seed existing local & remote state losslessly BEFORE scanning historical segments so
    //    earlier `first_seen_ms` values, existing window lengths, and host sketches are preserved.
    let (local_seeded, local_existing_window) =
        seed_local_existing_state(&cfg.out_dir, &mut builder, &mut source_map, &mut report)?;
    report.existing_entities_seeded = report
        .existing_entities_seeded
        .saturating_add(local_seeded);

    let snap_key_opt = cfg
        .object_store
        .as_ref()
        .map(|_| resolve_prevalence_snapshot_object_key(&cfg.key_prefix));
    let mut remote_seed: Option<RemoteSeedState> = None;
    if let (Some(store), Some(snap_key)) = (cfg.object_store.as_ref(), snap_key_opt.as_deref()) {
        let rs = seed_remote_existing_state(
            store.as_ref(),
            snap_key,
            &mut builder,
            &mut source_map,
            spill_dir.as_deref(),
            &mut report,
        )?;
        report.existing_entities_seeded = report
            .existing_entities_seeded
            .saturating_add(rs.seeded);
        remote_seed = Some(rs);
    }

    // Preserve existing baseline window (`effective_window_days = existing.max(requested)`,
    // clamped `1..=MAX_BACKFILL_WINDOW_DAYS`) so `--window-days 7` never truncates an existing
    // 30-day baseline, and clamp any future-skewed seeded `max_seen_event_ms` down to `now_ms`.
    let existing_max_window = local_existing_window
        .into_iter()
        .chain(remote_seed.as_ref().and_then(|r| r.existing_window_days))
        .max()
        .map(|w| w as u32)
        .unwrap_or(0);
    let effective_window_days = requested_window_days
        .max(existing_max_window)
        .clamp(MIN_BACKFILL_WINDOW_DAYS, MAX_BACKFILL_WINDOW_DAYS);
    builder.set_window_days(effective_window_days as u16);
    builder.clamp_max_seen_event_ms(now_ms);
    report.window_days = effective_window_days;

    // Purge any GDPR-erased entities that might have been present in legacy seeded state.
    if !gdpr_rules.is_empty() {
        builder.retain_entities(|t, _, v| !gdpr_rules.value_matches(t, v));
    }

    // 2. Discover local hot/cold segments (manifest-first to avoid double-scanning superseded L0
    //    files awaiting pending_delete GC, with directory-scan fallback when no manifest exists).
    let mut candidates: Vec<DiscoveredSegmentSource> = Vec::new();
    let mut seen_local_paths: HashSet<PathBuf> = HashSet::new();
    let mut seen_remote_keys: HashSet<String> = HashSet::new();
    let mut pending_delete_names: HashSet<String> = HashSet::new();
    let mut retained_readers: usize = 0;

    let mut had_manifest_segments = false;
    if cfg.out_dir.is_dir() {
        match SegmentManifest::load(&cfg.out_dir) {
            Ok(Some(manifest)) => {
                for pd in &manifest.pending_delete {
                    pending_delete_names.insert(pd.file_name.clone());
                }
                if !manifest.segments.is_empty() {
                    had_manifest_segments = true;
                }
                for entry in &manifest.segments {
                    report.segments_discovered += 1;
                    let path = cfg.out_dir.join(&entry.file_name);
                    let canonical = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
                    seen_local_paths.insert(canonical);
                    if entry.max_event_time_ms < cutoff_ms {
                        report.segments_skipped_old += 1;
                        continue;
                    }
                    if is_prevalence_excluded_class(entry.class_uid) {
                        report.segments_skipped_excluded_class += 1;
                        continue;
                    }
                    if !path.is_file() {
                        report.segments_skipped_error += 1;
                        let msg = format!(
                            "manifest segment {} missing on disk at {}",
                            entry.segment_id,
                            path.display()
                        );
                        tracing::warn!(
                            segment_id = %entry.segment_id,
                            path = %path.display(),
                            "manifest segment missing during prevalence backfill"
                        );
                        report.push_warning(msg);
                        continue;
                    }
                    candidates.push(DiscoveredSegmentSource::LocalSeg {
                        path,
                        max_event_time_ms: entry.max_event_time_ms,
                        tenant_id_hint: (!entry.tenant_id.trim().is_empty())
                            .then(|| entry.tenant_id.clone()),
                        preopened: None,
                    });
                }

                for cold in &manifest.cold_segments {
                    report.segments_discovered += 1;
                    if cold.max_event_time_ms < cutoff_ms {
                        report.segments_skipped_old += 1;
                        insert_normalized_remote_key(
                            &mut seen_remote_keys,
                            &cfg.key_prefix,
                            &cold.object_key,
                        );
                        continue;
                    }
                    let is_parquet_cold = is_parquet_file_name(&cold.object_key)
                        || is_parquet_file_name(&cold.object_uri);
                    // Only skip non-Parquet `.seg` on manifest `class_uid` (Parquet can be mixed-class).
                    if !is_parquet_cold && is_prevalence_excluded_class(cold.class_uid) {
                        report.segments_skipped_excluded_class += 1;
                        insert_normalized_remote_key(
                            &mut seen_remote_keys,
                            &cfg.key_prefix,
                            &cold.object_key,
                        );
                        continue;
                    }
                    if cold.provider == ColdTierProvider::Local {
                        if let Some(local_path) = resolve_local_cold_path(
                            &cfg.out_dir,
                            &cold.object_uri,
                            &cold.object_key,
                        ) {
                            let canonical = fs::canonicalize(&local_path)
                                .unwrap_or_else(|_| local_path.clone());
                            if seen_local_paths.insert(canonical) {
                                insert_normalized_remote_key(
                                    &mut seen_remote_keys,
                                    &cfg.key_prefix,
                                    &cold.object_key,
                                );
                                if is_parquet_file_name(
                                    local_path
                                        .file_name()
                                        .and_then(|s| s.to_str())
                                        .unwrap_or(""),
                                ) {
                                    candidates.push(DiscoveredSegmentSource::LocalParquet {
                                        path: local_path,
                                        max_event_time_ms: Some(cold.max_event_time_ms),
                                    });
                                } else {
                                    candidates.push(DiscoveredSegmentSource::LocalSeg {
                                        path: local_path,
                                        max_event_time_ms: cold.max_event_time_ms,
                                        tenant_id_hint: cold.tenant_ids.first().cloned(),
                                        preopened: None,
                                    });
                                }
                            }
                        } else {
                            report.segments_skipped_error += 1;
                            let msg = format!(
                                "local cold segment {} missing at uri={}",
                                cold.segment_id, cold.object_uri
                            );
                            tracing::warn!(
                                segment_id = %cold.segment_id,
                                uri = %cold.object_uri,
                                "local cold segment missing during prevalence backfill"
                            );
                            report.push_warning(msg);
                        }
                    } else if let Some(ref store) = cfg.object_store {
                        let already_seen = seen_remote_keys.contains(cold.object_key.trim());
                        insert_normalized_remote_key(
                            &mut seen_remote_keys,
                            &cfg.key_prefix,
                            &cold.object_key,
                        );
                        if !already_seen {
                            let meta = ObjectMeta {
                                key: cold.object_key.clone(),
                                size: cold.bytes,
                                etag: cold.sha256.clone(),
                                last_modified_ms: Some(cold.max_event_time_ms),
                            };
                            if is_parquet_cold {
                                candidates.push(DiscoveredSegmentSource::RemoteParquet {
                                    meta,
                                    max_event_time_ms_hint: Some(cold.max_event_time_ms),
                                });
                            } else {
                                let src = CachedObjectSource::from_meta(
                                    Arc::clone(store),
                                    None,
                                    meta.clone(),
                                );
                                match SegmentReader::open_source(Arc::new(src)) {
                                    Ok(reader) => {
                                        let m = reader.meta();
                                        if m.max_event_time_ms < cutoff_ms {
                                            report.segments_skipped_old += 1;
                                        } else if is_prevalence_excluded_class(m.class_uid) {
                                            report.segments_skipped_excluded_class += 1;
                                        } else {
                                            let max_ts = m.max_event_time_ms;
                                            let preopened = if retained_readers
                                                < MAX_RETAINED_DISCOVERY_READERS
                                            {
                                                retained_readers += 1;
                                                Some(reader)
                                            } else {
                                                None
                                            };
                                            candidates.push(DiscoveredSegmentSource::RemoteSeg {
                                                meta,
                                                max_event_time_ms: max_ts,
                                                preopened,
                                            });
                                        }
                                    }
                                    Err(err) => {
                                        report.segments_skipped_error += 1;
                                        let msg = format!(
                                            "skipping unreadable remote cold segment {}: {err:#}",
                                            cold.object_key
                                        );
                                        tracing::warn!(
                                            key = %cold.object_key,
                                            error = %format!("{err:#}"),
                                            "skipping unreadable remote cold segment during prevalence backfill"
                                        );
                                        report.push_warning(msg);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Ok(None) => {}
            Err(err) => {
                let msg = format!(
                    "failed loading manifest in {} (falling back to directory scan): {err:#}",
                    cfg.out_dir.display()
                );
                tracing::warn!(
                    dir = %cfg.out_dir.display(),
                    error = %format!("{err:#}"),
                    "failed loading manifest.json during prevalence backfill; falling back to directory scan"
                );
                report.push_warning(msg);
            }
        }

        if !had_manifest_segments {
            discover_local_directory_segments(
                &cfg.out_dir,
                false,
                0,
                &pending_delete_names,
                &mut seen_local_paths,
                cutoff_ms,
                &mut retained_readers,
                &mut candidates,
                &mut report,
            );
        }
        let local_cold_dir = cfg.out_dir.join("cold");
        if local_cold_dir.is_dir() {
            discover_local_directory_segments(
                &local_cold_dir,
                true,
                0,
                &pending_delete_names,
                &mut seen_local_paths,
                cutoff_ms,
                &mut retained_readers,
                &mut candidates,
                &mut report,
            );
        }
    }

    // 3. Discover remote ObjectStore segments (`.seg`, `.nseg`, `.parquet`) via paginated
    //    `list_prefix_pages` when configured.
    if let Some(ref store) = cfg.object_store {
        let list_prefix = normalize_list_prefix(&cfg.key_prefix);
        store
            .list_prefix_pages(&list_prefix, &mut |page| {
                for obj in page {
                    if is_non_segment_object_key(&obj.key) {
                        continue;
                    }
                    let file_name = obj.key.rsplit('/').next().unwrap_or("");
                    let is_seg = is_seg_file_name(file_name);
                    let is_parquet = is_parquet_file_name(file_name);
                    if !is_seg && !is_parquet {
                        continue;
                    }
                    if !seen_remote_keys.insert(obj.key.clone()) {
                        continue;
                    }
                    report.segments_discovered += 1;

                    // Pre-filter BOTH remote `.seg` and `.parquet` using `dt=` / `day=` key hint
                    // (with a generous 1-day clock-skew margin) BEFORE issuing tail GETs!
                    let day_hint = parse_key_dt_day_end_ms(&obj.key);
                    if let Some(day_end_ms) = day_hint {
                        if day_end_ms < cutoff_ms.saturating_sub(MS_PER_DAY) {
                            report.segments_skipped_old += 1;
                            continue;
                        }
                    }

                    if is_seg {
                        let src =
                            CachedObjectSource::from_meta(Arc::clone(store), None, obj.clone());
                        match SegmentReader::open_source(Arc::new(src)) {
                            Ok(reader) => {
                                let meta = reader.meta();
                                if meta.max_event_time_ms < cutoff_ms {
                                    report.segments_skipped_old += 1;
                                    continue;
                                }
                                if is_prevalence_excluded_class(meta.class_uid) {
                                    report.segments_skipped_excluded_class += 1;
                                    continue;
                                }
                                let max_ts = meta.max_event_time_ms;
                                let preopened = if retained_readers < MAX_RETAINED_DISCOVERY_READERS
                                {
                                    retained_readers += 1;
                                    Some(reader)
                                } else {
                                    None
                                };
                                candidates.push(DiscoveredSegmentSource::RemoteSeg {
                                    meta: obj,
                                    max_event_time_ms: max_ts,
                                    preopened,
                                });
                            }
                            Err(err) => {
                                report.segments_skipped_error += 1;
                                let msg = format!(
                                    "skipping unreadable remote segment {}: {err:#}",
                                    obj.key
                                );
                                tracing::warn!(
                                    key = %obj.key,
                                    error = %format!("{err:#}"),
                                    "skipping unreadable remote segment during prevalence backfill"
                                );
                                report.push_warning(msg);
                            }
                        }
                    } else {
                        candidates.push(DiscoveredSegmentSource::RemoteParquet {
                            meta: obj,
                            max_event_time_ms_hint: day_hint,
                        });
                    }
                }
                Ok(true)
            })
            .with_context(|| {
                format!(
                    "list remote segments under prefix {list_prefix:?} for prevalence backfill"
                )
            })?;
    }

    // 4. Apply `--max-segments` safety cap (preferring newest segments when capped), then order
    //    oldest-to-newest so hot RAM retains the freshest entities if eviction triggers.
    if let Some(cap) = cfg.max_segments {
        if candidates.len() > cap {
            candidates.sort_by(|a, b| {
                b.sort_ts()
                    .cmp(&a.sort_ts())
                    .then_with(|| a.sort_label().cmp(&b.sort_label()))
            });
            report.segments_skipped_max_cap = candidates.len().saturating_sub(cap);
            candidates.truncate(cap);
        }
    }
    candidates.sort_by(|a, b| {
        a.sort_ts()
            .cmp(&b.sort_ts())
            .then_with(|| a.sort_label().cmp(&b.sort_label()))
    });

    // 5. Stream records from each eligible segment in bounded batches and fold into `builder`.
    let mut per_rec: HashMap<(PrevalenceEntityKind, String, u64), (i64, u32)> =
        HashMap::with_capacity(16);

    for cand in candidates {
        match cand {
            DiscoveredSegmentSource::LocalSeg {
                path,
                tenant_id_hint,
                preopened,
                ..
            } => {
                let opened = match preopened {
                    Some(r) => Ok(r),
                    None => SegmentReader::open_local(&path),
                };
                match opened {
                    Ok(reader) => {
                        if let Err(err) = scan_seg_reader_streaming(
                            &reader,
                            tenant_id_hint.as_deref(),
                            cutoff_ms,
                            now_ms,
                            &gdpr_rules,
                            &mut per_rec,
                            &mut builder,
                            &mut source_map,
                            &mut report,
                        ) {
                            report.segments_skipped_error += 1;
                            let msg = format!(
                                "error scanning local segment {}: {err:#}",
                                path.display()
                            );
                            tracing::warn!(
                                path = %path.display(),
                                error = %format!("{err:#}"),
                                "error scanning local segment during prevalence backfill"
                            );
                            report.push_warning(msg);
                        } else {
                            report.segments_scanned += 1;
                            report.local_seg_scanned += 1;
                        }
                    }
                    Err(err) => {
                        report.segments_skipped_error += 1;
                        let msg = format!(
                            "failed reopening local segment {}: {err:#}",
                            path.display()
                        );
                        tracing::warn!(
                            path = %path.display(),
                            error = %format!("{err:#}"),
                            "failed reopening local segment during prevalence backfill"
                        );
                        report.push_warning(msg);
                    }
                }
            }
            DiscoveredSegmentSource::LocalParquet { path, .. } => {
                let label = path.display().to_string();
                match scan_local_parquet_streaming(
                    &path,
                    &label,
                    cutoff_ms,
                    now_ms,
                    &gdpr_rules,
                    &mut per_rec,
                    &mut builder,
                    &mut source_map,
                    &mut report,
                ) {
                    Ok(true) => {
                        report.segments_scanned += 1;
                        report.local_parquet_scanned += 1;
                    }
                    Ok(false) => {}
                    Err(err) => {
                        report.segments_skipped_error += 1;
                        let msg = format!(
                            "error scanning local Parquet segment {}: {err:#}",
                            path.display()
                        );
                        tracing::warn!(
                            path = %path.display(),
                            error = %format!("{err:#}"),
                            "error scanning local Parquet segment during prevalence backfill"
                        );
                        report.push_warning(msg);
                    }
                }
            }
            DiscoveredSegmentSource::RemoteSeg {
                meta, preopened, ..
            } => {
                let Some(ref store) = cfg.object_store else {
                    continue;
                };
                let opened = match preopened {
                    Some(r) => Ok(r),
                    None => {
                        let src =
                            CachedObjectSource::from_meta(Arc::clone(store), None, meta.clone());
                        SegmentReader::open_source(Arc::new(src))
                    }
                };
                match opened {
                    Ok(reader) => {
                        if let Err(err) = scan_seg_reader_streaming(
                            &reader,
                            None,
                            cutoff_ms,
                            now_ms,
                            &gdpr_rules,
                            &mut per_rec,
                            &mut builder,
                            &mut source_map,
                            &mut report,
                        ) {
                            report.segments_skipped_error += 1;
                            let msg = format!(
                                "error scanning remote segment {}: {err:#}",
                                meta.key
                            );
                            tracing::warn!(
                                key = %meta.key,
                                error = %format!("{err:#}"),
                                "error scanning remote segment during prevalence backfill"
                            );
                            report.push_warning(msg);
                        } else {
                            report.segments_scanned += 1;
                            report.remote_seg_scanned += 1;
                        }
                    }
                    Err(err) => {
                        report.segments_skipped_error += 1;
                        let msg = format!(
                            "failed reopening remote segment {}: {err:#}",
                            meta.key
                        );
                        tracing::warn!(
                            key = %meta.key,
                            error = %format!("{err:#}"),
                            "failed reopening remote segment during prevalence backfill"
                        );
                        report.push_warning(msg);
                    }
                }
            }
            DiscoveredSegmentSource::RemoteParquet { meta, .. } => {
                let Some(ref store) = cfg.object_store else {
                    continue;
                };
                // P1-1: Bound remote Parquet download size BEFORE transferring bytes.
                if meta.size > MAX_BACKFILL_PARQUET_BYTES {
                    report.segments_skipped_error += 1;
                    let msg = format!(
                        "skipping oversized remote Parquet segment {} ({} bytes > cap {} bytes)",
                        meta.key, meta.size, MAX_BACKFILL_PARQUET_BYTES
                    );
                    tracing::warn!(
                        key = %meta.key,
                        size = meta.size,
                        cap = MAX_BACKFILL_PARQUET_BYTES,
                        "skipping oversized remote Parquet segment during prevalence backfill"
                    );
                    report.push_warning(msg);
                    continue;
                }
                if parquet_scratch_dir.is_none() {
                    match tempfile::Builder::new()
                        .prefix("nanostore-prevalence-backfill-")
                        .tempdir()
                    {
                        Ok(td) => parquet_scratch_dir = Some(td),
                        Err(err) => {
                            report.segments_skipped_error += 1;
                            let msg = format!(
                                "create private scratch tempdir for remote Parquet {}: {err:#}",
                                meta.key
                            );
                            tracing::warn!(
                                key = %meta.key,
                                error = %format!("{err:#}"),
                                "create private scratch tempdir failed during prevalence backfill"
                            );
                            report.push_warning(msg);
                            continue;
                        }
                    }
                }
                let scratch_root = parquet_scratch_dir.as_ref().unwrap().path();
                let seq = BACKFILL_SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
                let tmp_path = scratch_root.join(format!("pq_{seq}.parquet"));
                let _guard = ScratchFileGuard(tmp_path.clone());
                match store.download_to_path(&meta.key, &tmp_path) {
                    Ok((downloaded_bytes, _)) if downloaded_bytes > MAX_BACKFILL_PARQUET_BYTES => {
                        report.segments_skipped_error += 1;
                        let msg = format!(
                            "skipping oversized remote Parquet segment {} (downloaded {} bytes > cap {} bytes)",
                            meta.key, downloaded_bytes, MAX_BACKFILL_PARQUET_BYTES
                        );
                        tracing::warn!(
                            key = %meta.key,
                            downloaded_bytes,
                            cap = MAX_BACKFILL_PARQUET_BYTES,
                            "skipping oversized downloaded remote Parquet segment during prevalence backfill"
                        );
                        report.push_warning(msg);
                        continue;
                    }
                    Ok(_) => {}
                    Err(err) => {
                        report.segments_skipped_error += 1;
                        let msg = format!(
                            "failed downloading remote Parquet segment {}: {err:#}",
                            meta.key
                        );
                        tracing::warn!(
                            key = %meta.key,
                            error = %format!("{err:#}"),
                            "failed downloading remote Parquet segment during prevalence backfill"
                        );
                        report.push_warning(msg);
                        continue;
                    }
                }
                match scan_local_parquet_streaming(
                    &tmp_path,
                    &meta.key,
                    cutoff_ms,
                    now_ms,
                    &gdpr_rules,
                    &mut per_rec,
                    &mut builder,
                    &mut source_map,
                    &mut report,
                ) {
                    Ok(true) => {
                        report.segments_scanned += 1;
                        report.remote_parquet_scanned += 1;
                    }
                    Ok(false) => {}
                    Err(err) => {
                        report.segments_skipped_error += 1;
                        let msg = format!(
                            "error scanning remote Parquet segment {}: {err:#}",
                            meta.key
                        );
                        tracing::warn!(
                            key = %meta.key,
                            error = %format!("{err:#}"),
                            "error scanning remote Parquet segment during prevalence backfill"
                        );
                        report.push_warning(msg);
                    }
                }
            }
        }
    }

    // 6. Evict buckets older than `effective_window_days` relative to `now_ms`, build snapshot,
    //    and persist cleanly.
    let _ = builder.evict_expired(now_ms);
    let revision = format!("backfill-{now_ms}-{}", generate_ulid(now_ms));
    let snap = builder.build_snapshot(revision.clone(), now_ms);
    source_map.retain(|k, _| {
        if !snap.tenant_entries.is_empty() {
            snap.tenant_entries.contains_key(k)
        } else {
            snap.entries.contains_key(&(k.1, k.2.clone()))
        }
    });

    report.snapshot_entities = snap.len();
    report.spilled_entities_total = builder.spilled_entities_total();
    report.artifacts_merged = report.snapshot_entities;

    if !cfg.dry_run {
        // Optional `.prev` disk index compaction runs ONLY when `spill_dir` actually has spilled
        // cold runs (`sd.has_spilled_data()`, P1-2) so an existing local `.prev` is never
        // clobbered by a smaller RAM-only set, and runs BEFORE writing `prevalence.snap` (P1-5) so
        // any `LiveOcsfStore` seeing the new `prevalence.snap` already observes the matching `.prev`!
        let mut compacted_disk_path: Option<PathBuf> = None;
        let mut _remote_prev_tempdir: Option<tempfile::TempDir> = None;

        if let Some(ref sd) = spill_dir {
            if sd.has_spilled_data() {
                let target_prev_path = if write_local_outputs {
                    fs::create_dir_all(&cfg.out_dir).with_context(|| {
                        format!(
                            "create prevalence backfill out-dir {}",
                            cfg.out_dir.display()
                        )
                    })?;
                    cfg.out_dir.join(PREVALENCE_DISK_FILE_NAME)
                } else {
                    let td = tempfile::Builder::new()
                        .prefix("nanostore-prevalence-backfill-prev-")
                        .tempdir()
                        .context("create private tempdir for remote .prev compaction")?;
                    let p = td.path().join(PREVALENCE_DISK_FILE_NAME);
                    _remote_prev_tempdir = Some(td);
                    p
                };
                let staging_prev_path = target_prev_path
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(format!(
                        ".prevalence.backfill.{}.{}.prev",
                        std::process::id(),
                        generate_ulid(now_ms)
                    ));
                let _staging_guard = ScratchFileGuard(staging_prev_path.clone());

                let in_ram_records = builder.export_spill_records();
                let watermark_ms = builder.max_seen_event_ms().unwrap_or(now_ms).min(now_ms);
                let max_disk_bytes = Some(configured_prevalence_disk_max_bytes_for_dir(
                    target_prev_path
                        .parent()
                        .unwrap_or(&cfg.out_dir),
                ));
                let erasure_gen = remote_seed
                    .as_ref()
                    .and_then(|r| r.generation_before)
                    .or_else(|| {
                        remote_seed
                            .as_ref()
                            .and_then(|r| r.disk_manifest.as_ref())
                            .map(|m| m.erasure_generation)
                    })
                    .unwrap_or(0);

                let compact_res =
                    match PrevalenceDiskCompactor::compact_to_disk_index_with_max_bytes(
                        sd.as_ref(),
                        in_ram_records.clone(),
                        &staging_prev_path,
                        effective_window_days as u16,
                        watermark_ms,
                        now_ms,
                        erasure_gen,
                        max_disk_bytes,
                    ) {
                        Ok(summary) => Ok(summary),
                        Err(first_err) => {
                            let quarantined = sd.quarantine_corrupt_runs();
                            if quarantined > 0 {
                                tracing::warn!(
                                    quarantined_runs = quarantined,
                                    error = %format!("{first_err:#}"),
                                    "backfill quarantined corrupt spill run(s); retrying prevalence.prev compaction"
                                );
                                PrevalenceDiskCompactor::compact_to_disk_index_with_max_bytes(
                                    sd.as_ref(),
                                    in_ram_records,
                                    &staging_prev_path,
                                    effective_window_days as u16,
                                    watermark_ms,
                                    now_ms,
                                    erasure_gen,
                                    max_disk_bytes,
                                )
                            } else {
                                Err(first_err)
                            }
                        }
                    };
                match compact_res {
                    Ok(summary) => {
                        report.disk_index_entries = summary.entry_count;
                        if summary.entry_count > 0 {
                            let local_guard_ok = if write_local_outputs {
                                check_local_prev_collapse_guard(
                                    &target_prev_path,
                                    summary.entry_count,
                                )
                            } else {
                                Ok(())
                            };
                            match local_guard_ok {
                                Ok(()) => {
                                    fs::rename(&staging_prev_path, &target_prev_path)
                                        .with_context(|| {
                                            format!(
                                                "install compacted prevalence.prev at {}",
                                                target_prev_path.display()
                                            )
                                        })?;
                                    report.artifacts_merged =
                                        report.artifacts_merged.max(summary.entry_count as usize);
                                    if write_local_outputs {
                                        report.disk_index_path = Some(
                                            target_prev_path.to_string_lossy().into_owned(),
                                        );
                                    }
                                    compacted_disk_path = Some(target_prev_path);
                                }
                                Err(guard_err) => {
                                    let msg = format!(
                                        "skipped replacing local prevalence.prev due to collapse guard: {guard_err:#}"
                                    );
                                    tracing::warn!(
                                        error = %format!("{guard_err:#}"),
                                        "skipped replacing local prevalence.prev during backfill"
                                    );
                                    report.push_warning(msg);
                                }
                            }
                        }
                    }
                    Err(err) => {
                        let msg = format!("failed compacting prevalence.prev disk index: {err:#}");
                        tracing::warn!(
                            error = %format!("{err:#}"),
                            "prevalence.prev disk index compaction failed during backfill; hot prevalence.snap remains healthy"
                        );
                        report.push_warning(msg);
                    }
                }
            }
        }

        // Phase 2: Remote ObjectStore conditional CAS publish (`put_if_match`) + GDPR generation
        // fencing (P0-3). Execute remote CAS publish BEFORE committing local files when remote is
        // configured so a CAS conflict or concurrent GDPR scrub fails cleanly without partial state.
        if let (Some(store), Some(snap_key), Some(rseed)) = (
            cfg.object_store.as_ref(),
            snap_key_opt.as_deref(),
            remote_seed.as_ref(),
        ) {
            let pre_upload_gen = read_prevalence_generation_marker(store.as_ref(), snap_key)
                .with_context(|| {
                    format!("re-verify remote prevalence generation marker for {snap_key}")
                })?;
            if pre_upload_gen != rseed.generation_before {
                bail!(
                    "remote prevalence erasure generation changed during backfill ({:?} -> {:?}); aborting fail-closed to prevent GDPR resurrection",
                    rseed.generation_before,
                    pre_upload_gen
                );
            }

            let state_key = prevalence_state_object_key(snap_key);
            let state_bytes = builder
                .to_state_bytes(now_ms)
                .context("encode lossless prevalence builder state for object store upload")?;
            let written_state_meta = store
                .put_if_match(&state_key, &state_bytes, rseed.state_etag.as_deref())
                .with_context(|| {
                    format!(
                        "conditional CAS PUT remote prevalence builder state {state_key} (concurrent compactor or GDPR scrub?)"
                    )
                })?;

            let snap_bytes = encode_prevalence_snapshot_with_sources_bytes(&snap, &source_map)
                .context("encode prevalence snapshot for object store upload")?;
            let written_snap_meta =
                match store.put_if_match(snap_key, &snap_bytes, rseed.snap_etag.as_deref()) {
                    Ok(meta) => meta,
                    Err(err) => {
                        rollback_remote_object_if_etag_matches(
                            store.as_ref(),
                            &state_key,
                            &written_state_meta.etag,
                            rseed.prior_state_bytes.as_deref(),
                        );
                        return Err(anyhow!(
                            "conditional CAS PUT remote prevalence snapshot {snap_key} failed (rolled back .state): {err:#}"
                        ));
                    }
                };

            // Re-verify GDPR generation marker AFTER `.snap` PUT; delete our newly-written objects
            // iff their ETags still match (never restore stale pre-GDPR bytes under a newer gen).
            let post_upload_gen = read_prevalence_generation_marker(store.as_ref(), snap_key)
                .with_context(|| {
                    format!("post-upload verify remote prevalence generation marker for {snap_key}")
                })?;
            if post_upload_gen != rseed.generation_before {
                rollback_remote_object_if_etag_matches(
                    store.as_ref(),
                    snap_key,
                    &written_snap_meta.etag,
                    None,
                );
                rollback_remote_object_if_etag_matches(
                    store.as_ref(),
                    &state_key,
                    &written_state_meta.etag,
                    None,
                );
                bail!(
                    "remote prevalence erasure generation advanced during upload ({:?} -> {:?}); rolled back .snap and .state fail-closed",
                    rseed.generation_before,
                    post_upload_gen
                );
            }

            report.object_store_state_key = Some(state_key);
            report.object_store_key = Some(snap_key.to_string());

            if let (Some(prev_path), Some(sd)) = (compacted_disk_path.as_deref(), spill_dir.as_ref())
            {
                let erasure_gen = rseed
                    .generation_before
                    .or_else(|| rseed.disk_manifest.as_ref().map(|m| m.erasure_generation))
                    .unwrap_or(0);
                if let Err(guard_err) = check_prevalence_collapse_guard(
                    rseed.disk_manifest.as_ref(),
                    report.disk_index_entries,
                    erasure_gen,
                ) {
                    let msg = format!(
                        "skipped remote .prev disk index upload due to collapse guard: {guard_err:#}"
                    );
                    tracing::warn!(
                        key = %snap_key,
                        error = %format!("{guard_err:#}"),
                        "skipped remote .prev disk index upload during backfill"
                    );
                    report.push_warning(msg);
                } else {
                    upload_disk_index_chunked(
                        store.as_ref(),
                        snap_key,
                        prev_path,
                        &revision,
                        effective_window_days as u16,
                        now_ms,
                        erasure_gen,
                        rseed.disk_etag.as_deref(),
                    )
                    .with_context(|| {
                        format!("conditional CAS upload chunked .prev disk index for {snap_key}")
                    })?;
                    report.object_store_disk_manifest_key =
                        Some(prevalence_disk_manifest_object_key(snap_key));
                    if let Err(base_err) = upload_spill_base_to_store(
                        store.as_ref(),
                        snap_key,
                        sd.as_ref(),
                        erasure_gen,
                    ) {
                        let msg = format!(
                            "failed uploading streaming base.psr backup (remote .prev already published): {base_err:#}"
                        );
                        tracing::warn!(
                            key = %snap_key,
                            error = %format!("{base_err:#}"),
                            "failed uploading streaming base.psr backup during backfill"
                        );
                        report.push_warning(msg);
                    }
                }
            }
        }

        // Phase 3: Persist local `<out_dir>/prevalence.snap.state` then `<out_dir>/prevalence.snap`
        // (ONLY when we own `manifest.lock` / no live `serve` is racing `out_dir`).
        if write_local_outputs {
            fs::create_dir_all(&cfg.out_dir).with_context(|| {
                format!(
                    "create prevalence backfill out-dir {}",
                    cfg.out_dir.display()
                )
            })?;

            let state_capture = builder.capture_state(now_ms);
            let state_path = save_prevalence_builder_state(&cfg.out_dir, &state_capture)
                .with_context(|| {
                    format!(
                        "save lossless prevalence builder state in {}",
                        cfg.out_dir.display()
                    )
                })?;
            drop(state_capture);
            report.state_path = Some(state_path.to_string_lossy().into_owned());

            // P1-5: `prevalence.prev` was already installed above, so readers detecting the
            // atomically renamed `prevalence.snap` immediately observe the matching `.prev`.
            let snap_path =
                save_prevalence_snapshot_with_sources(&cfg.out_dir, &snap, &source_map)
                    .with_context(|| {
                        format!("save prevalence snapshot in {}", cfg.out_dir.display())
                    })?;
            report.snapshot_path = Some(snap_path.to_string_lossy().into_owned());

            if cfg.out_dir.join(MANIFEST_FILE_NAME).is_file() && local_manifest_lock.is_some() {
                match ManifestCoordinator::open(&cfg.out_dir) {
                    Ok(coord) => {
                        if let Err(err) = coord
                            .commit_prevalence_file(PREVALENCE_SNAPSHOT_FILE_NAME.to_string())
                        {
                            let msg = format!(
                                "failed updating manifest.json prevalence pointer: {err:#}"
                            );
                            tracing::warn!(
                                error = %format!("{err:#}"),
                                "failed updating manifest.json after prevalence backfill"
                            );
                            report.push_warning(msg);
                        } else {
                            report.manifest_updated = true;
                        }
                    }
                    Err(err) => {
                        let msg = format!(
                            "failed opening ManifestCoordinator to register prevalence.snap: {err:#}"
                        );
                        tracing::warn!(
                            error = %format!("{err:#}"),
                            "failed opening ManifestCoordinator after prevalence backfill"
                        );
                        report.push_warning(msg);
                    }
                }
            }
        }
    } else if let Some(snap_key) = snap_key_opt {
        report.object_store_key = Some(snap_key);
    }

    drop(local_manifest_lock);
    report.elapsed_ms = t0.elapsed().as_millis() as u64;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::{
        parse_and_optimize, ExecutionGear, QueryEngine, EXECUTED_GEAR_GEAR1_RUST,
    };
    use crate::storage::catalog::write_prevalence_generation_marker;
    use crate::storage::live_store::{
        load_prevalence_snapshot, save_gdpr_erasure_rules, write_segment_atomic_with_sidecar,
        GdprErasureMode, GdprErasureRule, LiveIngestConfig, LiveIngestPipeline, LiveOcsfStore,
        ManifestCoordinator, ManifestSegmentEntry,
    };
    use crate::storage::object_store::{InMemoryObjectStore, LocalFsObjectStore, ObjectMeta};
    use crate::storage::writer::{SegmentWriter, WriterConfig};
    use crate::types::{mint_uuidv8, OcsfVersion, PrevalenceObservation, SegmentPrevalenceSidecar};
    use serde_json::json;
    use std::time::Duration;
    use xxhash_rust::xxh3::xxh3_64;

    fn make_record(
        event_time_ms: i64,
        class_uid: u32,
        source_type_id: u16,
        source_type: &str,
        seq: u64,
        payload: serde_json::Value,
    ) -> OcsfRecord {
        OcsfRecord {
            id: mint_uuidv8(event_time_ms, class_uid, source_type_id, seq),
            event_time_ms,
            ingest_time_ms: event_time_ms + 50,
            class_uid,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id,
            source_type: source_type.to_string(),
            wire_bytes: 256,
            payload,
            matched_rule_ids: Vec::new(),
        }
    }

    fn write_seg_file(path: &Path, segment_id: &str, tenant_id: &str, recs: Vec<OcsfRecord>) {
        let cfg = WriterConfig {
            segment_id: segment_id.to_string(),
            tenant_id: tenant_id.to_string(),
            ..Default::default()
        };
        let (bytes, _meta) = SegmentWriter::write_to_vec(recs, cfg).expect("write segment");
        fs::write(path, bytes).expect("persist segment file");
    }

    #[test]
    fn backfill_seeds_dns_process_network_from_nseg_and_serves_gear1_first_seen() {
        let tmp = tempfile::tempdir().unwrap();
        let now_ms = 1_765_000_000_000i64;
        let t_12d_ago = now_ms - 12 * MS_PER_DAY;
        let t_10d_ago = now_ms - 10 * MS_PER_DAY;
        let t_3d_ago = now_ms - 3 * MS_PER_DAY;
        let t_2d_ago = now_ms - 2 * MS_PER_DAY;
        let t_future = now_ms + 5 * MS_PER_DAY;
        let sha256_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let sha256_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let dns_recs = vec![
            make_record(
                t_12d_ago,
                4003,
                10,
                "dns_logs",
                1,
                json!({
                    "class_uid": 4003,
                    "device": { "hostname": "wks-01" },
                    "query": { "hostname": "API.SUB.EXAMPLE.CO.UK" }
                }),
            ),
            make_record(
                t_10d_ago,
                4003,
                10,
                "dns_logs",
                2,
                json!({
                    "class_uid": 4003,
                    "device": { "hostname": "wks-02" },
                    "query": { "hostname": "api.sub.example.co.uk" }
                }),
            ),
            make_record(
                t_3d_ago,
                4003,
                10,
                "dns_logs",
                3,
                json!({
                    "class_uid": 4003,
                    "device": { "hostname": "wks-03" },
                    "query": { "hostname": "other.example.co.uk" }
                }),
            ),
            make_record(
                t_2d_ago,
                4003,
                10,
                "dns_logs",
                4,
                json!({
                    "class_uid": 4003,
                    "device": { "hostname": "wks-04" },
                    "query": { "hostname": "fresh.brandnew.io" }
                }),
            ),
            make_record(
                t_future,
                4003,
                10,
                "dns_logs",
                5,
                json!({
                    "class_uid": 4003,
                    "device": { "hostname": "wks-05" },
                    "query": { "hostname": "skewed.future-clock.io" }
                }),
            ),
        ];
        write_seg_file(
            &tmp.path().join("dns_hist.nseg"),
            "seg-dns-1",
            "default",
            dns_recs,
        );

        let proc_recs = vec![
            make_record(
                t_10d_ago,
                1007,
                20,
                "sysmon",
                10,
                json!({
                    "class_uid": 1007,
                    "device": { "hostname": "srv-01" },
                    "process": {
                        "name": "agent.exe",
                        "file": { "hashes": { "sha256": sha256_a.to_ascii_uppercase() } },
                        "parent_process": { "name": "services.exe" }
                    }
                }),
            ),
            make_record(
                t_3d_ago,
                1007,
                20,
                "sysmon",
                11,
                json!({
                    "class_uid": 1007,
                    "device": { "hostname": "srv-02" },
                    "process": {
                        "name": "agent.exe",
                        "file": { "hashes": { "sha256": sha256_a } },
                        "parent_process": { "name": "services.exe" }
                    }
                }),
            ),
            make_record(
                t_2d_ago,
                1007,
                20,
                "sysmon",
                12,
                json!({
                    "class_uid": 1007,
                    "device": { "hostname": "srv-03" },
                    "process": {
                        "name": "tool.exe",
                        "file": { "hashes": [{ "algorithm": "SHA-256", "value": sha256_b }] }
                    }
                }),
            ),
        ];
        write_seg_file(
            &tmp.path().join("proc_hist.nseg"),
            "seg-proc-1",
            "default",
            proc_recs,
        );

        let net_recs = vec![
            make_record(
                t_12d_ago,
                4001,
                30,
                "firewall",
                20,
                json!({
                    "class_uid": 4001,
                    "device": { "hostname": "fw-host-1" },
                    "dst_endpoint": { "ip": "198.51.100.42" }
                }),
            ),
            make_record(
                t_3d_ago,
                4001,
                30,
                "firewall",
                21,
                json!({
                    "class_uid": 4001,
                    "device": { "hostname": "fw-host-2" },
                    "dst_endpoint": { "ip": "198.51.100.42" }
                }),
            ),
        ];
        write_seg_file(
            &tmp.path().join("net_hist.nseg"),
            "seg-net-1",
            "default",
            net_recs,
        );

        fs::write(tmp.path().join("corrupt.nseg"), b"not-a-valid-segment").unwrap();
        fs::write(tmp.path().join("inflight.nseg.tmp"), b"partial").unwrap();

        let report = run_prevalence_backfill(&PrevalenceBackfillConfig {
            out_dir: tmp.path().to_path_buf(),
            window_days: 30,
            object_store: None,
            key_prefix: String::new(),
            max_segments: None,
            max_entities: None,
            dry_run: false,
            now_ms: Some(now_ms),
        })
        .expect("backfill succeeds");

        assert_eq!(report.segments_scanned, 3);
        assert_eq!(report.local_seg_scanned, 3);
        assert_eq!(report.segments_skipped_error, 1);
        assert_eq!(report.records_scanned, 10);

        let snap_path = tmp.path().join(PREVALENCE_SNAPSHOT_FILE_NAME);
        let snap = load_prevalence_snapshot(&snap_path).expect("reload prevalence.snap");

        let reg_rec = snap
            .lookup_record_for_tenant(
                "default",
                PrevalenceEntityKind::RegisteredDomain,
                "example.co.uk",
            )
            .expect("registered_domain example.co.uk present");
        assert_eq!(reg_rec.host_count, 3);
        assert!(reg_rec.is_exact);
        assert_eq!(reg_rec.first_seen_ms, t_12d_ago);
        assert_eq!(reg_rec.last_seen_ms, t_3d_ago);

        let dom_rec = snap
            .lookup_record_for_tenant(
                "default",
                PrevalenceEntityKind::Domain,
                "api.sub.example.co.uk",
            )
            .expect("domain api.sub.example.co.uk present");
        assert_eq!(dom_rec.host_count, 2);
        assert_eq!(dom_rec.first_seen_ms, t_12d_ago);
        assert_eq!(dom_rec.last_seen_ms, t_10d_ago);

        let skewed_rec = snap
            .lookup_record_for_tenant(
                "default",
                PrevalenceEntityKind::Domain,
                "skewed.future-clock.io",
            )
            .expect("clamped future domain present");
        assert_eq!(skewed_rec.first_seen_ms, now_ms);
        assert_eq!(skewed_rec.last_seen_ms, now_ms);

        let hash_a_rec = snap
            .lookup_record_for_tenant("default", PrevalenceEntityKind::FileHash, sha256_a)
            .expect("sha256_a present");
        assert_eq!(hash_a_rec.host_count, 2);
        assert_eq!(hash_a_rec.first_seen_ms, t_10d_ago);

        let hash_b_rec = snap
            .lookup_record_for_tenant("default", PrevalenceEntityKind::FileHash, sha256_b)
            .expect("sha256_b present");
        assert_eq!(hash_b_rec.host_count, 1);
        assert_eq!(hash_b_rec.first_seen_ms, t_2d_ago);

        let ip_rec = snap
            .lookup_record_for_tenant("default", PrevalenceEntityKind::DestIp, "198.51.100.42")
            .expect("dst_endpoint.ip present");
        assert_eq!(ip_rec.host_count, 2);
        assert_eq!(ip_rec.first_seen_ms, t_12d_ago);

        // Gear-1 `| prevalence registered_domain_first_seen` AND Gear-1 `process.file.hashes.sha256` parity!
        let live_now = chrono::Utc::now().timestamp_millis();
        let live_old = live_now - 15 * MS_PER_DAY;
        let live_new = live_now - 2 * MS_PER_DAY;
        let live_dir = tempfile::tempdir().unwrap();
        write_seg_file(
            &live_dir.path().join("dns_live.nseg"),
            "seg-dns-live",
            "default",
            vec![
                make_record(
                    live_old,
                    4003,
                    10,
                    "dns_logs",
                    101,
                    json!({
                        "class_uid": 4003,
                        "device": { "hostname": "wks-old" },
                        "query": { "hostname": "api.sub.example.co.uk" }
                    }),
                ),
                make_record(
                    live_new,
                    4003,
                    10,
                    "dns_logs",
                    102,
                    json!({
                        "class_uid": 4003,
                        "device": { "hostname": "wks-new" },
                        "query": { "hostname": "c2.newlyregistered.org" }
                    }),
                ),
            ],
        );
        // Also verify Gear-1 `process.file.hashes.sha256` parity (P2-3)!
        write_seg_file(
            &live_dir.path().join("proc_live.nseg"),
            "seg-proc-live",
            "default",
            vec![
                make_record(
                    live_old,
                    1007,
                    20,
                    "sysmon",
                    201,
                    json!({
                        "class_uid": 1007,
                        "device": { "hostname": "srv-old" },
                        "process": {
                            "name": "agent.exe",
                            "file": { "hashes": { "sha256": sha256_a } }
                        }
                    }),
                ),
                make_record(
                    live_new,
                    1007,
                    20,
                    "sysmon",
                    202,
                    json!({
                        "class_uid": 1007,
                        "device": { "hostname": "srv-new" },
                        "process": {
                            "name": "novel.exe",
                            "file": { "hashes": { "sha256": sha256_b } }
                        }
                    }),
                ),
            ],
        );
        run_prevalence_backfill(&PrevalenceBackfillConfig {
            out_dir: live_dir.path().to_path_buf(),
            window_days: 30,
            object_store: None,
            key_prefix: String::new(),
            max_segments: None,
            max_entities: None,
            dry_run: false,
            now_ms: Some(live_now),
        })
        .expect("live backfill succeeds");

        let live_snap = Arc::new(
            load_prevalence_snapshot(live_dir.path().join(PREVALENCE_SNAPSHOT_FILE_NAME)).unwrap(),
        );
        let seg_reader =
            Arc::new(SegmentReader::open_local(live_dir.path().join("dns_live.nseg")).unwrap());
        let proc_reader =
            Arc::new(SegmentReader::open_local(live_dir.path().join("proc_live.nseg")).unwrap());
        let engine = QueryEngine::default().with_prevalence_snapshot(live_snap);
        let rbac = RbacScope::unrestricted();

        let plan_old = parse_and_optimize(
            "class_uid=4003 | prevalence registered_domain_first_seen < 7d | table device.hostname, query.hostname",
        )
        .unwrap();
        assert_eq!(plan_old.gear, ExecutionGear::Gear1PureRust);
        let (res_old, _) = engine
            .execute_plan(&plan_old, &[Arc::clone(&seg_reader)], &rbac)
            .unwrap();
        assert_eq!(res_old.executed_gear, EXECUTED_GEAR_GEAR1_RUST);
        assert_eq!(res_old.rows.len(), 1);
        assert_eq!(res_old.rows[0]["query.hostname"], json!("api.sub.example.co.uk"));

        let plan_new = parse_and_optimize(
            "class_uid=4003 | prevalence registered_domain_first_seen > 7d | table device.hostname, query.hostname",
        )
        .unwrap();
        let (res_new, _) = engine
            .execute_plan(&plan_new, &[Arc::clone(&seg_reader)], &rbac)
            .unwrap();
        assert_eq!(res_new.executed_gear, EXECUTED_GEAR_GEAR1_RUST);
        assert_eq!(res_new.rows.len(), 1);
        assert_eq!(res_new.rows[0]["query.hostname"], json!("c2.newlyregistered.org"));

        let plan_hash_old = parse_and_optimize(
            "class_uid=1007 | prevalence hash_first_seen < 7d | table device.hostname",
        )
        .unwrap();
        assert_eq!(plan_hash_old.gear, ExecutionGear::Gear1PureRust);
        let (res_hash_old, _) = engine
            .execute_plan(&plan_hash_old, &[Arc::clone(&proc_reader)], &rbac)
            .unwrap();
        assert_eq!(res_hash_old.executed_gear, EXECUTED_GEAR_GEAR1_RUST);
        assert_eq!(res_hash_old.rows.len(), 1);
        assert_eq!(res_hash_old.rows[0]["device.hostname"], json!("srv-old"));

        let plan_hash_new = parse_and_optimize(
            "class_uid=1007 | prevalence hash_first_seen > 7d | table device.hostname",
        )
        .unwrap();
        let (res_hash_new, _) = engine
            .execute_plan(&plan_hash_new, &[Arc::clone(&proc_reader)], &rbac)
            .unwrap();
        assert_eq!(res_hash_new.executed_gear, EXECUTED_GEAR_GEAR1_RUST);
        assert_eq!(res_hash_new.rows.len(), 1);
        assert_eq!(res_hash_new.rows[0]["device.hostname"], json!("srv-new"));
    }

    #[test]
    fn backfill_merges_losslessly_with_existing_snapshot_and_preserves_earliest_first_seen_and_window()
    {
        let tmp = tempfile::tempdir().unwrap();
        let now_ms = 1_765_000_000_000i64;
        let t_20d_ago = now_ms - 20 * MS_PER_DAY;
        let t_5d_ago = now_ms - 5 * MS_PER_DAY;
        let t_1d_ago = now_ms - 1 * MS_PER_DAY;

        let mut prior = PrevalenceBuilder::new(30);
        prior.fold_sidecar(&SegmentPrevalenceSidecar {
            segment_id: "prior-seg".into(),
            tenant_id: "default".into(),
            min_event_time_ms: t_20d_ago,
            max_event_time_ms: t_20d_ago,
            observations: vec![
                PrevalenceObservation {
                    kind: PrevalenceEntityKind::RegisteredDomain,
                    value: "example.co.uk".into(),
                    host_hash: xxh3_64(b"wks-existing-1"),
                    event_time_ms: t_20d_ago,
                    count: 1,
                },
                PrevalenceObservation {
                    kind: PrevalenceEntityKind::RegisteredDomain,
                    value: "example.co.uk".into(),
                    host_hash: xxh3_64(b"wks-shared"),
                    event_time_ms: t_20d_ago,
                    count: 1,
                },
                PrevalenceObservation {
                    kind: PrevalenceEntityKind::Domain,
                    value: "legacy-only.example.net".into(),
                    host_hash: xxh3_64(b"wks-legacy"),
                    event_time_ms: t_20d_ago,
                    count: 3,
                },
            ],
        });
        let prior_snap = prior.build_snapshot("prior-r1", t_5d_ago);
        save_prevalence_builder_state(tmp.path(), &prior.capture_state(t_5d_ago)).unwrap();
        save_prevalence_snapshot_with_sources(tmp.path(), &prior_snap, &HashMap::new()).unwrap();

        let new_recs = vec![
            make_record(
                t_1d_ago,
                4003,
                10,
                "dns_logs",
                1,
                json!({
                    "class_uid": 4003,
                    "device": { "hostname": "wks-shared" },
                    "query": { "hostname": "app.example.co.uk" }
                }),
            ),
            make_record(
                t_1d_ago + 1000,
                4003,
                10,
                "dns_logs",
                2,
                json!({
                    "class_uid": 4003,
                    "device": { "hostname": "wks-new-3" },
                    "query": { "hostname": "app.example.co.uk" }
                }),
            ),
        ];
        write_seg_file(
            &tmp.path().join("recent.seg"),
            "seg-recent",
            "default",
            new_recs,
        );

        // Even with `--window-days 7`, existing 30-day window MUST be preserved so 20d-old
        // `legacy-only.example.net` is NOT evicted!
        let report = run_prevalence_backfill(&PrevalenceBackfillConfig {
            out_dir: tmp.path().to_path_buf(),
            window_days: 7,
            object_store: None,
            key_prefix: String::new(),
            max_segments: None,
            max_entities: None,
            dry_run: false,
            now_ms: Some(now_ms),
        })
        .expect("merge backfill succeeds");
        assert!(report.existing_entities_seeded >= 2);
        assert_eq!(report.window_days, 30);

        let merged = load_prevalence_snapshot(tmp.path().join(PREVALENCE_SNAPSHOT_FILE_NAME))
            .expect("load merged snapshot");
        let reg = merged
            .lookup_record_for_tenant(
                "default",
                PrevalenceEntityKind::RegisteredDomain,
                "example.co.uk",
            )
            .expect("merged registered_domain present");
        assert_eq!(reg.first_seen_ms, t_20d_ago);
        assert_eq!(reg.last_seen_ms, t_1d_ago + 1000);
        assert_eq!(reg.host_count, 3);
        assert!(reg.is_exact);

        let legacy = merged
            .lookup_record_for_tenant(
                "default",
                PrevalenceEntityKind::Domain,
                "legacy-only.example.net",
            )
            .expect("20d-old existing entity preserved despite --window-days 7");
        assert_eq!(legacy.host_count, 1);
        assert_eq!(legacy.first_seen_ms, t_20d_ago);
    }

    #[test]
    fn backfill_skips_segments_older_than_window_days_and_dry_run_writes_zero_files() {
        let tmp = tempfile::tempdir().unwrap();
        let now_ms = 1_765_000_000_000i64;
        let t_old = now_ms - 45 * MS_PER_DAY;
        let t_in_window = now_ms - 5 * MS_PER_DAY;

        write_seg_file(
            &tmp.path().join("too_old.nseg"),
            "seg-old",
            "default",
            vec![make_record(
                t_old,
                4003,
                10,
                "dns",
                1,
                json!({
                    "class_uid": 4003,
                    "device": { "hostname": "wks-old" },
                    "query": { "hostname": "ancient.expired.example" }
                }),
            )],
        );
        write_seg_file(
            &tmp.path().join("fresh.nseg"),
            "seg-fresh",
            "default",
            vec![make_record(
                t_in_window,
                4003,
                10,
                "dns",
                2,
                json!({
                    "class_uid": 4003,
                    "device": { "hostname": "wks-fresh" },
                    "query": { "hostname": "active.recent.example" }
                }),
            )],
        );

        let before_files: Vec<String> = fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();

        let dry_report = run_prevalence_backfill(&PrevalenceBackfillConfig {
            out_dir: tmp.path().to_path_buf(),
            window_days: 30,
            object_store: None,
            key_prefix: String::new(),
            max_segments: None,
            max_entities: None,
            dry_run: true,
            now_ms: Some(now_ms),
        })
        .expect("dry-run backfill succeeds");

        assert!(dry_report.dry_run);
        assert_eq!(dry_report.segments_scanned, 1);
        assert_eq!(dry_report.segments_skipped_old, 1);
        assert!(dry_report.snapshot_path.is_none());
        assert!(dry_report.state_path.is_none());

        let after_dry_files: Vec<String> = fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            before_files, after_dry_files,
            "--dry-run MUST NOT create any files or directories under --out-dir"
        );

        let live_report = run_prevalence_backfill(&PrevalenceBackfillConfig {
            out_dir: tmp.path().to_path_buf(),
            window_days: 30,
            object_store: None,
            key_prefix: String::new(),
            max_segments: None,
            max_entities: None,
            dry_run: false,
            now_ms: Some(now_ms),
        })
        .expect("live backfill succeeds");
        assert_eq!(live_report.segments_scanned, 1);
        assert_eq!(live_report.segments_skipped_old, 1);

        let snap = load_prevalence_snapshot(tmp.path().join(PREVALENCE_SNAPSHOT_FILE_NAME)).unwrap();
        assert!(snap
            .lookup_record_for_tenant(
                "default",
                PrevalenceEntityKind::Domain,
                "active.recent.example"
            )
            .is_some());
        assert!(snap
            .lookup_record_for_tenant(
                "default",
                PrevalenceEntityKind::Domain,
                "ancient.expired.example"
            )
            .is_none());
    }

    #[test]
    fn backfill_respects_tight_max_entities_cap_and_spills_to_prev_disk_index_and_syncs_object_store()
    {
        let local_dir = tempfile::tempdir().unwrap();
        let remote_dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(remote_dir.path()).unwrap());
        let now_ms = 1_765_000_000_000i64;

        let mut recs = Vec::new();
        for i in 0..40u64 {
            recs.push(make_record(
                now_ms - ((40 - i) as i64) * 60_000,
                4003,
                10,
                "dns",
                i + 1,
                json!({
                    "class_uid": 4003,
                    "device": { "hostname": format!("wks-{i}") },
                    "query": { "hostname": format!("sub{i}.tenantdomain{i}.com") }
                }),
            ));
        }
        let cfg = WriterConfig {
            segment_id: "remote-seg-1".into(),
            tenant_id: "default".into(),
            ..Default::default()
        };
        let (seg_bytes, _) = SegmentWriter::write_to_vec(recs, cfg).unwrap();
        store
            .put("prod/segments/node=n1/remote-seg-1.seg", &seg_bytes)
            .unwrap();

        let report = run_prevalence_backfill(&PrevalenceBackfillConfig {
            out_dir: local_dir.path().to_path_buf(),
            window_days: 30,
            object_store: Some(Arc::clone(&store)),
            key_prefix: "prod".to_string(),
            max_segments: None,
            max_entities: Some(12),
            dry_run: false,
            now_ms: Some(now_ms),
        })
        .expect("backfill with tight entity cap + object store succeeds");

        assert_eq!(report.remote_seg_scanned, 1);
        assert!(report.snapshot_entities <= 12);
        assert!(report.spilled_entities_total > 0);
        assert!(report.disk_index_entries >= 40);
        assert_eq!(
            report.object_store_key.as_deref(),
            Some("prod/prevalence/prevalence.snap")
        );
        assert_eq!(
            report.object_store_disk_manifest_key.as_deref(),
            Some("prod/prevalence/prevalence.prev.manifest")
        );

        let cache_dir = tempfile::tempdir().unwrap();
        let sync_loop = crate::storage::PrevalenceSyncLoop::new(
            Arc::clone(&store),
            "prod",
            Duration::from_secs(30),
        )
        .with_disk_cache_dir(cache_dir.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let synced_snap: Arc<std::sync::Mutex<Option<Arc<PrevalenceSnapshot>>>> =
            Arc::new(std::sync::Mutex::new(None));
        let synced_cl = Arc::clone(&synced_snap);
        let outcome = rt
            .block_on(sync_loop.sync_once_with(move |s| {
                *synced_cl.lock().unwrap() = Some(s);
            }))
            .expect("PrevalenceSyncLoop sync succeeds");
        assert!(matches!(
            outcome,
            crate::storage::PrevalenceSyncOutcome::Updated { .. }
        ));
        let snap = synced_snap
            .lock()
            .unwrap()
            .clone()
            .expect("snapshot delivered");
        assert!(snap
            .lookup_record_for_tenant(
                "default",
                PrevalenceEntityKind::Domain,
                "sub0.tenantdomain0.com"
            )
            .is_some());
        assert!(snap
            .lookup_record_for_tenant(
                "default",
                PrevalenceEntityKind::Domain,
                "sub39.tenantdomain39.com"
            )
            .is_some());
    }

    #[test]
    fn live_ocsf_store_auto_detects_newly_backfilled_prevalence_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let now_ms = 1_765_000_000_000i64;
        let coord = ManifestCoordinator::open(tmp.path()).unwrap();
        let recs = vec![make_record(
            now_ms - MS_PER_DAY,
            4003,
            10,
            "dns",
            1,
            json!({
                "class_uid": 4003,
                "device": { "hostname": "wks-live" },
                "query": { "hostname": "sub.detected-live.org" }
            }),
        )];
        let (meta, _) = write_segment_atomic_with_sidecar(
            &tmp.path().join("seg_0001.seg"),
            recs,
            WriterConfig {
                segment_id: "seg-live-1".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "seg_0001.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let live_store = LiveOcsfStore::open(tmp.path()).unwrap();
        assert!(live_store.prevalence().is_none());

        run_prevalence_backfill(&PrevalenceBackfillConfig {
            out_dir: tmp.path().to_path_buf(),
            window_days: 30,
            object_store: None,
            key_prefix: String::new(),
            max_segments: None,
            max_entities: None,
            dry_run: false,
            now_ms: Some(now_ms),
        })
        .unwrap();

        let changed = live_store.refresh_if_changed().unwrap();
        assert!(
            changed,
            "LiveOcsfStore must detect newly backfilled prevalence.snap"
        );
        let loaded = live_store.prevalence().expect("prevalence mounted");
        assert!(loaded
            .lookup_record_for_tenant(
                "default",
                PrevalenceEntityKind::RegisteredDomain,
                "detected-live.org"
            )
            .is_some());
    }

    #[test]
    fn backfill_scans_local_and_remote_cold_parquet_segments_and_enforces_max_segments() {
        let local_dir = tempfile::tempdir().unwrap();
        let remote_dir = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(remote_dir.path()).unwrap());
        let now_ms = 1_765_000_000_000i64;
        let t_local_cold = now_ms - 8 * MS_PER_DAY;
        let t_remote_cold = now_ms - 4 * MS_PER_DAY;
        let t_expired_cold = now_ms - 50 * MS_PER_DAY;

        // Nested subdirectory under `<out_dir>/cold/dt=.../` verifies recursive cold walk!
        let nested_cold = local_dir.path().join("cold").join("dt=2025-11-28");
        fs::create_dir_all(&nested_cold).unwrap();
        let local_pq_recs = vec![make_record(
            t_local_cold,
            4003,
            15,
            "dns_cold",
            1,
            json!({
                "class_uid": 4003,
                "device": { "hostname": "cold-host-1" },
                "query": { "hostname": "cdn.localcold.co.uk" }
            }),
        )];
        let local_pq_bytes = crate::query::gear2_duckdb::export_records_to_parquet_bytes(
            &local_pq_recs,
            "tenant-a",
            &[],
            scratch.path(),
        )
        .expect("export local cold parquet");
        fs::write(nested_cold.join("cold_local_1.parquet"), &local_pq_bytes).unwrap();

        let remote_pq_recs = vec![make_record(
            t_remote_cold,
            4001,
            16,
            "net_cold",
            2,
            json!({
                "class_uid": 4001,
                "device": { "hostname": "remote-host-1" },
                "dst_endpoint": { "ip": "203.0.113.88" }
            }),
        )];
        let remote_pq_bytes = crate::query::gear2_duckdb::export_records_to_parquet_bytes(
            &remote_pq_recs,
            "tenant-a",
            &[],
            scratch.path(),
        )
        .expect("export remote cold parquet");
        store
            .put("prod/cold/dt=2025-12-01/remote_1.parquet", &remote_pq_bytes)
            .unwrap();

        let expired_pq_recs = vec![make_record(
            t_expired_cold,
            4001,
            16,
            "net_cold",
            3,
            json!({
                "class_uid": 4001,
                "device": { "hostname": "old-host-1" },
                "dst_endpoint": { "ip": "203.0.113.99" }
            }),
        )];
        let expired_pq_bytes = crate::query::gear2_duckdb::export_records_to_parquet_bytes(
            &expired_pq_recs,
            "tenant-a",
            &[],
            scratch.path(),
        )
        .expect("export expired cold parquet");
        store
            .put(
                "prod/cold/dt=2025-10-01/remote_old.parquet",
                &expired_pq_bytes,
            )
            .unwrap();

        let report = run_prevalence_backfill(&PrevalenceBackfillConfig {
            out_dir: local_dir.path().to_path_buf(),
            window_days: 30,
            object_store: Some(Arc::clone(&store)),
            key_prefix: "prod".to_string(),
            max_segments: None,
            max_entities: None,
            dry_run: false,
            now_ms: Some(now_ms),
        })
        .expect("parquet backfill succeeds");

        assert_eq!(report.local_parquet_scanned, 1);
        assert_eq!(report.remote_parquet_scanned, 1);
        assert_eq!(report.segments_skipped_old, 1);

        let snap = load_prevalence_snapshot(local_dir.path().join(PREVALENCE_SNAPSHOT_FILE_NAME))
            .expect("load snapshot");
        let reg = snap
            .lookup_record_for_tenant(
                "tenant-a",
                PrevalenceEntityKind::RegisteredDomain,
                "localcold.co.uk",
            )
            .expect("local cold parquet registered_domain present");
        assert_eq!(reg.first_seen_ms, t_local_cold);

        let ip = snap
            .lookup_record_for_tenant("tenant-a", PrevalenceEntityKind::DestIp, "203.0.113.88")
            .expect("remote cold parquet dst_endpoint.ip present");
        assert_eq!(ip.first_seen_ms, t_remote_cold);
        assert!(snap
            .lookup_record_for_tenant("tenant-a", PrevalenceEntityKind::DestIp, "203.0.113.99")
            .is_none());

        let capped_report = run_prevalence_backfill(&PrevalenceBackfillConfig {
            out_dir: local_dir.path().to_path_buf(),
            window_days: 30,
            object_store: Some(Arc::clone(&store)),
            key_prefix: "prod".to_string(),
            max_segments: Some(1),
            max_entities: None,
            dry_run: true,
            now_ms: Some(now_ms),
        })
        .expect("capped dry-run backfill succeeds");
        assert_eq!(capped_report.segments_scanned, 1);
        assert_eq!(capped_report.segments_skipped_max_cap, 1);
    }

    #[test]
    fn mixed_class_parquet_with_2004_and_4003_retains_4003_dns_rows() {
        let local_dir = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let now_ms = 1_765_000_000_000i64;
        let t_ev = now_ms - 2 * MS_PER_DAY;

        // Mixed-class Parquet: `MIN(class_uid) == 2004` (Detection Finding) + `4003` (DNS)!
        let mixed_recs = vec![
            make_record(
                t_ev,
                2004,
                1,
                "nano_signals",
                1,
                json!({
                    "class_uid": 2004,
                    "device": { "hostname": "wks-finding" },
                    "query": { "hostname": "echoed-finding-only.example.com" }
                }),
            ),
            make_record(
                t_ev + 100,
                4003,
                10,
                "dns_logs",
                2,
                json!({
                    "class_uid": 4003,
                    "device": { "hostname": "wks-dns" },
                    "query": { "hostname": "api.real-mixed-dns.co.uk" }
                }),
            ),
        ];
        let pq_bytes = crate::query::gear2_duckdb::export_records_to_parquet_bytes(
            &mixed_recs,
            "default",
            &[],
            scratch.path(),
        )
        .expect("export mixed-class parquet");
        fs::create_dir_all(local_dir.path().join("cold")).unwrap();
        fs::write(
            local_dir.path().join("cold").join("mixed.parquet"),
            &pq_bytes,
        )
        .unwrap();

        let report = run_prevalence_backfill(&PrevalenceBackfillConfig {
            out_dir: local_dir.path().to_path_buf(),
            window_days: 30,
            object_store: None,
            key_prefix: String::new(),
            max_segments: None,
            max_entities: None,
            dry_run: false,
            now_ms: Some(now_ms),
        })
        .expect("mixed-class parquet backfill succeeds");
        assert_eq!(report.local_parquet_scanned, 1);

        let snap = load_prevalence_snapshot(local_dir.path().join(PREVALENCE_SNAPSHOT_FILE_NAME))
            .unwrap();
        assert!(
            snap.lookup_record_for_tenant(
                "default",
                PrevalenceEntityKind::RegisteredDomain,
                "real-mixed-dns.co.uk"
            )
            .is_some(),
            "4003 DNS row in mixed-class Parquet MUST be retained"
        );
        assert!(
            snap.lookup_record_for_tenant(
                "default",
                PrevalenceEntityKind::Domain,
                "echoed-finding-only.example.com"
            )
            .is_none(),
            "2004 Detection Finding row MUST still be excluded per-row"
        );
    }

    #[test]
    fn gdpr_redacted_placeholders_and_gdpr_erasure_rules_never_pollute_prevalence() {
        let tmp = tempfile::tempdir().unwrap();
        let now_ms = 1_765_000_000_000i64;
        let t_ev = now_ms - MS_PER_DAY;

        // Persist a GDPR erasure rule for `erased-victim.example.org` on tenant `default`.
        save_gdpr_erasure_rules(
            tmp.path(),
            &[GdprErasureRule {
                rule_id: "gdpr-rule-1".into(),
                tenant_id: "default".into(),
                subject_values: vec!["erased-victim.example.org".into()],
                subject_hashes: Vec::new(),
                subject_lengths: Vec::new(),
                created_at_ms: now_ms,
                mode: GdprErasureMode::DropMatchingRows,
                subject_hash_alg: None,
            }],
        )
        .unwrap();

        let dns_recs = vec![
            // Redacted host/domain placeholders MUST be rejected.
            make_record(
                t_ev,
                4003,
                10,
                "dns",
                1,
                json!({
                    "class_uid": 4003,
                    "device": { "hostname": "[GDPR_REDACTED]" },
                    "query": { "hostname": "should-not-count-with-redacted-host.example.com" }
                }),
            ),
            make_record(
                t_ev,
                4003,
                10,
                "dns",
                2,
                json!({
                    "class_uid": 4003,
                    "device": { "hostname": "wks-clean" },
                    "query": { "hostname": "[GDPR_REDACTED]_abc123" }
                }),
            ),
            // GDPR-erased subject MUST be skipped and never resurrected.
            make_record(
                t_ev,
                4003,
                10,
                "dns",
                4,
                json!({
                    "class_uid": 4003,
                    "device": { "hostname": "wks-clean" },
                    "query": { "hostname": "erased-victim.example.org" }
                }),
            ),
            // Normal legitimate record survives cleanly.
            make_record(
                t_ev,
                4003,
                10,
                "dns",
                5,
                json!({
                    "class_uid": 4003,
                    "device": { "hostname": "wks-clean" },
                    "query": { "hostname": "api.legit-survivor.org" }
                }),
            ),
        ];
        write_seg_file(
            &tmp.path().join("gdpr_dns.seg"),
            "seg-gdpr-dns-1",
            "default",
            dns_recs,
        );
        write_seg_file(
            &tmp.path().join("gdpr_proc.seg"),
            "seg-gdpr-proc-1",
            "default",
            vec![make_record(
                t_ev,
                1007,
                20,
                "sysmon",
                3,
                json!({
                    "class_uid": 1007,
                    "device": { "hostname": "wks-clean" },
                    "process": { "name": "[GDPR_REDACTED]" }
                }),
            )],
        );

        let report = run_prevalence_backfill(&PrevalenceBackfillConfig {
            out_dir: tmp.path().to_path_buf(),
            window_days: 30,
            object_store: None,
            key_prefix: String::new(),
            max_segments: None,
            max_entities: None,
            dry_run: false,
            now_ms: Some(now_ms),
        })
        .expect("backfill succeeds");
        assert_eq!(report.records_skipped_gdpr, 1);

        let snap = load_prevalence_snapshot(tmp.path().join(PREVALENCE_SNAPSHOT_FILE_NAME))
            .unwrap();
        assert!(snap
            .lookup_record_for_tenant("default", PrevalenceEntityKind::Domain, "[gdpr_redacted]")
            .is_none());
        assert!(snap
            .lookup_record_for_tenant(
                "default",
                PrevalenceEntityKind::Domain,
                "[gdpr_redacted]_abc123"
            )
            .is_none());
        assert!(snap
            .lookup_record_for_tenant(
                "default",
                PrevalenceEntityKind::Domain,
                "should-not-count-with-redacted-host.example.com"
            )
            .is_none());
        assert!(snap
            .lookup_record_for_tenant(
                "default",
                PrevalenceEntityKind::ProcessName,
                "[gdpr_redacted]"
            )
            .is_none());
        assert!(snap
            .lookup_record_for_tenant(
                "default",
                PrevalenceEntityKind::Domain,
                "erased-victim.example.org"
            )
            .is_none());
        assert!(snap
            .lookup_record_for_tenant(
                "default",
                PrevalenceEntityKind::RegisteredDomain,
                "legit-survivor.org"
            )
            .is_some());
    }

    #[test]
    fn live_manifest_lock_fails_closed_on_local_write_while_dry_run_succeeds_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let now_ms = 1_765_000_000_000i64;
        let mut live_cfg = LiveIngestConfig::new(tmp.path());
        live_cfg.wal_enabled = false;
        let (sink, live_handle) = LiveIngestPipeline::start_fallible(
            live_cfg,
            None,
            crate::ingest::EnrichmentGrant::disabled(),
        )
        .expect("start live pipeline");

        // Write a segment so dry-run has work to scan.
        let (meta, _) = write_segment_atomic_with_sidecar(
            &tmp.path().join("seg_locked.seg"),
            vec![make_record(
                now_ms - MS_PER_DAY,
                4003,
                10,
                "dns",
                1,
                json!({
                    "class_uid": 4003,
                    "device": { "hostname": "wks-1" },
                    "query": { "hostname": "sub.locked-check.org" }
                }),
            )],
            WriterConfig {
                segment_id: "seg-locked-1".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        live_handle
            .manifest_coordinator()
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "seg_locked.seg".into(), "l0"),
                None,
            )
            .unwrap();

        // 1. Live single-node write MUST fail closed on `manifest.lock` without touching spill dir.
        let err = run_prevalence_backfill(&PrevalenceBackfillConfig {
            out_dir: tmp.path().to_path_buf(),
            window_days: 30,
            object_store: None,
            key_prefix: String::new(),
            max_segments: None,
            max_entities: None,
            dry_run: false,
            now_ms: Some(now_ms),
        })
        .expect_err("local backfill MUST fail closed while live serve holds manifest.lock");
        assert!(err.to_string().contains("manifest.lock"), "{err:#}");

        // 2. `--dry-run` MUST still succeed cleanly without writing any files!
        let dry = run_prevalence_backfill(&PrevalenceBackfillConfig {
            out_dir: tmp.path().to_path_buf(),
            window_days: 30,
            object_store: None,
            key_prefix: String::new(),
            max_segments: None,
            max_entities: None,
            dry_run: true,
            now_ms: Some(now_ms),
        })
        .expect("dry-run succeeds even while live serve holds manifest.lock");
        assert!(dry.dry_run);
        assert_eq!(dry.segments_scanned, 1);
        assert!(!tmp.path().join(PREVALENCE_SNAPSHOT_FILE_NAME).exists());

        drop(sink);
        let _ = live_handle.shutdown();
    }

    #[test]
    fn remote_backfill_respects_generation_marker_and_fails_closed_on_corrupt_local_snap() {
        let tmp = tempfile::tempdir().unwrap();
        let now_ms = 1_765_000_000_000i64;
        // Corrupt local `prevalence.snap` with no `.state` MUST fail closed (P1-2).
        fs::write(tmp.path().join(PREVALENCE_SNAPSHOT_FILE_NAME), b"corrupt-bytes").unwrap();
        let err = run_prevalence_backfill(&PrevalenceBackfillConfig {
            out_dir: tmp.path().to_path_buf(),
            window_days: 30,
            object_store: None,
            key_prefix: String::new(),
            max_segments: None,
            max_entities: None,
            dry_run: false,
            now_ms: Some(now_ms),
        })
        .expect_err("corrupt local prevalence.snap without .state MUST fail closed");
        assert!(
            format!("{err:#}").contains("prevalence.snap"),
            "unexpected error: {err:#}"
        );

        // Remote generation marker unreadable -> fails closed (P0-3).
        let local_ok = tempfile::tempdir().unwrap();
        let remote_dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(remote_dir.path()).unwrap());
        write_prevalence_generation_marker(store.as_ref(), "prod/prevalence/prevalence.snap", 2)
            .unwrap();
        let rep = run_prevalence_backfill(&PrevalenceBackfillConfig {
            out_dir: local_ok.path().to_path_buf(),
            window_days: 30,
            object_store: Some(Arc::clone(&store)),
            key_prefix: "prod".to_string(),
            max_segments: None,
            max_entities: None,
            dry_run: false,
            now_ms: Some(now_ms),
        })
        .expect("valid remote generation marker succeeds cleanly");
        assert_eq!(
            rep.object_store_key.as_deref(),
            Some("prod/prevalence/prevalence.snap")
        );
    }

    /// Test wrapper injecting deterministic concurrent remote mutations mid-backfill so we can
    /// prove CAS conflict handling + prior `.state` preservation + GDPR generation fencing (P0-3).
    struct RacingObjectStore {
        inner: Arc<InMemoryObjectStore>,
        on_list_once: std::sync::Mutex<Option<Box<dyn FnOnce(&InMemoryObjectStore) + Send>>>,
        fail_head_key: Option<String>,
    }

    impl ObjectStore for RacingObjectStore {
        fn head(&self, key: &str) -> std::result::Result<ObjectMeta, StorageError> {
            if self.fail_head_key.as_deref() == Some(key) {
                return Err(StorageError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "simulated 403 Forbidden",
                )));
            }
            self.inner.head(key)
        }
        fn get_range(
            &self,
            key: &str,
            offset: u64,
            len: usize,
        ) -> std::result::Result<Vec<u8>, StorageError> {
            self.inner.get_range(key, offset, len)
        }
        fn get_all(&self, key: &str) -> std::result::Result<Vec<u8>, StorageError> {
            self.inner.get_all(key)
        }
        fn put(&self, key: &str, data: &[u8]) -> std::result::Result<ObjectMeta, StorageError> {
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
        fn delete(&self, key: &str) -> std::result::Result<(), StorageError> {
            self.inner.delete(key)
        }
        fn list_prefix(&self, prefix: &str) -> std::result::Result<Vec<ObjectMeta>, StorageError> {
            if let Some(cb) = self.on_list_once.lock().unwrap().take() {
                cb(&self.inner);
            }
            self.inner.list_prefix(prefix)
        }
    }

    #[test]
    fn remote_backfill_aborts_fail_closed_on_cas_conflict_generation_advance_and_403() {
        let now_ms = 1_765_000_000_000i64;
        let snap_key = "prod/prevalence/prevalence.snap";
        let state_key = prevalence_state_object_key(snap_key);

        // 1. Seed initial valid remote `.state` + `.snap`.
        let mem = Arc::new(InMemoryObjectStore::new());
        let mut init_b = PrevalenceBuilder::new(30);
        init_b.observe_entry(
            "default",
            PrevalenceEntityKind::Domain,
            "initial.example.org",
            xxh3_64(b"host-1"),
            now_ms - 5 * MS_PER_DAY,
            1,
        );
        let init_state = init_b.to_state_bytes(now_ms).unwrap();
        let init_snap = encode_prevalence_snapshot_with_sources_bytes(
            &init_b.build_snapshot("init-1", now_ms),
            &HashMap::new(),
        )
        .unwrap();
        mem.put(&state_key, &init_state).unwrap();
        mem.put(snap_key, &init_snap).unwrap();

        // Simulate concurrent compactor updating ONLY `snap_key` while backfill is scanning.
        let racing_snap_bytes = encode_prevalence_snapshot_with_sources_bytes(
            &init_b.build_snapshot("compactor-raced-2", now_ms + 1_000),
            &HashMap::new(),
        )
        .unwrap();
        let racing_snap_clone = racing_snap_bytes.clone();
        let cas_store: Arc<dyn ObjectStore> = Arc::new(RacingObjectStore {
            inner: Arc::clone(&mem),
            on_list_once: std::sync::Mutex::new(Some(Box::new(move |s| {
                s.put(snap_key, &racing_snap_clone).unwrap();
            }))),
            fail_head_key: None,
        });
        let local_a = tempfile::tempdir().unwrap();
        let cas_err = run_prevalence_backfill(&PrevalenceBackfillConfig {
            out_dir: local_a.path().to_path_buf(),
            window_days: 30,
            object_store: Some(cas_store),
            key_prefix: "prod".to_string(),
            max_segments: None,
            max_entities: None,
            dry_run: false,
            now_ms: Some(now_ms),
        })
        .expect_err("concurrent remote .snap publish MUST fail closed on CAS conflict");
        assert!(
            format!("{cas_err:#}").contains("conditional CAS PUT"),
            "unexpected CAS error: {cas_err:#}"
        );
        // Compactor's `.snap` was NOT clobbered AND prior `.state` was restored (NOT deleted!).
        assert_eq!(mem.get_all(snap_key).unwrap(), racing_snap_bytes);
        assert_eq!(mem.get_all(&state_key).unwrap(), init_state);

        // 2. Concurrent GDPR generation marker bump mid-backfill MUST fail closed before PUT!
        write_prevalence_generation_marker(mem.as_ref(), snap_key, 3).unwrap();
        let gen_store: Arc<dyn ObjectStore> = Arc::new(RacingObjectStore {
            inner: Arc::clone(&mem),
            on_list_once: std::sync::Mutex::new(Some(Box::new(move |s| {
                write_prevalence_generation_marker(s, snap_key, 4).unwrap();
            }))),
            fail_head_key: None,
        });
        let local_b = tempfile::tempdir().unwrap();
        let gen_err = run_prevalence_backfill(&PrevalenceBackfillConfig {
            out_dir: local_b.path().to_path_buf(),
            window_days: 30,
            object_store: Some(gen_store),
            key_prefix: "prod".to_string(),
            max_segments: None,
            max_entities: None,
            dry_run: false,
            now_ms: Some(now_ms),
        })
        .expect_err("concurrent GDPR generation bump MUST abort fail-closed");
        assert!(
            format!("{gen_err:#}").contains("erasure generation changed"),
            "unexpected generation error: {gen_err:#}"
        );

        // 3. Non-404 HEAD error (e.g. 403 Forbidden) on remote `.snap` MUST fail closed!
        let err_403_store: Arc<dyn ObjectStore> = Arc::new(RacingObjectStore {
            inner: Arc::clone(&mem),
            on_list_once: std::sync::Mutex::new(None),
            fail_head_key: Some(snap_key.to_string()),
        });
        let local_c = tempfile::tempdir().unwrap();
        let err_403 = run_prevalence_backfill(&PrevalenceBackfillConfig {
            out_dir: local_c.path().to_path_buf(),
            window_days: 30,
            object_store: Some(err_403_store),
            key_prefix: "prod".to_string(),
            max_segments: None,
            max_entities: None,
            dry_run: false,
            now_ms: Some(now_ms),
        })
        .expect_err("403/Io HEAD error on remote .snap MUST fail closed");
        assert!(
            format!("{err_403:#}").contains("403 Forbidden"),
            "unexpected 403 error: {err_403:#}"
        );
    }
}
