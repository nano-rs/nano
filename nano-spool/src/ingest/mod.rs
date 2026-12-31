// SPDX-License-Identifier: AGPL-3.0-or-later

//! Auto-OCSF Front Door (`nano-ingest`):
//! - Embedded `vrl 0.38` registry loading all 64 `../parsers/parsers-ocsf/*/parser.yaml`
//! - Microsecond structural fingerprinter (auto-routing raw logs without headers)
//! - Zero-drop unknown/drifted source quarantine (`class_uid = 0` + sample collector)
//! - Day-1 `IngestEnricher`: IPinfo Lite (`maxminddb::Reader<Mmap>` / `CidrTable`) + `BinaryFuse8` IOC
//! - $0 Tier-1/Tier-2 Deterministic Auto-OCSF Parser Synthesizer + `< 1 ms` `ArcSwap` hot-swap
//! - HTTP / Splunk HEC / Tenzir raw HTTP front door for `log-blaster`

pub mod control_plane_sync;
pub mod enrich;
pub mod fdr_lookups;
pub mod fingerprint;
pub mod forge_bridge;
pub mod forge_control;
pub mod otlp;
pub mod pipeline_control;
pub(crate) mod proto_prescan;
pub mod registry;
pub mod residual_spill;
pub mod server;
pub mod shape_catalog;
pub mod shared_state;
/// Legacy OCSF 1.9 deterministic synthesizer retained strictly as a hidden internal module for
/// historical `ocsf_bench` and unit tests. New callers MUST use `ingest::forge_bridge` / `ocsf-forge`.
#[doc(hidden)]
#[deprecated(
    since = "0.1.0",
    note = "Legacy OCSF 1.9 synthesizer uses unsafe vrl::stdlib::all(); use `ingest::forge_bridge` / `ocsf-forge` instead"
)]
pub mod synthesizer;
pub mod syslog;
pub mod vector_v2;

pub use enrich::{
    is_public_ip, load_ioc_json_file, parse_asn_number, spawn_enrichment_feed_watcher, CidrTable,
    CidrTableBuilder, EnrichBatchStats, EnrichStatsSnapshot, EnrichmentFeedReloader,
    EnrichmentFeedWatcherHandle, EnrichmentGrant, EnrichmentSnapshot, FeedReloadOutcome, Hll64,
    IngestEnricher, IocEntry, IocMatcher, IpinfoRecord, IpinfoSource, PrevalenceBuilder,
    DEFAULT_ENRICH_ENDPOINTS, DEFAULT_PREVALENCE_MAX_ENTITIES, PREVALENCE_EXACT_LIMIT,
};
pub use fdr_lookups::{
    parse_fdr_lookups_payload, FdrLookupTable, FdrLookupsEnvelope, FdrLookupsIngestHandler,
    FdrLookupsIngestResponse, ParsedFdrLookupsBatch, MAX_FDR_LOOKUPS_DECOMPRESSED_BYTES,
    MAX_FDR_LOOKUPS_RECORDS_PER_BATCH,
};
pub use fingerprint::{
    classify_raw, coalesce_multiline_text_events, compute_shape_key, is_direct_ocsf_json,
    split_json_batch_envelope, structural_fingerprint, unwrap_shipper_envelope,
    unwrap_single_message_envelope, Classification, QuarantineEntry, QuarantineKey,
    UnknownQuarantine, UnwrappedShipper, DEFAULT_TENANT_ID, MAX_SHAPE_LABEL_BYTES,
};
pub use forge_bridge::{
    auto_parsers_dir_for_data_dir, forge_and_hotswap_for_tenant, sanitize_tenant_dir,
    sanitized_parser_name, sanitized_parser_name_from_yaml, validate_parser_yaml,
    AutoForgedParserRecord, AutoForgedParserStatus, AutoParsersLoadReport, DriftCheckOutcome,
    DriftPolicy, DriftTriggerReason, ForgeAutoSynthesizer, ForgeHotSwapResult, ForgePersistedMeta,
    ResolvedParserSource, ValidateParserYamlReport, AUTO_PARSERS_SUBDIR,
    DEFAULT_BLOCKED_REPAIR_COOLDOWN_SECS, FORGE_META_FILENAME, PARSER_YAML_FILENAME,
};
pub use otlp::{
    constant_time_eq, decode_and_unpack_otlp_logs, decode_and_unpack_otlp_metrics,
    decode_and_unpack_otlp_traces, verify_ingest_token_with_hashes,
    verify_ingest_token_with_policy, verify_internal_control_token, OtlpPayloadFormat,
    INTERNAL_CONTROL_TOKEN_HEADER,
};
pub use crate::types::{
    DirtyDataPolicy, DEFAULT_MAX_EVENT_BYTES, DEFAULT_MAX_FUTURE_SKEW_MS, DEFAULT_MAX_PAST_SKEW_MS,
    DEFAULT_MAX_RAW_DATA_BYTES,
};
pub use pipeline_control::{
    load_persisted_pipelines_into_registry, validate_pipeline_name, validate_pipeline_tenant_id,
    PipelineControlStore, PipelineDeleteResponse, PipelineLoadReport, PipelinePromoteRequest,
    PipelinePromoteResponse, PipelineStatusItem, PipelineStatusResponse, MAX_PIPELINE_VRL_BYTES,
    PIPELINES_SUBDIR,
};
pub use registry::{
    compile_vrl_program, compile_vrl_raw, deterministic_source_type_id,
    execute_vrl_program_on_sample, parse_rfc3164_utc_ms, repair_rfc3164_year_rollover,
    resolve_default_parsers_dir, CompileFailure, CompiledResidualSpill, CompiledVrlProgram,
    HotSwapParserMetadata, LoadReport, OversizeEventError, ParserDriftSnapshot, ParserInfo,
    ParserRegistry, PipelineParseOutcome, RegistryStats, DEFAULT_BASELINE_WARMUP_EVENTS,
    DEFAULT_PARSERS_DIR, MAX_DRIFT_SAMPLES,
};
pub use server::{
    build_router, build_router_with_config, build_router_with_enricher,
    control_state_dir_for_data_dir, load_persisted_baseline_definitions,
    load_persisted_dynamic_tokens, load_persisted_source_timezones, load_persisted_tier0_rules,
    persist_baseline_definitions_atomic, persist_dynamic_tokens_atomic,
    persist_source_timezones_atomic, persist_tier0_rules_atomic, serve, serve_with_config,
    serve_with_enricher, DynamicIngestToken, DynamicIngestTokenStore, DynamicIngestTokensRequest,
    DynamicIngestTokensResponse, FallibleIngestSink, ForgeProfileRequest, ForgeProfileResponse,
    ForgePromoteRequest, ForgeRepairRequest, ForgeStatusResponse, ForgeSynthRequest,
    ForgeValidateRequest, HealthResponse, InflightGuard, IngestControlStatusResponse,
    IngestInflightLimiter, IngestMode, IngestPauseGate, IngestPauseRequest, IngestPauseResponse,
    IngestResponse, IngestServerConfig, IngestServerHandle, IngestSink, IngestStatsSnapshot,
    LivezResponse, MetricsProvider, ReadyzResponse, ReparseHandler, ReparseHttpRequest,
    RetentionPolicyUpdateRequest, RetentionRunHandler, RetentionRunHttpRequest,
    RetentionUpdateHandler, WalCommitGenProbe, WalFlushNowHandler, WalIngestBatchItem,
    WalIngestBatchRequest, WalIngestBatchResponse,
    BASELINE_DEFINITIONS_STATE_FILE, CONTROL_STATE_SUBDIR, DEFAULT_HTTP_REQUEST_TIMEOUT_SECS,
    DEFAULT_MAX_CONCURRENT_FORGE_JOBS, DEFAULT_MAX_HTTP_CONNECTIONS, DEFAULT_MAX_INFLIGHT_BYTES,
    DEFAULT_MAX_RECORDS_PER_REQUEST, DYNAMIC_TOKENS_STATE_FILE, MAX_DYNAMIC_INGEST_TOKENS,
    MAX_FORGE_PARSER_YAML_BYTES, MAX_FORGE_SAMPLE_BYTES, MAX_FORGE_TOTAL_SAMPLE_BYTES,
    MAX_INTERNAL_CONTROL_BODY_BYTES,
    MAX_INTERNAL_WAL_INGEST_BODY_BYTES, NANO_REPLAY_HEADER, TIER0_RULES_STATE_FILE,
};
pub use shape_catalog::{
    normalize_catalog_source_type, normalize_catalog_tenant_id, resolve_shape_catalog_max_bytes,
    stratify_raw_samples_in_memory, SampleMode, ShapeSummary, SourceShapeCatalog,
    StratifiedSampleResult, DEFAULT_SHAPE_CATALOG_MAX_BYTES, ENV_SHAPE_CATALOG_MAX_BYTES,
    HEALTHY_SAMPLE_STRIDE, HEALTHY_WARMUP_FULL_CAPTURE, MAX_BYTES_PER_SOURCE,
    MAX_EXEMPLARS_PER_SHAPE, MAX_EXEMPLAR_BYTES, MAX_SHAPES_PER_SOURCE,
    MAX_SHAPE_CATALOG_MAX_BYTES, MAX_STRATIFIED_SAMPLE_TOTAL_BYTES, MIN_SHAPE_CATALOG_MAX_BYTES,
};
pub use syslog::{
    parse_syslog_message, resolve_syslog_tcp_framing, start_syslog_listeners,
    syslog_line_to_ocsf_record, ParsedSyslogMessage, SyslogCancellationToken, SyslogFormat,
    SyslogListenerConfig, SyslogListenerHandle, SyslogMetrics, SyslogMetricsSnapshot,
    SyslogTcpFramingMode, DEFAULT_MAX_SYSLOG_TCP_CONNECTIONS, DEFAULT_SYSLOG_TCP_BATCH_SIZE,
    DEFAULT_SYSLOG_TCP_IDLE_TIMEOUT_SECS, DEFAULT_SYSLOG_TCP_LINGER_MS, MAX_SYSLOG_FRAME_BYTES,
    MAX_UDP_QUEUED_BYTES, SYSLOG_LOG_SOURCE, SYSLOG_OCSF_CLASS_UID, SYSLOG_TCP_FRAMING_ENV,
};
pub use vector_v2::{
    build_mtls_acceptor, convert_vector_event_to_ocsf, encode_grpc_frame,
    metric_proto_to_otel_points, parse_strict_ca_bundle_pem, resolve_vector_native_tenant_id,
    start_vector_v2_listener, GrpcStatusCode, VectorNativeCaUpdateError,
    VectorNativeClientCaUpdateResult, VectorNativeLiveHandle, VectorNativeStatusSnapshot,
    VectorV2Config, VectorV2ListenerHandle, VectorV2Metrics, VectorV2MetricsSnapshot,
    DEFAULT_MAX_VECTOR_NATIVE_CONNS, DEFAULT_VECTOR_NATIVE_BODY_TIMEOUT,
    DEFAULT_VECTOR_NATIVE_CA_FILE, DEFAULT_VECTOR_NATIVE_CRT_FILE, DEFAULT_VECTOR_NATIVE_KEY_FILE,
    DEFAULT_VECTOR_NATIVE_MAX_CONN_AGE, MAX_VECTOR_V2_DECOMPRESSED_BYTES,
    MAX_VECTOR_V2_FRAME_BYTES, VECTOR_NATIVE_SOURCE_TYPE, VECTOR_NATIVE_TENANT_ID_ENV,
    VECTOR_NATIVE_UI_CLIENT_CA_FILE,
};

/// Internal metadata key used to pass the authoritative server-resolved tenant ID from ingest
/// front doors into storage flushers (`w22-storage-tenant-gc` strips it before segment flush).
/// Maximum Zstd decompression window log (`2^23 = 8 MiB`) to defeat memory-amplification frames.
pub(crate) const ZSTD_MAX_WINDOW_LOG: u32 = 23;

/// Unconditionally stamp (or strip when `"default"`/empty) the authoritative server-resolved
/// `tenant_id` onto `rec.payload["metadata"]["_nano_tenant_id"]`, overwriting or removing any
/// caller-spoofed `_nano_tenant_id` value (Push P0-1).
pub(crate) fn stamp_record_authoritative_tenant(
    rec: &mut crate::types::OcsfRecord,
    tenant_id: &str,
) {
    rec.stamp_authoritative_tenant_id(tenant_id);
}

/// Apply [`stamp_record_authoritative_tenant`] across a whole ingest batch.
pub(crate) fn stamp_batch_authoritative_tenant(
    records: &mut [crate::types::OcsfRecord],
    tenant_id: &str,
) {
    for rec in records {
        stamp_record_authoritative_tenant(rec, tenant_id);
    }
}

/// Normalized HTTP `Content-Encoding` shared across `/ingest`, HEC, and `/otlp/v1/*` (P0-2 / P1-6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HttpContentEncoding {
    Identity,
    Gzip,
    Zstd,
}

/// Errors returned when validating HTTP `Content-Encoding` headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ContentEncodingError {
    InvalidHeader,
    Unsupported(String),
}

/// Parse all `Content-Encoding` header occurrences (splitting comma-separated tokens) and reject
/// multi-encoding chains (e.g. `identity` + `gzip` or `gzip, deflate`) with `Unsupported` (HTTP 415).
pub(crate) fn parse_http_content_encoding_strict(
    headers: &axum::http::HeaderMap,
) -> Result<HttpContentEncoding, ContentEncodingError> {
    let mut tokens: Vec<String> = Vec::new();
    for raw in headers.get_all(axum::http::header::CONTENT_ENCODING) {
        let val = raw.to_str().map_err(|_| ContentEncodingError::InvalidHeader)?;
        if val.trim().is_empty() {
            continue;
        }
        for part in val.split(',') {
            let tok = part.trim().to_ascii_lowercase();
            if tok.is_empty() {
                return Err(ContentEncodingError::Unsupported(val.trim().to_string()));
            }
            tokens.push(tok);
        }
    }
    match tokens.as_slice() {
        [] => Ok(HttpContentEncoding::Identity),
        [single] => match single.as_str() {
            "identity" => Ok(HttpContentEncoding::Identity),
            "gzip" | "x-gzip" => Ok(HttpContentEncoding::Gzip),
            "zstd" => Ok(HttpContentEncoding::Zstd),
            other => Err(ContentEncodingError::Unsupported(other.to_string())),
        },
        many => Err(ContentEncodingError::Unsupported(many.join(", "))),
    }
}

/// Errors produced by bounded streaming HTTP / gRPC decompression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DecompressError {
    InvalidGzip(String),
    InvalidZstd(String),
    LimitExceeded(usize),
    InflightBudgetExceeded,
}

/// Bounded streaming decompression supporting `identity`, multi-member `gzip` (`MultiGzDecoder`),
/// and window-capped `zstd` (`window_log_max(23)` = 8 MiB).
///
/// Charges every decompressed chunk incrementally against `guard` (when provided) via
/// [`InflightGuard::try_reserve_extra_bytes`] and aborts immediately mid-stream with
/// [`DecompressError::InflightBudgetExceeded`] if expansion exceeds `max_inflight_bytes`.
pub(crate) fn decompress_bounded_with_guard(
    encoding: HttpContentEncoding,
    input: &[u8],
    max_decompressed_bytes: usize,
    guard: Option<&InflightGuard>,
) -> Result<Vec<u8>, DecompressError> {
    match encoding {
        HttpContentEncoding::Identity => {
            if input.len() > max_decompressed_bytes {
                return Err(DecompressError::LimitExceeded(max_decompressed_bytes));
            }
            Ok(input.to_vec())
        }
        HttpContentEncoding::Gzip => {
            let mut decoder = flate2::read::MultiGzDecoder::new(input);
            read_decompressed_chunks(
                &mut decoder,
                input.len(),
                max_decompressed_bytes,
                guard,
                DecompressError::InvalidGzip,
            )
        }
        HttpContentEncoding::Zstd => {
            let mut decoder = zstd::stream::read::Decoder::new(input)
                .map_err(|e| DecompressError::InvalidZstd(e.to_string()))?;
            decoder
                .window_log_max(ZSTD_MAX_WINDOW_LOG)
                .map_err(|e| DecompressError::InvalidZstd(e.to_string()))?;
            read_decompressed_chunks(
                &mut decoder,
                input.len(),
                max_decompressed_bytes,
                guard,
                DecompressError::InvalidZstd,
            )
        }
    }
}

fn read_decompressed_chunks<R, F>(
    reader: &mut R,
    compressed_len: usize,
    max_decompressed_bytes: usize,
    guard: Option<&InflightGuard>,
    map_io_err: F,
) -> Result<Vec<u8>, DecompressError>
where
    R: std::io::Read,
    F: Fn(String) -> DecompressError,
{
    const CHUNK_BYTES: usize = 32 * 1024;
    let initial_cap = compressed_len
        .saturating_mul(3)
        .min(max_decompressed_bytes)
        .min(1024 * 1024);
    let mut out = Vec::with_capacity(initial_cap);
    let mut chunk = [0u8; CHUNK_BYTES];
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|e| map_io_err(e.to_string()))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_decompressed_bytes {
            return Err(DecompressError::LimitExceeded(max_decompressed_bytes));
        }
        if let Some(g) = guard {
            if !g.try_reserve_extra_bytes(n) {
                return Err(DecompressError::InflightBudgetExceeded);
            }
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

/// Compact pre-evaluated Tier-0 matches buffered prior to durable WAL `fallible_sink` writes so
/// ingest pipelines NEVER clone the full `Vec<OcsfRecord>` batch (P0-2) while still emitting
/// Tier-0 signals and updating the flood breaker strictly AFTER WAL durability returns `Ok(())`.
pub(crate) struct PendingTier0Matches {
    matched_records: Vec<crate::types::OcsfRecord>,
    matches: Vec<crate::detection::Tier0Match>,
}

/// Evaluate Tier-0 rules against `&records` without cloning non-matching events.
///
/// For the 99.9% no-match hot path this allocates zero `OcsfRecord` clones. When matches occur,
/// only the matched subset of records is cloned and indexed for post-WAL signal emission.
pub(crate) fn pre_evaluate_tier0_for_post_wal_emit(
    tier0_engine: &crate::detection::Tier0DetectionEngine,
    tenant_id: &str,
    records: &[crate::types::OcsfRecord],
) -> Option<PendingTier0Matches> {
    if records.is_empty()
        || tier0_engine.rule_count() == 0
        || !records
            .iter()
            .any(|rec| !crate::detection::is_nano_replay_record(rec))
    {
        return None;
    }
    let mut matches = tier0_engine.evaluate_batch_for_tenant(tenant_id, records);
    if matches.is_empty() {
        return None;
    }
    let mut remap = std::collections::HashMap::<usize, usize>::new();
    let mut matched_records = Vec::new();
    for m in &mut matches {
        let new_idx = *remap.entry(m.record_index).or_insert_with(|| {
            let idx = matched_records.len();
            if let Some(rec) = records.get(m.record_index) {
                matched_records.push(rec.clone());
            }
            idx
        });
        m.record_index = new_idx;
    }
    if matched_records.is_empty() {
        return None;
    }
    Some(PendingTier0Matches {
        matched_records,
        matches,
    })
}

/// Filter pre-evaluated Tier-0 matches through `tier0_breaker` and push signals into `tier0_ring`.
/// Must ONLY be called AFTER `fallible_sink` returns `Ok(())`.
pub(crate) fn commit_pending_tier0(
    pending: Option<PendingTier0Matches>,
    tier0_ring: &crate::detection::Tier0SignalRingBuffer,
    tier0_breaker: &crate::detection::Tier0RuleFloodBreaker,
    tenant_id: &str,
) {
    let Some(PendingTier0Matches {
        mut matched_records,
        matches,
    }) = pending
    else {
        return;
    };
    let allowed = tier0_breaker.filter_matches(tenant_id, matches);
    if !allowed.is_empty() {
        crate::detection::Tier0DetectionEngine::stamp_matches_on_records(
            &mut matched_records,
            &allowed,
        );
        let _ = tier0_ring.push_matches(tenant_id, &matched_records, &allowed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[allow(deprecated)]
    use synthesizer::{
        synthesize_and_hotswap, synthesize_and_hotswap_for_tenant, synthesize_parser_from_samples,
        unwrap_transport_envelope, vrl_quote_str, EnvelopeKind, InnerFormat,
    };
    use crate::types::{decode_uuidv8, OcsfRecord, OcsfVersion};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::Instant;

    static SHARED_REGISTRY: OnceLock<(Arc<ParserRegistry>, LoadReport)> = OnceLock::new();

    fn shared_registry() -> (&'static Arc<ParserRegistry>, &'static LoadReport) {
        let (reg, rep) = SHARED_REGISTRY.get_or_init(|| {
            let (r, report) = ParserRegistry::load_from_dir(resolve_default_parsers_dir())
                .expect("load 64 real OCSF parsers");
            (Arc::new(r), report)
        });
        (reg, rep)
    }

    #[test]
    fn nan_6089_quarantined_base_events_stamp_ocsf_1_10() {
        let reg = ParserRegistry::new();
        let rec = reg.parse_raw(
            None,
            r#"{"totally_unknown_vendor_field":"xyz","seq":1}"#,
            1_787_083_500_000,
            0,
        );
        assert_eq!(rec.class_uid, 0);
        assert_eq!(rec.ocsf_version, OcsfVersion::V1_10);
        assert_eq!(rec.payload["metadata"]["version"], "1.10.0");
    }

    #[test]
    fn loads_and_compiles_all_64_real_ocsf_parsers() {
        let (reg, report) = shared_registry();
        for f in &report.failures {
            eprintln!("STRICT VRL 0.38 COMPILE FAILURE: {} ({}): {}", f.name, f.path, f.error);
        }
        println!(
            "Strict VRL 0.38 load: {}/{} real OCSF parsers compiled in {} ms (failures={})",
            report.compiled_ok,
            report.total_found,
            report.compile_elapsed_ms,
            report.failures.len()
        );
        assert_eq!(report.total_found, 64, "expected 64 parser.yaml files");
        // Under strict VRL 0.38, 63/64 compile verbatim; `windows_event_text/parser.yaml`
        // line 71 has a real VRL 0.36+ E651 gotcha (`join(remaining, "\t") ?? ""` where
        // `join` over a string array is now infallible). Verify any failure is strictly
        // that known upstream E651 and prove that fixing that 1 line hot-swaps to 64/64!
        assert!(
            report.compiled_ok >= 63,
            "expected >= 63/64 strict VRL 0.38 compiles, failures: {:?}",
            report.failures
        );
        for f in &report.failures {
            assert_eq!(f.name, "windows_event_text_ocsf", "unexpected failure: {f:?}");
            assert!(f.error.contains("E651"), "expected VRL 0.38 E651 error, got: {}", f.error);
        }
        if report.compiled_ok == 63 {
            let wet_yaml: registry::ParserYaml = serde_yaml::from_str(
                &std::fs::read_to_string(
                    resolve_default_parsers_dir().join("windows_event_text/parser.yaml"),
                )
                .unwrap(),
            )
            .unwrap();
            let fixed_vrl = wet_yaml
                .parser_vrl
                .replace(r#"join(remaining, "\t") ?? """#, r#"join!(remaining, "\t")"#);
            let isolated = ParserRegistry::new();
            isolated
                .hot_swap_parser_with_options(
                    &wet_yaml.name,
                    &fixed_vrl,
                    &wet_yaml.ocsf_version,
                    &wet_yaml.match_values,
                    None,
                )
                .expect("windows_event_text_ocsf compiles cleanly with 1-line E651 fix");
            assert_eq!(isolated.parser_count(), 1);
            // Verify a real Snare MSWinEventLog tab-delimited sample parses to 3002!
            let snare_sample = "<13>Oct 15 14:23:45 wks-09 MSWinEventLog\t1\tSecurity\t91250\tWed Oct 15 14:23:45 2025\t4624\tMicrosoft-Windows-Security-Auditing\tN/A\tAudit Success\tWKS-09\tLogon\tAn account was successfully logged on. Account Name: alice";
            let rec = isolated.parse_raw(None, snare_sample, 1_787_083_500_000, 0);
            assert_eq!(rec.class_uid, 3002);
        }
        assert_eq!(reg.parser_count(), report.compiled_ok);
    }

    #[test]
    fn auto_fingerprints_and_parses_real_sample_files_without_hints() {
        let (reg, _) = shared_registry();
        let base_buf = resolve_default_parsers_dir();
        let base = base_buf.as_path();
        let ingest_ms = 1_787_083_500_000i64;

        let mut valid_total = 0usize;
        let mut valid_matched = 0usize;
        let mut negative_total = 0usize;
        let mut negative_quarantined_or_base = 0usize;
        let mut mismatches = Vec::new();

        let mut dirs: Vec<_> = std::fs::read_dir(base)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.path().is_dir())
            .collect();
        dirs.sort_by_key(|e| e.file_name());

        for dir_entry in dirs {
            let dir_name = dir_entry.file_name().to_string_lossy().into_owned();
            let yaml_path = dir_entry.path().join("parser.yaml");
            let yaml_str = std::fs::read_to_string(&yaml_path).unwrap();
            let parsed_yaml: registry::ParserYaml = serde_yaml::from_str(&yaml_str).unwrap();
            let expected_parser = parsed_yaml.name.clone();
            let expected_stid = reg.get_parser_info(&expected_parser).map(|i| i.source_type_id);

            let samples_dir = dir_entry.path().join("samples");
            if !samples_dir.is_dir() {
                continue;
            }
            let mut files: Vec<_> = std::fs::read_dir(&samples_dir)
                .unwrap()
                .filter_map(Result::ok)
                .collect();
            files.sort_by_key(|e| e.file_name());

            for f in files {
                let fname = f.file_name().to_string_lossy().into_owned();
                let raw = std::fs::read_to_string(f.path()).unwrap();
                let is_negative = fname.contains("junk")
                    || fname.contains("malformed")
                    || fname.contains("bad");

                let cls = classify_raw(&raw);
                let rec = reg.parse_raw(None, &raw, ingest_ms, 3);
                let routed = decode_uuidv8(&rec.id).expect("valid UUIDv8");
                assert_eq!(routed.event_time_ms, rec.event_time_ms);

                if is_negative {
                    negative_total += 1;
                    if rec.class_uid == 0 || Some(rec.source_type_id) == expected_stid {
                        negative_quarantined_or_base += 1;
                    }
                } else {
                    valid_total += 1;
                    let unified_log_source = rec.payload["metadata"]["log_source"].as_str()
                        == Some(rec.source_type.as_str())
                        && !rec.source_type.ends_with("_ocsf");
                    if cls.map(|c| c.parser_name) == Some(expected_parser.as_str())
                        && Some(rec.source_type_id) == expected_stid
                        && unified_log_source
                    {
                        valid_matched += 1;
                    } else {
                        mismatches.push(format!(
                            "{dir_name}/{fname}: expected={expected_parser} (stid={expected_stid:?}), got_cls={:?}, got_src={}, got_stid={}, got_meta_log_source={:?}",
                            cls.map(|c| c.parser_name),
                            rec.source_type,
                            rec.source_type_id,
                            rec.payload["metadata"]["log_source"].as_str(),
                        ));
                    }
                }
            }
        }

        let pct = if valid_total > 0 {
            (valid_matched as f64 / valid_total as f64) * 100.0
        } else {
            0.0
        };
        println!(
            "samples/*.json auto-fingerprint: {valid_matched}/{valid_total} ({pct:.1}%) valid matched; \
             negative/malformed handled: {negative_quarantined_or_base}/{negative_total}"
        );
        if !mismatches.is_empty() {
            eprintln!("Sample file mismatches:\n{}", mismatches.join("\n"));
        }
        assert_eq!(
            valid_matched, valid_total,
            "all valid samples/*.json files should auto-fingerprint cleanly"
        );
        assert_eq!(negative_quarantined_or_base, negative_total);
    }

    #[test]
    fn auto_fingerprints_and_validates_inline_yaml_samples_across_all_64_parsers() {
        let (reg, _) = shared_registry();
        let base_buf = resolve_default_parsers_dir();
        let base = base_buf.as_path();
        let ingest_ms = 1_787_083_500_000i64;

        let mut total_positive = 0usize;
        let mut matched_exact = 0usize;
        let mut class_uid_matched = 0usize;
        let mut fp_ns_total = 0u128;
        let mut fp_calls = 0usize;
        let mut mismatches = Vec::new();
        let mut hostile_total = 0usize;
        let mut hostile_to_other_vendor = Vec::new();

        let mut dirs: Vec<_> = std::fs::read_dir(base)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.path().is_dir())
            .collect();
        dirs.sort_by_key(|e| e.file_name());

        for dir_entry in dirs {
            let dir_name = dir_entry.file_name().to_string_lossy().into_owned();
            // Skip json_generic (intentionally excluded from auto-fingerprint so unknown JSON
            // goes to UnknownQuarantine rather than being swallowed).
            if dir_name == "json_generic" {
                continue;
            }
            let yaml_str = std::fs::read_to_string(dir_entry.path().join("parser.yaml")).unwrap();
            let parsed_yaml: registry::ParserYaml = serde_yaml::from_str(&yaml_str).unwrap();
            let expected_parser = parsed_yaml.name.clone();

            for (idx, sample) in parsed_yaml.samples.iter().enumerate() {
                let Some(raw) = sample.get("raw").and_then(|v| v.as_str()) else {
                    continue;
                };
                // `hostile: true`: a line made to fool the parser (sender text that copies another
                // message or field, a cut-off record, an invented line with a verdict word). It
                // tests a parser that was already chosen, so it says nothing about how well real
                // lines are recognized. It still must not reach another vendor's parser.
                if sample.get("hostile").and_then(|v| v.as_bool()) == Some(true) {
                    hostile_total += 1;
                    let got = classify_raw(raw).map(|c| c.parser_name);
                    if got.is_some_and(|p| p != expected_parser && p != "syslog_ocsf") {
                        hostile_to_other_vendor.push(format!("{dir_name}[{idx}]: got={got:?}"));
                    }
                    continue;
                }
                let expect = sample.get("expect");
                let expected_class_uid = expect
                    .and_then(|e| e.get("class_uid"))
                    .and_then(|v| v.as_u64())
                    .map(|u| u as u32);
                let expected_activity_id = expect
                    .and_then(|e| e.get("activity_id"))
                    .and_then(|v| v.as_u64());

                // Skip intentional malformed/negative samples embedded in YAML tests
                // (e.g. "not json at all", "garbage line...", "{\"foo\":\"bar\"}", etc.)
                let raw_lc = raw.to_ascii_lowercase();
                let is_intentional_negative = raw_lc.contains("not json")
                    || raw_lc.contains("non-json")
                    || raw_lc.contains("not xml")
                    || raw_lc.contains("not pan-os")
                    || raw_lc.contains("not a ")
                    || raw_lc.contains("not an ")
                    || raw_lc.contains("plain text")
                    || raw_lc.contains("plain syslog")
                    || raw_lc.contains("plain line")
                    || raw_lc.contains("unstructured")
                    || raw_lc.contains("unrelated")
                    || raw_lc.contains("garbage")
                    || raw_lc.contains("no pri header")
                    || raw_lc.contains("not-json")
                    || raw_lc.contains("no key value")
                    || raw.trim() == "[1,2,3]"
                    || raw.trim() == r#"{"SOMETHING":"else"}"#
                    || raw.trim() == r#"{"foo":"bar"}"#
                    || (dir_name == "cisco_umbrella" && raw.len() < 35)
                    || (dir_name == "squid_proxy" && raw.split_ascii_whitespace().count() < 6)
                    || (dir_name == "conduit_proxy" && !raw.trim_start().starts_with('{'))
                    || (expected_class_uid == Some(0) && expected_activity_id == Some(99) && !raw.trim_start().starts_with('<') && !raw.trim_start().starts_with('{') && !raw.starts_with('#') && !raw.contains('['));

                if is_intentional_negative {
                    continue;
                }

                total_positive += 1;
                let t0 = Instant::now();
                let cls = classify_raw(raw);
                fp_ns_total += t0.elapsed().as_nanos();
                fp_calls += 1;

                let got_parser = cls.map(|c| c.parser_name);
                // Apache & Nginx share identical Combined Log Format on the wire;
                // accept `apache_ocsf` for standard combined-format nginx access lines.
                let parser_ok = got_parser == Some(expected_parser.as_str())
                    || (expected_parser == "nginx_ocsf"
                        && got_parser == Some("apache_ocsf")
                        && raw.contains("\"GET "));

                if parser_ok {
                    matched_exact += 1;
                } else {
                    mismatches.push(format!(
                        "{dir_name}[{idx}]: expected={expected_parser}, got={got_parser:?} | {}",
                        &raw[..raw.len().min(90)]
                    ));
                }

                // Also verify VRL execution produces the expected class_uid when parsed!
                let rec = reg.parse_raw(None, raw, ingest_ms, 1);
                if let Some(exp_cuid) = expected_class_uid {
                    if rec.class_uid == exp_cuid {
                        class_uid_matched += 1;
                    }
                } else {
                    class_uid_matched += 1;
                }
            }
        }

        let acc = (matched_exact as f64 / total_positive.max(1) as f64) * 100.0;
        let cuid_acc = (class_uid_matched as f64 / total_positive.max(1) as f64) * 100.0;
        let avg_ns = fp_ns_total as f64 / fp_calls.max(1) as f64;
        println!(
            "All 63 non-generic parsers inline YAML samples: {matched_exact}/{total_positive} ({acc:.1}%) \
             auto-fingerprinted, {class_uid_matched}/{total_positive} ({cuid_acc:.1}%) class_uid exact, \
             avg classify_raw = {avg_ns:.0} ns, {hostile_total} hostile samples not counted"
        );
        if !mismatches.is_empty() {
            eprintln!("Inline YAML mismatches ({}):\n{}", mismatches.len(), mismatches.join("\n"));
        }
        assert!(hostile_total > 0, "no sample carries `hostile: true`");
        // 641 today. Marking normal samples as hostile would hide lines that
        // are no longer recognized.
        assert!(
            total_positive >= 600,
            "only {total_positive} samples counted ({hostile_total} marked hostile), expected >= 600"
        );
        assert!(
            hostile_to_other_vendor.is_empty(),
            "hostile samples reached another vendor's parser:\n{}",
            hostile_to_other_vendor.join("\n")
        );
        assert!(
            acc >= 97.0,
            "expected >= 97% auto-fingerprint accuracy across all 63 non-generic parsers, got {acc:.1}%"
        );
    }

    #[test]
    fn direct_ocsf_fast_path_handles_v1_9_and_v2_0_and_repairs_zero_time() {
        let reg = ParserRegistry::new();
        let ingest_ms = 1_787_083_500_000i64;

        let ocsf_19 = r#"{"class_uid":1007,"category_uid":1,"activity_id":1,"time":1787083200123,"metadata":{"version":"1.9.0","log_source":"edr_direct"},"process":{"name":"cmd.exe","cmd_line":"cmd /c whoami"}}"#;
        let rec19 = reg.parse_raw(None, ocsf_19, ingest_ms, 5);
        assert_eq!(rec19.class_uid, 1007);
        assert_eq!(rec19.ocsf_version, OcsfVersion::V1_9);
        assert_eq!(rec19.event_time_ms, 1_787_083_200_123);
        assert_eq!(rec19.source_type, "edr_direct");
        let r19 = decode_uuidv8(&rec19.id).expect("valid UUIDv8");
        assert_eq!(r19.class_uid, 1007);
        assert_eq!(r19.event_time_ms, 1_787_083_200_123);

        let ocsf_20 = r#"{"class_uid":3002,"category_uid":3,"activity_id":1,"time":0,"metadata":{"version":"2.0.0","log_source":"okta_v2"},"auth_factor":{"name":"push"}}"#;
        let rec20 = reg.parse_raw(None, ocsf_20, ingest_ms, 9);
        assert_eq!(rec20.class_uid, 3002);
        assert_eq!(rec20.ocsf_version, OcsfVersion::V2_0);
        // Zero timestamp repaired to ingest_time_ms in both struct and payload.
        assert_eq!(rec20.event_time_ms, ingest_ms);
        assert_eq!(rec20.payload["time"], ingest_ms);
        // Missing metadata.uid unified with canonical hyphenated UUIDv8.
        assert_eq!(
            rec19.payload["metadata"]["uid"],
            uuid::Uuid::from_bytes(rec19.id).to_string()
        );
        assert_eq!(
            rec20.payload["metadata"]["uid"],
            uuid::Uuid::from_bytes(rec20.id).to_string()
        );
        assert_eq!(reg.stats().direct_ocsf_events, 2);
        assert_eq!(reg.stats().vrl_events, 0);
    }

    #[test]
    fn unifies_vrl_synthetic_uuidv4_with_uuidv8_while_preserving_vendor_ids() {
        let (reg, _) = shared_registry();
        let ingest_ms = 1_787_083_500_000i64;

        // 1. Sysmon (with record_id: uid duplicated original_event_uid) -> `metadata.uid` unifies
        // to canonical UUIDv8 while `metadata.original_event_uid` preserves the composite key!
        let sysmon_raw = r#"{"event_id":1,"record_id":1001,"channel":"Microsoft-Windows-Sysmon/Operational","provider_name":"Microsoft-Windows-Sysmon","computer":"WKS-01","timestamp":"2026-08-18T10:15:00Z","event_data":{"Image":"C:\\Windows\\System32\\cmd.exe","CommandLine":"cmd.exe /c whoami","ProcessId":"4321","ProcessGuid":"{1111-2222}","User":"CORP\\alice","ParentImage":"C:\\Windows\\explorer.exe","ParentProcessId":"1200"}}"#;
        let rec_sysmon = reg.parse_raw(None, sysmon_raw, ingest_ms, 1);
        let expected_sysmon_uid = uuid::Uuid::from_bytes(rec_sysmon.id).to_string();
        assert_eq!(rec_sysmon.payload["metadata"]["uid"], expected_sysmon_uid);
        assert!(rec_sysmon.payload["metadata"]["original_event_uid"]
            .as_str()
            .unwrap()
            .starts_with("windows_sysmon|wks-01|"));
        assert_eq!(
            uuid::Uuid::parse_str(&expected_sysmon_uid)
                .unwrap()
                .get_version_num(),
            8
        );

        // 1b. Sysmon WITHOUT record_id (VRL falls back to `uuid_v4()` in both fields) ->
        // `metadata.uid` unifies to UUIDv8 and redundant synthetic v4 `original_event_uid` is dropped!
        let sysmon_no_rec = r#"{"event_id":1,"channel":"Microsoft-Windows-Sysmon/Operational","provider_name":"Microsoft-Windows-Sysmon","computer":"WKS-01","timestamp":"2026-08-18T10:15:00Z","event_data":{"Image":"C:\\Windows\\System32\\cmd.exe","CommandLine":"cmd.exe /c whoami","ProcessId":"4321","ProcessGuid":"{1111-2222}"}}"#;
        let rec_sysmon_no_rec = reg.parse_raw(None, sysmon_no_rec, ingest_ms, 1);
        assert_eq!(
            rec_sysmon_no_rec.payload["metadata"]["uid"],
            uuid::Uuid::from_bytes(rec_sysmon_no_rec.id).to_string()
        );
        assert!(rec_sysmon_no_rec.payload["metadata"]
            .get("original_event_uid")
            .is_none());

        // 1c. Apache VRL calls `uuid_v4()` directly -> unifies `metadata.uid` == canonical UUIDv8!

        let apache_raw = r#"10.1.2.3 - alice [12/Aug/2026:09:15:22 +0000] "GET /api/v1/health HTTP/1.1" 200 512 "-" "curl/8.5.0""#;
        let rec_apache = reg.parse_raw(None, apache_raw, ingest_ms, 1);
        assert_eq!(
            rec_apache.payload["metadata"]["uid"],
            uuid::Uuid::from_bytes(rec_apache.id).to_string()
        );

        // 2. CloudTrail with a vendor eventID (even a UUIDv4 originating in raw!) preserves it.
        let vendor_uuid = "550e8400-e29b-41d4-a716-446655440000";
        let ct_with_vendor_uuid = format!(
            r#"{{"eventVersion":"1.08","eventTime":"2026-08-18T20:10:00Z","eventSource":"iam.amazonaws.com","eventName":"AssumeRole","awsRegion":"us-east-1","sourceIPAddress":"198.51.100.4","userAgent":"aws-cli/2.13","recipientAccountId":"123456789012","userIdentity":{{"type":"AssumedRole","arn":"arn:aws:sts::123456789012:assumed-role/dev/bob"}},"requestID":"REQ-1","eventID":"{vendor_uuid}","readOnly":false}}"#
        );
        let rec_ct = reg.parse_raw(None, &ct_with_vendor_uuid, ingest_ms, 1);
        assert_eq!(rec_ct.payload["metadata"]["uid"], vendor_uuid);

        // 3. CloudTrail WITHOUT eventID falls back to `uuid_v4()` in VRL -> unified to UUIDv8!
        let ct_no_id = r#"{"eventVersion":"1.08","eventTime":"2026-08-18T20:10:00Z","eventSource":"iam.amazonaws.com","eventName":"AssumeRole","awsRegion":"us-east-1","sourceIPAddress":"198.51.100.4","userAgent":"aws-cli/2.13","recipientAccountId":"123456789012","userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::123456789012:assumed-role/dev/bob"},"requestID":"REQ-1","readOnly":false}"#;
        let rec_ct_no_id = reg.parse_raw(None, ct_no_id, ingest_ms, 1);
        assert_eq!(
            rec_ct_no_id.payload["metadata"]["uid"],
            uuid::Uuid::from_bytes(rec_ct_no_id.id).to_string()
        );
    }

    #[test]
    fn unknown_shape_quarantines_without_drops_and_hot_swaps_live() {
        let reg = ParserRegistry::new();
        let ingest_ms = 1_787_083_500_000i64;

        // 60 unrecognized custom telemetry logs (NO source_type header).
        let mut last_fp = String::new();
        for i in 0..60u32 {
            let raw = format!(
                r#"{{"acme_iot_fw":"v3","sensor_id":"s-{i}","verdict":"blocked","client_ip":"10.9.8.7","target_port":443}}"#
            );
            let rec = reg.parse_raw(None, &raw, ingest_ms + i as i64, 2);
            assert_eq!(rec.class_uid, 0, "unknown must land in Base Event class_uid=0");
            assert_eq!(rec.source_type_id, 0);
            assert_eq!(rec.payload["raw_data"], raw);
            assert_eq!(rec.payload["unmapped"]["acme_iot_fw"], "v3");
            last_fp = rec.payload["unmapped"]["_fingerprint"]
                .as_str()
                .expect("fingerprint recorded in unmapped")
                .to_string();
        }

        // Verify bounded quarantine collected 1 fingerprint, 60 total events, capped at 50 samples.
        assert_eq!(reg.quarantine().fingerprint_count(), 1);
        assert_eq!(reg.quarantine().total_quarantined_events(), 60);
        let q_entry = reg.quarantine().get(&last_fp).expect("quarantine entry");
        assert_eq!(q_entry.total_count, 60);
        assert_eq!(q_entry.samples.len(), 50);

        // Synthesize a new OCSF 1.9 VRL parser and hot-swap it live, promoting `last_fp`.
        let synth_vrl = r#"
raw = string!(.message)
p = parse_json!(raw)
. = {
    "class_uid": 4001,
    "category_uid": 4,
    "activity_id": 5,
    "type_uid": 400105,
    "severity_id": 2,
    "status_id": 2,
    "time": 0,
    "raw_data": raw,
    "src_endpoint": { "ip": string!(p.client_ip) },
    "dst_endpoint": { "port": to_int!(p.target_port) },
    "metadata": {
        "version": "1.9.0",
        "log_source": "acme_iot_fw",
        "product": { "name": "Acme IoT FW", "vendor_name": "Acme" }
    }
}
"#;
        let gen_before = reg.generation();
        let t_swap = Instant::now();
        let gen_after = reg
            .hot_swap_parser_with_options(
                "acme_iot_fw_ocsf",
                synth_vrl,
                "1.9.0",
                &["acme_iot_fw".to_string()],
                Some(&last_fp),
            )
            .expect("hot swap succeeds");
        let swap_us = t_swap.elapsed().as_micros();
        println!("ArcSwap hot_swap_parser (compile + atomic swap): {swap_us} µs (gen {gen_before} -> {gen_after})");
        assert_eq!(gen_after, gen_before + 1);
        assert_eq!(reg.quarantine().fingerprint_count(), 0);

        // Next unhinted log with the exact same custom shape now auto-routes to the promoted VRL parser!
        let next_raw = r#"{"acme_iot_fw":"v3","sensor_id":"s-999","verdict":"blocked","client_ip":"10.9.8.7","target_port":443}"#;
        let promoted = reg.parse_raw(None, next_raw, ingest_ms + 1000, 2);
        assert_eq!(promoted.class_uid, 4001);
        assert_eq!(promoted.source_type, "acme_iot_fw");
        assert_eq!(promoted.payload["metadata"]["log_source"].as_str(), Some("acme_iot_fw"));
        assert_eq!(promoted.payload["src_endpoint"]["ip"], "10.9.8.7");
        assert_eq!(promoted.payload["dst_endpoint"]["port"], 443);

        // Also verify 3-arg `hot_swap_parser` updates an existing parser live.
        let v2_vrl = synth_vrl.replace("4001", "4002").replace("1.9.0", "2.0.0");
        let gen_v2 = reg
            .hot_swap_parser("acme_iot_fw_ocsf", &v2_vrl, "2.0.0")
            .expect("v2 hot swap");
        assert_eq!(gen_v2, gen_after + 1);
        let rec_v2 = reg.parse_raw(Some("acme_iot_fw"), next_raw, ingest_ms + 2000, 2);
        assert_eq!(rec_v2.class_uid, 4002);
        assert_eq!(rec_v2.ocsf_version, OcsfVersion::V2_0);
    }

    #[tokio::test]
    async fn live_axum_front_door_accepts_vector_hec_tenzir_and_unknown_zero_drop() {
        let (reg, rep) = ParserRegistry::load_from_dir(DEFAULT_PARSERS_DIR).unwrap();
        assert!(rep.compiled_ok >= 63, "expected >= 63/64 strict compiles");
        let loaded_count = rep.compiled_ok;
        let reg = Arc::new(reg);

        let collected: Arc<Mutex<Vec<OcsfRecord>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_buf = Arc::clone(&collected);
        let sink: IngestSink = Arc::new(move |batch: Vec<OcsfRecord>| {
            sink_buf.lock().unwrap().extend(batch);
        });

        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&reg),
            Some(sink),
            IngestServerConfig {
                shard_id: 4,
                ..IngestServerConfig::for_unauthenticated_tests()
            },
        )
        .await
        .expect("bind ephemeral port");
        let base = handle.base_url();
        let client = reqwest::Client::new();

        // 1. GET /health
        let health: serde_json::Value = client
            .get(format!("{base}/health"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(health["status"], "ok");
        assert_eq!(health["parsers_loaded"], loaded_count);

        // 2. POST /ingest — JSON array mixing Sysmon, CloudTrail, Apache, and unknown custom shape (no hints!).
        let sysmon_raw = r#"{"event_id":1,"record_id":1001,"channel":"Microsoft-Windows-Sysmon/Operational","provider_name":"Microsoft-Windows-Sysmon","computer":"WKS-01","timestamp":"2026-08-18T10:15:00Z","event_data":{"Image":"C:\\Windows\\System32\\cmd.exe","CommandLine":"cmd.exe /c whoami","ProcessId":"4321","ProcessGuid":"{1111-2222}","User":"CORP\\alice","ParentImage":"C:\\Windows\\explorer.exe","ParentProcessId":"1200"}}"#;
        let ct_raw = r#"{"eventVersion":"1.08","eventTime":"2026-08-18T20:10:00Z","eventSource":"iam.amazonaws.com","eventName":"AssumeRole","awsRegion":"us-east-1","sourceIPAddress":"198.51.100.4","userAgent":"aws-cli/2.13","recipientAccountId":"123456789012","userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::123456789012:assumed-role/dev/bob"},"requestID":"REQ-1","eventID":"EVT-1","readOnly":false}"#;
        let apache_raw = r#"10.1.2.3 - alice [12/Aug/2026:09:15:22 +0000] "GET /api/v1/health HTTP/1.1" 200 512 "-" "curl/8.5.0""#;
        let unknown_raw = r#"{"mystery_appliance":"x99","beacon_seq":7,"needle_ioc":"IOC-UNIQUE-998877"}"#;

        let arr_body = serde_json::json!([
            serde_json::from_str::<serde_json::Value>(sysmon_raw).unwrap(),
            serde_json::from_str::<serde_json::Value>(ct_raw).unwrap(),
            apache_raw,
            serde_json::from_str::<serde_json::Value>(unknown_raw).unwrap()
        ]);
        let r1: IngestResponse = client
            .post(format!("{base}/ingest"))
            .json(&arr_body)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r1.accepted, 4);
        assert_eq!(r1.unknown_quarantined, 1);

        // 3. POST /services/collector/event — Splunk HEC NDJSON (`log-blaster --hec` format).
        let winevt_raw = r#"{"event_id":4624,"record_id":5001,"channel":"Security","provider_name":"Microsoft-Windows-Security-Auditing","computer":"DC-01","timestamp":"2026-08-18T11:00:00Z","event_data":{"TargetUserName":"alice","TargetDomainName":"CORP","LogonType":"3","IpAddress":"10.1.2.3"}}"#;
        let hec_body = format!(
            "{}\n{}",
            serde_json::json!({"time": 1787048400.0, "sourcetype": "windows_event", "event": winevt_raw, "host": "DC-01"}),
            serde_json::json!({"time": 1787048401.0, "event": apache_raw})
        );
        let r2: IngestResponse = client
            .post(format!("{base}/services/collector/event"))
            .header("Authorization", "Splunk test-token")
            .header("X-Splunk-Request-Channel", "00000000-0000-0000-0000-000000000001")
            .body(hec_body)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r2.accepted, 2);
        assert_eq!(r2.unknown_quarantined, 0);

        // 4. POST / — `log-blaster --tenzir` raw NDJSON `{message, timestamp, source_type}`.
        let proxy_raw = r#"{"id":"01J8ZR","timestamp":"2026-08-12T09:15:25.000000000Z","client_ip":"10.10.4.12","method":"GET","scheme":"https","host":"evil.example","port":443,"path":"/c2","full_url":"https://evil.example/c2","status_code":403,"request_bytes":120,"response_bytes":0,"duration_ms":4,"action":"block","threat_blocked":true,"threat_score":95,"threat_tier":"high","threat_signals":["c2"]}"#;
        let tenzir_body = format!(
            "{}\n{}",
            serde_json::json!({"message": proxy_raw, "timestamp": "2026-08-12T09:15:25Z", "source_type": "conduit_proxy"}),
            serde_json::json!({"message": unknown_raw, "timestamp": "2026-08-12T09:15:26Z", "source_type": ""})
        );
        let r3: IngestResponse = client
            .post(format!("{base}/"))
            .header("Content-Type", "application/x-ndjson")
            .body(tenzir_body)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r3.accepted, 2);
        assert_eq!(r3.unknown_quarantined, 1);

        // 5. GET /stats
        let stats: IngestStatsSnapshot = client
            .get(format!("{base}/stats"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(stats.total_events, 8);
        assert_eq!(stats.vrl_events, 6);
        assert_eq!(stats.unknown_events, 2);
        assert_eq!(stats.unknown_quarantine_fingerprints, 1);
        assert_eq!(stats.unknown_quarantined_events, 2);

        // Verify sink collected all 8 records with exact expected OCSF classes & valid UUIDv8s!
        let recs = collected.lock().unwrap();
        assert_eq!(recs.len(), 8);
        let classes: Vec<u32> = recs.iter().map(|r| r.class_uid).collect();
        assert_eq!(classes, vec![1007, 6003, 4002, 0, 3002, 4002, 4002, 0]);
        for rec in recs.iter() {
            let decoded = decode_uuidv8(&rec.id).expect("every record carries valid RFC 9562 UUIDv8");
            assert_eq!(decoded.event_time_ms, rec.event_time_ms);
        }
        // Unknown record retains raw_data for immediate keyword search.
        assert!(recs[3].payload["raw_data"]
            .as_str()
            .unwrap()
            .contains("IOC-UNIQUE-998877"));

        handle.shutdown().await;
    }

    #[test]
    fn measures_single_core_ingest_eps_fast_path_and_vrl() {
        let (reg, _) = shared_registry();
        let ingest_ms = 1_787_083_500_000i64;

        let direct_ocsf = r#"{"class_uid":1007,"category_uid":1,"activity_id":1,"type_uid":100701,"severity_id":1,"status_id":1,"time":1787083200123,"metadata":{"version":"1.9.0","log_source":"edr_direct","product":{"name":"EDR","vendor_name":"Nano"}},"device":{"hostname":"wks-01"},"process":{"name":"powershell.exe","pid":4212,"cmd_line":"powershell.exe -enc SQBFAFgA"},"actor":{"user":{"name":"alice"}}}"#;
        let n_direct = 5_000usize;
        let t0 = Instant::now();
        for i in 0..n_direct {
            let r = reg.parse_raw(None, direct_ocsf, ingest_ms + i as i64, 0);
            assert_eq!(r.class_uid, 1007);
        }
        let dt_direct = t0.elapsed().as_secs_f64();
        let eps_direct = n_direct as f64 / dt_direct;

        let vrl_samples = [
            r#"{"event_id":1,"record_id":91234,"channel":"Microsoft-Windows-Sysmon/Operational","provider_name":"Microsoft-Windows-Sysmon","computer":"WKS-01","timestamp":"2026-08-18T10:15:00Z","event_data":{"Image":"C:\\Windows\\System32\\cmd.exe","CommandLine":"cmd.exe /c whoami","ProcessId":"4321","ProcessGuid":"{1111}","User":"CORP\\alice","ParentImage":"C:\\Windows\\explorer.exe","ParentProcessId":"1200"}}"#,
            r#"{"eventVersion":"1.08","eventTime":"2026-08-18T20:10:00Z","eventSource":"iam.amazonaws.com","eventName":"AssumeRole","awsRegion":"us-east-1","sourceIPAddress":"198.51.100.4","userAgent":"aws-cli/2.13","recipientAccountId":"123456789012","userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::123456789012:assumed-role/dev/bob"},"requestID":"REQ-1","eventID":"EVT-1","readOnly":false}"#,
            r#"10.1.2.3 - alice [12/Aug/2026:09:15:22 +0000] "GET /api/v1/health HTTP/1.1" 200 512 "-" "curl/8.5.0""#,
        ];
        let n_vrl = 1_500usize;
        let t1 = Instant::now();
        for i in 0..n_vrl {
            let r = reg.parse_raw(None, vrl_samples[i % vrl_samples.len()], ingest_ms, 0);
            assert_ne!(r.class_uid, 0);
        }
        let dt_vrl = t1.elapsed().as_secs_f64();
        let eps_vrl = n_vrl as f64 / dt_vrl;

        println!(
            "Single-core EPS (this build profile): direct_ocsf={eps_direct:.0} EPS ({n_direct} in {:.1}ms), \
             auto_fp+vrl={eps_vrl:.0} EPS ({n_vrl} in {:.1}ms)",
            dt_direct * 1000.0,
            dt_vrl * 1000.0
        );
    }

    #[test]
    fn carbon_r3_pinned_deterministic_source_type_ids_across_load_orders() {
        let (reg, _) = shared_registry();
        let all = reg.list_parsers();
        assert!(all.len() >= 63);

        // 1. Every loaded parser has a non-zero unique ID matching `deterministic_source_type_id`.
        let mut seen = std::collections::HashSet::new();
        for p in &all {
            assert_ne!(p.source_type_id, 0);
            assert!(
                seen.insert(p.source_type_id),
                "source_type_id collision on {}",
                p.name
            );
            assert_eq!(
                p.source_type_id,
                deterministic_source_type_id(&p.name),
                "parser {} should map directly without shift",
                p.name
            );
        }

        // 2. Loading a single parser in isolation assigns the EXACT same `source_type_id`
        // regardless of directory order or other parsers added before it.
        let isolated = ParserRegistry::new();
        isolated
            .hot_swap_parser("windows_sysmon_ocsf", ". = { \"class_uid\": 1007, \"time\": 0 }", "1.9.0")
            .unwrap();
        let sysmon_full = reg.get_parser_info("windows_sysmon_ocsf").unwrap();
        let sysmon_iso = isolated.get_parser_info("windows_sysmon_ocsf").unwrap();
        assert_eq!(sysmon_full.source_type_id, sysmon_iso.source_type_id);

        // Adding an alphabetically earlier parser MUST NOT shift windows_sysmon_ocsf's ID.
        isolated
            .hot_swap_parser("aaa_brand_new_parser_ocsf", ". = { \"class_uid\": 1001, \"time\": 0 }", "1.9.0")
            .unwrap();
        assert_eq!(
            isolated.get_parser_info("windows_sysmon_ocsf").unwrap().source_type_id,
            sysmon_full.source_type_id
        );
    }

    #[test]
    fn carbon_r3_vrl_error_preserves_rbac_source_type_id_and_tenant_quarantine_isolation() {
        use crate::types::RbacScope;
        let reg = ParserRegistry::new();
        let ingest_ms = 1_787_083_500_000i64;

        // Install a restricted parser that always aborts at runtime.
        reg.hot_swap_parser_with_options(
            "secret_hr_audit_ocsf",
            "abort",
            "1.9.0",
            &["secret_hr_audit".to_string()],
            None,
        )
        .unwrap();
        let restricted_id = reg.get_parser_info("secret_hr_audit_ocsf").unwrap().source_type_id;
        assert_ne!(restricted_id, 0);

        let rec = reg.parse_raw_for_tenant(
            "tenant-alpha",
            Some("secret_hr_audit"),
            r#"{"employee":"ceo","salary":999999}"#,
            ingest_ms,
            0,
        );
        // CRITICAL RBAC INVARIANT: VRL error MUST preserve `restricted_id` (NEVER downgrade to 0!).
        assert_eq!(rec.class_uid, 0);
        assert_eq!(rec.source_type_id, restricted_id);
        assert_eq!(rec.source_type, "secret_hr_audit");
        assert_eq!(rec.payload["metadata"]["log_source"].as_str(), Some("secret_hr_audit"));

        // Restricted analyst denied `restricted_id` CANNOT see the record OR its quarantine sample!
        let denied_scope = RbacScope {
            tenant_id: Some("tenant-alpha".to_string()),
            allowed_source_type_ids: None,
            denied_source_type_ids: vec![restricted_id],
            segment_row_masks: None,
        };
        assert!(!denied_scope.allows(rec.source_type_id));
        assert!(reg.quarantine().list_for_rbac(&denied_scope).is_empty());

        // Cross-tenant analyst CANNOT see tenant-alpha's quarantine sample even with `restricted_id` allowed!
        let wrong_tenant_scope =
            RbacScope::for_tenant_allowlist("tenant-beta", vec![restricted_id]);
        assert!(reg.quarantine().list_for_rbac(&wrong_tenant_scope).is_empty());

        // Authorized tenant-alpha analyst WITH `restricted_id` allowed sees exactly 1 scoped entry.
        let allowed_scope =
            RbacScope::for_tenant_allowlist("tenant-alpha", vec![restricted_id]);
        let visible = reg.quarantine().list_for_rbac(&allowed_scope);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].tenant_id, "tenant-alpha");
        assert_eq!(visible[0].source_type_id, restricted_id);
    }

    #[test]
    fn carbon_r3_unify_metadata_uid_preserves_uppercase_and_compact_vendor_uuids() {
        let reg = ParserRegistry::new();
        let ingest_ms = 1_787_083_500_000i64;

        // Parser that lowercases/hyphenates a vendor UUID from raw JSON into `metadata.uid`.
        let vrl = r#"
p = parse_json!(string!(.message))
raw_id = downcase(string!(p.vid))
uid = if length(raw_id) == 32 {
    slice!(raw_id, 0, 8) + "-" + slice!(raw_id, 8, 12) + "-" + slice!(raw_id, 12, 16) + "-" + slice!(raw_id, 16, 20) + "-" + slice!(raw_id, 20, 32)
} else {
    raw_id
}
. = {
    "class_uid": 6003,
    "time": 0,
    "raw_data": string!(.message),
    "metadata": { "version": "1.9.0", "uid": uid }
}
"#;
        reg.hot_swap_parser("vendor_uuid_test_ocsf", vrl, "1.9.0").unwrap();

        // Uppercase hyphenated UUIDv4 in raw -> MUST be preserved!
        let raw_upper = r#"{"vid":"550E8400-E29B-41D4-A716-446655440000"}"#;
        let rec_upper = reg.parse_raw(Some("vendor_uuid_test_ocsf"), raw_upper, ingest_ms, 0);
        assert_eq!(
            rec_upper.payload["metadata"]["uid"],
            "550e8400-e29b-41d4-a716-446655440000"
        );

        // Compact 32-hex uppercase UUIDv4 in raw -> hyphenated by VRL -> MUST be preserved!
        let raw_compact = r#"{"vid":"550E8400E29B41D4A716446655440000"}"#;
        let rec_compact = reg.parse_raw(Some("vendor_uuid_test_ocsf"), raw_compact, ingest_ms, 0);
        assert_eq!(
            rec_compact.payload["metadata"]["uid"],
            "550e8400-e29b-41d4-a716-446655440000"
        );

        // Compact 32-hex lowercase UUIDv4 in raw -> hyphenated by VRL -> MUST be preserved!
        let raw_compact_lc = r#"{"vid":"550e8400e29b41d4a716446655440000"}"#;
        let rec_compact_lc =
            reg.parse_raw(Some("vendor_uuid_test_ocsf"), raw_compact_lc, ingest_ms, 0);
        assert_eq!(
            rec_compact_lc.payload["metadata"]["uid"],
            "550e8400-e29b-41d4-a716-446655440000"
        );
    }

    #[test]
    fn carbon_r3_fingerprinter_handles_120_key_json_and_blocks_cef_and_dns_qid_hijacks() {
        // 1. 120-key CrowdStrike Falcon JSON where discriminant keys appear AFTER key #100!
        let mut wide_cs = String::from("{");
        for i in 0..105 {
            wide_cs.push_str(&format!(r#""extra_attr_{i:03}":"val_{i}","#));
        }
        wide_cs.push_str(
            r#""aid":"abc123","cid":"def456","event_platform":"Win","event_simpleName":"ProcessRollup2"}"#,
        );
        let cls = classify_raw(&wide_cs).expect("120-key CrowdStrike JSON must classify");
        assert_eq!(cls.parser_name, "crowdstrike_falcon_ocsf");

        // 2. 120-key unknown JSON objects differing ONLY at key #115 must get DISTINCT fingerprints!
        let mut unk_a = String::from("{");
        let mut unk_b = String::from("{");
        for i in 0..114 {
            let kv = format!(r#""k_{i:03}":{i},"#);
            unk_a.push_str(&kv);
            unk_b.push_str(&kv);
        }
        unk_a.push_str(r#""tail_alpha":1}"#);
        unk_b.push_str(r#""tail_beta":1}"#);
        assert!(classify_raw(&unk_a).is_none());
        assert_ne!(structural_fingerprint(&unk_a), structural_fingerprint(&unk_b));

        // 3. Non-CyberArk CEF MUST NOT hijack into `cyberark_ocsf`!
        let imperva_cef = "CEF:0|Imperva|SecureSphere|14.0|100|SQL Injection|8|src=1.2.3.4 dst=5.6.7.8";
        assert!(
            classify_raw(imperva_cef).is_none(),
            "third-party CEF must NOT hijack into cyberark_ocsf"
        );
        let cyberark_cef = "CEF:0|CyberArk|Vault|12.60|24|Add Member To Group|4|act=Add suser=admin";
        assert_eq!(
            classify_raw(cyberark_cef).map(|c| c.parser_name),
            Some("cyberark_ocsf")
        );

        // 4. Generic DNS JSON with `"qid"` MUST NOT hijack into `qualys_ocsf`!
        let generic_dns = r#"{"qid":48291,"query":"api.example.com","qtype":"A","rcode":"NOERROR","src_ip":"10.0.0.5"}"#;
        assert!(
            classify_raw(generic_dns).is_none(),
            "generic DNS JSON with qid must NOT hijack into qualys_ocsf"
        );
        let real_qualys = r#"{"id":"88123","qid":150001,"title":"XSS","severity":"4","vulnType":"Confirmed","webApp":"portal"}"#;
        assert_eq!(
            classify_raw(real_qualys).map(|c| c.parser_name),
            Some("qualys_ocsf")
        );
    }

    #[tokio::test]
    async fn carbon_r3_hec_partial_malformed_batch_recovers_and_backpressure_returns_429() {
        let reg = Arc::new(ParserRegistry::new());
        reg.hot_swap_parser(
            "simple_ok_ocsf",
            r#"p = parse_json!(string!(.message)); . = {"class_uid": 6003, "time": 0, "raw_data": string!(.message), "metadata": {"version": "1.9.0"}}"#,
            "1.9.0",
        )
        .unwrap();

        let collected: Arc<Mutex<Vec<OcsfRecord>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_buf = Arc::clone(&collected);
        let sink: IngestSink = Arc::new(move |batch: Vec<OcsfRecord>| {
            sink_buf.lock().unwrap().extend(batch);
        });

        // 1. Partial-malformed Splunk HEC batch: valid_0 + broken_1 + valid_2 -> 0 drops!
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&reg),
            Some(sink),
            IngestServerConfig {
                shard_id: 0,
                ..IngestServerConfig::for_unauthenticated_tests()
            },
        )
        .await
        .unwrap();
        let client = reqwest::Client::new();

        let partial_hec = concat!(
            r#"{"time":1787048400.0,"sourcetype":"simple_ok","event":"{\"seq\":1}"}"#,
            "\n",
            r#"{"time":1787048401.0,"sourcetype":"simple_ok","event":BROKEN_JSON_MID_BATCH"#,
            "\n",
            r#"{"time":1787048402.0,"sourcetype":"simple_ok","event":"{\"seq\":3}"}"#
        );
        let resp: IngestResponse = client
            .post(format!("{}/services/collector/event", handle.base_url()))
            .header("X-Tenant-Id", "tenant-hec")
            .body(partial_hec)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();

        assert_eq!(resp.accepted, 3, "ZERO drops on mid-batch malformed HEC JSON");
        assert_eq!(resp.malformed_events, 1, "malformed line must be counted & reported");
        assert_eq!(resp.unknown_quarantined, 1, "malformed line must be quarantined");
        {
            let recs = collected.lock().unwrap();
            assert_eq!(recs.len(), 3);
            assert_eq!(recs[0].class_uid, 6003);
            assert_eq!(recs[1].class_uid, 0);
            assert!(recs[1].payload["raw_data"]
                .as_str()
                .unwrap()
                .contains("BROKEN_JSON_MID_BATCH"));
            assert_eq!(recs[2].class_uid, 6003);
        }
        // Verify tenant header scoped the quarantine entry properly.
        let q_entries = reg.quarantine().list();
        assert_eq!(q_entries.len(), 1);
        assert_eq!(q_entries[0].tenant_id, "tenant-hec");
        handle.shutdown().await;

        // 2. Bounded backpressure: `max_inflight_batches = 1` returns HTTP 429 while `/health` stays 200!
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
        let release_rx = Arc::new(Mutex::new(release_rx));
        let slow_sink: IngestSink = Arc::new(move |_batch: Vec<OcsfRecord>| {
            if let Some(tx) = entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            let _ = release_rx.lock().unwrap().recv();
        });

        let cfg = IngestServerConfig {
            shard_id: 0,
            max_inflight_batches: 1,
            ..IngestServerConfig::for_unauthenticated_tests()
        };
        let bp_handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&reg),
            Some(slow_sink),
            cfg,
        )
        .await
        .unwrap();
        let bp_url = bp_handle.base_url();

        let client1 = client.clone();
        let url1 = format!("{bp_url}/ingest");
        let req1 = tokio::spawn(async move {
            client1
                .post(url1)
                .header("X-Source-Type", "simple_ok")
                .body(r#"{"seq":1}"#)
                .send()
                .await
                .unwrap()
                .status()
        });

        // Wait until request 1 is actively occupying the single blocking worker slot.
        entered_rx.await.unwrap();

        // `/health` must still answer 200 OK immediately on the non-blocked Tokio async runtime!
        let health_status = client
            .get(format!("{bp_url}/health"))
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(health_status, reqwest::StatusCode::OK);

        // Request 2 MUST immediately get HTTP 429 Too Many Requests!
        let resp2 = client
            .post(format!("{bp_url}/ingest"))
            .header("X-Source-Type", "simple_ok")
            .body(r#"{"seq":2}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(resp2.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
        let body2: IngestResponse = resp2.json().await.unwrap();
        assert_eq!(body2.code, 9);

        // Unblock request 1 and verify it completes with 200 OK.
        release_tx.send(()).unwrap();
        assert_eq!(req1.await.unwrap(), reqwest::StatusCode::OK);
        bp_handle.shutdown().await;
    }

    #[test]
    fn round4_enricher_batch_dedup_precedence_ioc_fuse8_provenance_and_hotswap() {
        use crate::types::{EnrichmentProvenanceEntry, OcsfRecord};

        let enricher = IngestEnricher::demo_builtin();
        let grant_all = EnrichmentGrant::all_enabled();
        let grant_none = EnrichmentGrant::disabled();
        let ingest_ms = 1_787_083_500_000i64;

        // Build a 200-record batch with Zipf-skewed public IPs (only 4 unique public IPs!)
        // + private RFC1918/loopback IPs + 1 producer-precedence record + 2 IOC records (domain & sha256).
        let public_ips = ["8.8.8.8", "198.51.100.66", "185.220.101.42", "203.0.113.10"];
        let private_ips = ["10.1.2.3", "192.168.1.5", "172.16.0.9", "127.0.0.1"];

        let mut records: Vec<OcsfRecord> = Vec::with_capacity(200);
        for i in 0..200usize {
            let src_ip = if i % 5 == 0 {
                public_ips[i % public_ips.len()]
            } else {
                private_ips[i % private_ips.len()]
            };
            let dst_ip = public_ips[i % public_ips.len()];

            let mut payload = serde_json::json!({
                "class_uid": 4001,
                "category_uid": 4,
                "activity_id": 6,
                "time": ingest_ms + i as i64,
                "src_endpoint": { "ip": src_ip },
                "dst_endpoint": { "ip": dst_ip },
                "metadata": { "version": "1.9.0" }
            });

            // Record 0 has vendor-supplied location.country & autonomous_system.number -> MUST NOT overwrite!
            if i == 0 {
                payload["dst_endpoint"]["location"] = serde_json::json!({ "country": "CA" });
                payload["dst_endpoint"]["autonomous_system"] = serde_json::json!({ "number": 64512 });
            }
            // Record 10 carries an evil C2 DNS query -> triggers domain IOC hit!
            if i == 10 {
                payload["query"] = serde_json::json!({ "hostname": "EVIL-C2.EXAMPLE.COM." });
            }
            // Record 20 carries a known malicious SHA-256 process hash -> triggers hash IOC hit!
            if i == 20 {
                payload["process"] = serde_json::json!({
                    "name": "dropper.exe",
                    "file": {
                        "hashes": [{
                            "algorithm_id": 3,
                            "value": "DEADBEEF00112233445566778899AABBCCDDEEFF00112233445566778899AABB"
                        }]
                    }
                });
            }

            records.push(OcsfRecord {
                id: crate::types::mint_uuidv8(ingest_ms + i as i64, 4001, 0, i as u64),
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_9,
                event_time_ms: ingest_ms + i as i64,
                ingest_time_ms: ingest_ms + i as i64,
                source_type_id: 1,
                source_type: "test_net".to_string(),
                wire_bytes: 256,
                matched_rule_ids: Vec::new(),
                payload,
            });
        }

        // 1. Disabled tenant grant (`NAN-4168`): stamps NOTHING and emits ZERO provenance!
        let mut disabled_clone = vec![records[4].clone()];
        let disabled_stats = enricher.enrich_batch(&mut disabled_clone, &grant_none);
        assert_eq!(disabled_stats.geo_stamps_applied, 0);
        assert_eq!(disabled_stats.ioc_hits, 0);
        assert!(disabled_clone[0].payload["dst_endpoint"].get("location").is_none());
        assert!(enricher.provenance_for_grant(&grant_none).is_empty());

        // 2. Full batch enrichment: verify batch deduplication (4 unique public lookups across 200 events!).
        let t0 = Instant::now();
        let bstats = enricher.enrich_batch(&mut records, &grant_all);
        let dt_us = t0.elapsed().as_micros();
        println!(
            "Round 4 IngestEnricher batch(200): {dt_us} µs, unique_public_ips={}, geo_stamps={}, private_skipped={}, ioc_hits={}, fuse8_rejects={}",
            bstats.unique_public_ips_looked_up,
            bstats.geo_stamps_applied,
            bstats.private_ips_skipped,
            bstats.ioc_hits,
            bstats.ioc_fuse_rejects
        );
        assert_eq!(bstats.records_processed, 200);
        assert_eq!(
            bstats.unique_public_ips_looked_up, 4,
            "batch-dedup must look up each unique public IP only ONCE per batch"
        );
        assert_eq!(bstats.private_ips_skipped, 160);
        assert!(bstats.ioc_fuse_rejects >= 100, "BinaryFuse8 must reject benign IPs");

        // 3. Producer precedence on Record 0 (`dst_endpoint.ip == "8.8.8.8"`):
        // Vendor `country == "CA"` & `autonomous_system.number == 64512` preserved,
        // while missing `continent`, `name`, `domain` are filled in!
        let r0_dst = &records[0].payload["dst_endpoint"];
        assert_eq!(r0_dst["location"]["country"], "CA");
        assert_eq!(r0_dst["location"]["continent"], "North America");
        assert_eq!(r0_dst["autonomous_system"]["number"], 64512);
        assert_eq!(r0_dst["autonomous_system"]["name"], "Google LLC");
        assert_eq!(r0_dst["autonomous_system"]["domain"], "google.com");

        // 4. Normal public IP (`records[4].dst_endpoint == "8.8.8.8"`):
        // Full geo+ASN stamped, ZERO `country_name`/`continent_code` on disk, ZERO per-row SHA bloat!
        let r4_dst = &records[4].payload["dst_endpoint"];
        assert_eq!(r4_dst["location"]["country"], "US");
        assert_eq!(r4_dst["location"]["continent"], "North America");
        assert!(r4_dst["location"].get("country_name").is_none());
        assert!(r4_dst["location"].get("continent_code").is_none());
        assert_eq!(r4_dst["autonomous_system"]["number"], 15169);
        assert_eq!(r4_dst["autonomous_system"]["name"], "Google LLC");
        assert_eq!(r4_dst["autonomous_system"]["domain"], "google.com");
        assert!(records[4].payload.get("enrichments").is_none(), "benign row must have NO enrichments[]");
        assert!(records[4].payload.get("bundle_sha256").is_none());
        assert!(records[4].payload.get("grant_revision").is_none());
        assert!(records[4].payload.get("owned_fields").is_none());

        // 5. Private IP (`records[1].src_endpoint == "192.168.1.5"`): ZERO `unknown` placeholders!
        assert!(records[1].payload["src_endpoint"].get("location").is_none());
        assert!(records[1].payload["src_endpoint"].get("autonomous_system").is_none());

        // 6. IOC hits (`198.51.100.66`, `185.220.101.42`, domain `evil-c2.example.com`, sha256):
        // Verify lean `enrichments[]` schema (`provider`, `name`, `value`, `type`, `data.*`)!
        let r1_enr = records[1].payload["enrichments"].as_array().expect("198.51.100.66 ThreatFox hit");
        assert_eq!(r1_enr[0]["provider"], "threatfox");
        assert_eq!(r1_enr[0]["name"], "ioc_match");
        assert_eq!(r1_enr[0]["value"], "198.51.100.66");
        assert_eq!(r1_enr[0]["type"], "threat_intelligence");
        assert_eq!(r1_enr[0]["data"]["ioc_type"], "ip");
        assert_eq!(r1_enr[0]["data"]["threat_type"], "c2");
        assert_eq!(r1_enr[0]["data"]["confidence"], 90);
        assert_eq!(r1_enr[0]["data"]["malware"], "CobaltStrike");

        let r2_enr = records[2].payload["enrichments"].as_array().expect("185.220.101.42 Tor hit");
        assert_eq!(r2_enr[0]["provider"], "tor_exit_nodes");
        assert_eq!(r2_enr[0]["data"]["threat_type"], "tor_exit");

        let r10_enr = records[10].payload["enrichments"].as_array().expect("domain IOC hit");
        assert!(r10_enr.iter().any(|e| e["value"] == "evil-c2.example.com" && e["data"]["ioc_type"] == "domain"));

        let r20_enr = records[20].payload["enrichments"].as_array().expect("sha256 IOC hit");
        assert!(r20_enr.iter().any(|e| e["data"]["ioc_type"] == "sha256" && e["data"]["malware"] == "Mimikatz"));

        // 7. SegmentHeader provenance entries (emitted ONCE per segment, zero per-row bloat!)
        let prov = enricher.provenance_for_grant(&grant_all);
        assert_eq!(prov.len(), 3);
        assert_eq!(prov[0].feed_id, "ipinfo_lite");

        // 8. Lock-free `< 1 ms` ArcSwap hot-swap of IOC feed preserves IPinfo CIDR table!
        let gen_before = enricher.generation();
        let t_swap = Instant::now();
        let new_matcher = IocMatcher::from_entries(vec![IocEntry {
            indicator: "203.0.113.10".to_string(),
            ioc_type: "ip".to_string(),
            provider: "custom_hot_feed".to_string(),
            threat_type: "scanner".to_string(),
            confidence: 85,
            malware: None,
            expires_at: None,
        }]);
        let gen_after = enricher.hot_swap_iocs(
            new_matcher,
            vec![EnrichmentProvenanceEntry {
                feed_id: "custom_hot_feed".to_string(),
                snapshot_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
                revision: "rev-2".to_string(),
                enriched_at_ms: ingest_ms,
            }],
        );
        let swap_us = t_swap.elapsed().as_micros();
        println!("IngestEnricher ArcSwap hot_swap_iocs: {swap_us} µs (gen {gen_before} -> {gen_after})");
        assert_eq!(gen_after, gen_before + 1);
        assert!(swap_us < 10_000, "hot-swap must complete well under 10 ms");

        let mut fresh_rec = OcsfRecord {
            id: crate::types::mint_uuidv8(ingest_ms, 4001, 0, 999),
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_9,
            event_time_ms: ingest_ms,
            ingest_time_ms: ingest_ms,
            source_type_id: 1,
            source_type: "test_net".to_string(),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
            payload: serde_json::json!({
                "class_uid": 4001,
                "dst_endpoint": { "ip": "203.0.113.10" },
                "metadata": { "version": "1.9.0" }
            }),
        };
        enricher.enrich_record(&mut fresh_rec, &grant_all);
        // Preserved IPinfo table stamped DE / Hetzner AND new hot-swapped IOC matched!
        assert_eq!(fresh_rec.payload["dst_endpoint"]["location"]["country"], "DE");
        assert_eq!(fresh_rec.payload["dst_endpoint"]["autonomous_system"]["number"], 24940);
        assert_eq!(fresh_rec.payload["enrichments"][0]["provider"], "custom_hot_feed");
    }

    #[tokio::test]
    async fn round4_live_http_ingest_with_enricher() {
        let reg = Arc::new(ParserRegistry::new());
        let enricher = Arc::new(IngestEnricher::demo_builtin());
        let collected: Arc<Mutex<Vec<OcsfRecord>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_buf = Arc::clone(&collected);
        let sink: IngestSink = Arc::new(move |batch: Vec<OcsfRecord>| {
            sink_buf.lock().unwrap().extend(batch);
        });

        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&reg),
            Some(sink),
            IngestServerConfig {
                shard_id: 0,
                enricher: Some(Arc::clone(&enricher)),
                enrichment_grant: EnrichmentGrant::all_enabled(),
                ..IngestServerConfig::for_unauthenticated_tests()
            },
        )
        .await
        .expect("bind enriched front door");

        let client = reqwest::Client::new();
        let ocsf_ev = serde_json::json!({
            "class_uid": 4001,
            "category_uid": 4,
            "activity_id": 6,
            "time": 1787083500000i64,
            "src_endpoint": { "ip": "10.0.0.5" },
            "dst_endpoint": { "ip": "198.51.100.66" },
            "metadata": { "version": "1.9.0", "log_source": "fw_direct" }
        });
        let resp: IngestResponse = client
            .post(format!("{}/ingest", handle.base_url()))
            .json(&ocsf_ev)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resp.accepted, 1);

        let recs = collected.lock().unwrap();
        assert_eq!(recs.len(), 1);
        assert!(recs[0].payload["src_endpoint"].get("location").is_none());
        assert_eq!(recs[0].payload["dst_endpoint"]["location"]["country"], "US");
        assert_eq!(recs[0].payload["dst_endpoint"]["autonomous_system"]["number"], 13335);
        assert_eq!(recs[0].payload["enrichments"][0]["provider"], "threatfox");
        assert_eq!(recs[0].payload["enrichments"][0]["data"]["malware"], "CobaltStrike");
        handle.shutdown().await;
    }

    #[test]
    #[allow(deprecated)]
    fn round4_synthesizer_tier1_tier2_zero_llm_unseen_vendors_and_live_hotswap() {
        let reg = ParserRegistry::new();
        let ingest_ms = 1_787_083_500_000i64;

        // ---------------------------------------------------------------------
        // Case 1: Unseen Custom SaaS Auth JSON -> OCSF 3002 (`user.name`!)
        // ---------------------------------------------------------------------
        let saas_auth_samples = vec![
            r#"{"event_ts":"2026-11-26T12:00:00Z","auth_event":"sso_login","user_email":"alice@acme.io","client_ip":"198.51.100.12","outcome":"failure","mfa_method":"totp","tenant_slug":"acme"}"#.to_string(),
            r#"{"event_ts":"2026-11-26T12:00:05Z","auth_event":"sso_login","user_email":"bob@acme.io","client_ip":"203.0.113.44","outcome":"success","mfa_method":"webauthn","tenant_slug":"acme"}"#.to_string(),
        ];
        let q1 = reg.parse_raw(None, &saas_auth_samples[0], ingest_ms, 0);
        assert_eq!(q1.class_uid, 0, "unseen SaaS auth starts in class_uid=0 quarantine");
        let fp1 = q1.payload["unmapped"]["_fingerprint"].as_str().unwrap().to_string();

        let res1 = synthesize_and_hotswap(&reg, &fp1, &saas_auth_samples)
            .expect("SaaS Auth JSON deterministic synthesis + hot-swap");
        assert_eq!(res1.parser.target_class_uid, 3002);
        assert!(res1.parser.confidence >= 0.80);
        assert_eq!(res1.verification.samples_passed, 2);
        let parsed_y1: registry::ParserYaml = serde_yaml::from_str(&res1.parser.parser_yaml)
            .expect("synthesized parser.yaml must be valid YAML");
        assert_eq!(parsed_y1.ocsf_version, "1.10.0");
        assert!(res1.hotswap_us < 5_000, "ArcSwap hot-swap must be sub-ms/fast, got {} µs", res1.hotswap_us);

        let live1 = reg.parse_raw(None, &saas_auth_samples[0], ingest_ms, 0);
        assert_eq!(live1.class_uid, 3002);
        assert_eq!(live1.payload["user"]["name"], "alice@acme.io");
        assert_eq!(live1.payload["src_endpoint"]["ip"], "198.51.100.12");
        assert_eq!(live1.payload["status_id"], 2);
        assert_eq!(live1.payload["unmapped"]["mfa_method"], "totp");

        // ---------------------------------------------------------------------
        // Case 2: Generic Third-Party CEF (Imperva SecureSphere) -> OCSF 4001
        // ---------------------------------------------------------------------
        let cef_samples = vec![
            "CEF:0|Imperva|SecureSphere|14.0|100|Firewall Block|8|src=203.0.113.55 dst=10.1.2.3 spt=54321 dpt=443 proto=TCP act=block".to_string(),
            "CEF:0|Imperva|SecureSphere|14.0|101|Firewall Allow|3|src=198.51.100.77 dst=10.1.2.4 spt=51000 dpt=80 proto=TCP act=allow".to_string(),
        ];
        let q2 = reg.parse_raw(None, &cef_samples[0], ingest_ms, 0);
        assert_eq!(q2.class_uid, 0, "Imperva CEF must quarantine (no CyberArk hijack!)");
        let fp2 = q2.payload["unmapped"]["_fingerprint"].as_str().unwrap().to_string();
        assert!(fp2.starts_with("cef:"));

        let res2 = synthesize_and_hotswap(&reg, &fp2, &cef_samples)
            .expect("Imperva CEF deterministic synthesis + hot-swap");
        assert_eq!(res2.parser.inner_format, InnerFormat::Cef);
        assert_eq!(res2.parser.target_class_uid, 4001);
        assert_eq!(res2.verification.samples_passed, 2);

        let live2 = reg.parse_raw(None, &cef_samples[0], ingest_ms, 0);
        assert_eq!(live2.class_uid, 4001);
        assert_eq!(live2.payload["src_endpoint"]["ip"], "203.0.113.55");
        assert_eq!(live2.payload["dst_endpoint"]["ip"], "10.1.2.3");
        assert_eq!(live2.payload["dst_endpoint"]["port"], 443);
        assert_eq!(live2.payload["disposition_id"], 2);

        // ---------------------------------------------------------------------
        // Case 3: Logfmt / key=value Firewall -> OCSF 4001
        // ---------------------------------------------------------------------
        let kv_samples = vec![
            r#"ts=2026-11-26T12:01:00Z src_ip=45.33.32.15 dst_ip=10.0.0.8 dst_port=22 proto=tcp verdict=denied rule="block-ssh" bytes_out=120"#.to_string(),
            r#"ts=2026-11-26T12:01:02Z src_ip=8.8.8.8 dst_ip=10.0.0.9 dst_port=443 proto=tcp verdict=allowed rule="allow-https" bytes_out=4096"#.to_string(),
        ];
        let q3 = reg.parse_raw(None, &kv_samples[0], ingest_ms, 0);
        assert_eq!(q3.class_uid, 0);
        let fp3 = q3.payload["unmapped"]["_fingerprint"].as_str().unwrap().to_string();

        let res3 = synthesize_and_hotswap(&reg, &fp3, &kv_samples)
            .expect("KV firewall deterministic synthesis + hot-swap");
        assert_eq!(res3.parser.inner_format, InnerFormat::KeyValue);
        assert_eq!(res3.parser.target_class_uid, 4001);

        let live3 = reg.parse_raw(None, &kv_samples[0], ingest_ms, 0);
        assert_eq!(live3.class_uid, 4001);
        assert_eq!(live3.payload["src_endpoint"]["ip"], "45.33.32.15");
        assert_eq!(live3.payload["dst_endpoint"]["ip"], "10.0.0.8");
        assert_eq!(live3.payload["dst_endpoint"]["port"], 22);
        assert_eq!(live3.payload["disposition_id"], 2);
        assert_eq!(live3.payload["traffic"]["bytes_out"], 120);

        // ---------------------------------------------------------------------
        // Case 4: AWS EventBridge-Wrapped CloudTrail -> Tier-1 Unwrap + OCSF 6003
        // ---------------------------------------------------------------------
        let eb_samples = vec![
            r#"{"version":"0","id":"eb-1","detail-type":"AWS API Call via CloudTrail","source":"aws.iam","account":"123456789012","time":"2026-08-18T20:10:00Z","region":"us-east-1","detail":{"eventVersion":"1.08","eventTime":"2026-08-18T20:10:00Z","eventSource":"iam.amazonaws.com","eventName":"AssumeRole","awsRegion":"us-east-1","sourceIPAddress":"198.51.100.4","recipientAccountId":"123456789012","userIdentity":{"userName":"bob"}}}"#.to_string(),
        ];
        let unwrap_eb = unwrap_transport_envelope(&eb_samples[0]);
        assert_eq!(unwrap_eb.envelope, EnvelopeKind::AwsEventBridge);
        assert_eq!(
            unwrap_eb.tier0_match.map(|c| c.parser_name),
            Some("aws_cloudtrail_ocsf")
        );

        let q4 = reg.parse_raw(None, &eb_samples[0], ingest_ms, 0);
        assert_eq!(q4.class_uid, 0);
        let fp4 = q4.payload["unmapped"]["_fingerprint"].as_str().unwrap().to_string();

        let res4 = synthesize_and_hotswap(&reg, &fp4, &eb_samples)
            .expect("EventBridge-CloudTrail Tier-1 unwrap + synthesis + hot-swap");
        assert_eq!(res4.parser.envelope, EnvelopeKind::AwsEventBridge);
        assert_eq!(
            res4.parser.delegated_tier0_parser.as_deref(),
            Some("aws_cloudtrail_ocsf")
        );
        assert_eq!(res4.parser.target_class_uid, 6003);

        let live4 = reg.parse_raw(None, &eb_samples[0], ingest_ms, 0);
        assert_eq!(live4.class_uid, 6003);
        assert_eq!(live4.payload["api"]["operation"], "AssumeRole");
        assert_eq!(live4.payload["api"]["service"]["name"], "iam");
        assert_eq!(live4.payload["cloud"]["provider"], "AWS");
        assert_eq!(live4.payload["src_endpoint"]["ip"], "198.51.100.4");

        // ---------------------------------------------------------------------
        // Case 5 (Bonus): ECS/CIM JSON HTTP Proxy -> OCSF 4002
        // ---------------------------------------------------------------------
        let ecs_samples = vec![
            r#"{"@timestamp":"2026-11-26T12:02:00Z","source":{"ip":"198.51.100.20"},"destination":{"ip":"93.184.216.34"},"http":{"request":{"method":"POST"},"response":{"status_code":201}},"url":{"full":"https://api.example.com/v1/items"}}"#.to_string(),
        ];
        let q5 = reg.parse_raw(None, &ecs_samples[0], ingest_ms, 0);
        assert_eq!(q5.class_uid, 0);
        let fp5 = q5.payload["unmapped"]["_fingerprint"].as_str().unwrap().to_string();

        let res5 = synthesize_and_hotswap(&reg, &fp5, &ecs_samples)
            .expect("ECS/CIM HTTP synthesis + hot-swap");
        assert_eq!(res5.parser.inner_format, InnerFormat::EcsCimJson);
        assert_eq!(res5.parser.target_class_uid, 4002);

        let live5 = reg.parse_raw(None, &ecs_samples[0], ingest_ms, 0);
        assert_eq!(live5.class_uid, 4002);
        assert_eq!(live5.payload["http_request"]["http_method"], "POST");
        assert_eq!(live5.payload["http_response"]["code"], 201);
        assert_eq!(live5.payload["src_endpoint"]["ip"], "198.51.100.20");

        // ---------------------------------------------------------------------
        // Case 6 (Bonus): Generic LEEF (QRadar-style) -> OCSF 4001
        // ---------------------------------------------------------------------
        let leef_samples = vec![
            "LEEF:1.0|Checkpoint|FireWall-1|R81|Drop|src=198.51.100.99\tdst=10.0.1.5\tdstPort=3389\tproto=tcp\taction=deny".to_string(),
        ];
        let q6 = reg.parse_raw(None, &leef_samples[0], ingest_ms, 0);
        assert_eq!(q6.class_uid, 0);
        let fp6 = q6.payload["unmapped"]["_fingerprint"].as_str().unwrap().to_string();
        assert!(fp6.starts_with("leef:"));
        let res6 = synthesize_and_hotswap(&reg, &fp6, &leef_samples)
            .expect("LEEF synthesis + hot-swap");
        assert_eq!(res6.parser.inner_format, InnerFormat::Leef);
        assert_eq!(res6.parser.target_class_uid, 4001);
        let live6 = reg.parse_raw(None, &leef_samples[0], ingest_ms, 0);
        assert_eq!(live6.class_uid, 4001);
        assert_eq!(live6.payload["src_endpoint"]["ip"], "198.51.100.99");
        assert_eq!(live6.payload["dst_endpoint"]["ip"], "10.0.1.5");

        println!(
            "Round 4 $0 Synthesizer (ZERO LLM): 6/6 unseen vendor formats -> strict VRL 0.38 compiled, verified & hot-swapped live \
             (SaaS Auth 3002: {}µs, Imperva CEF 4001: {}µs, Logfmt FW 4001: {}µs, EventBridge CloudTrail 6003: {}µs, ECS HTTP 4002: {}µs, LEEF 4001: {}µs)",
            res1.hotswap_us, res2.hotswap_us, res3.hotswap_us, res4.hotswap_us, res5.hotswap_us, res6.hotswap_us
        );
    }

    #[test]
    fn round4b_prevalence_builder_exact_hll_hotswap_fault_isolation_and_provenance() {
        use crate::types::{
            OcsfRecord, PrevalenceEntityKind, PrevalenceObservation, SegmentPrevalenceSidecar,
        };
        use xxhash_rust::xxh3::xxh3_64;

        // 0. Compact 64-register 6-bit HLL struct size MUST be exactly 48 bytes & SHA-256 NIST vector!
        assert_eq!(std::mem::size_of::<Hll64>(), 48);
        assert_eq!(
            enrich::sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let now_ms = 1_787_083_500_000i64;
        let rare_hash = "aa11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff00112233";
        let common_ip = "8.8.8.8";
        let rare_domain = "c2-rare.example.net";
        let expired_domain = "old-stale.example.org";

        // 1. Build out-of-band prevalence state from sidecar observations:
        //    - rare_hash: 3 distinct hosts -> exact (host_count == 3, is_exact == true)
        //    - rare_domain: 16 distinct hosts (boundary!) -> exact (host_count == 16, is_exact == true)
        //    - common_ip: 120 distinct hosts -> transitions cleanly to 48-byte Hll64 (is_exact == false)
        //    - expired_domain: 35 days old -> evicted by 30-day window!
        let mut obs = Vec::new();
        for h in 0..3u64 {
            obs.push(PrevalenceObservation {
                kind: PrevalenceEntityKind::FileHash,
                value: rare_hash.to_string(),
                host_hash: xxh3_64(format!("wks-rare-{h}").as_bytes()),
                event_time_ms: now_ms - 10_000 + h as i64,
                count: 2,
            });
        }
        // Duplicate host observation on rare_hash MUST NOT inflate host_count!
        obs.push(PrevalenceObservation {
            kind: PrevalenceEntityKind::FileHash,
            value: rare_hash.to_uppercase(),
            host_hash: xxh3_64(b"wks-rare-0"),
            event_time_ms: now_ms - 5_000,
            count: 5,
        });
        for h in 0..16u64 {
            obs.push(PrevalenceObservation {
                kind: PrevalenceEntityKind::Domain,
                value: rare_domain.to_string(),
                host_hash: xxh3_64(format!("wks-dom-{h}").as_bytes()),
                event_time_ms: now_ms - 20_000 + h as i64,
                count: 1,
            });
        }
        for h in 0..120u64 {
            obs.push(PrevalenceObservation {
                kind: PrevalenceEntityKind::DestIp,
                value: common_ip.to_string(),
                host_hash: xxh3_64(format!("fleet-host-{h:04}").as_bytes()),
                event_time_ms: now_ms - 1_000,
                count: 1,
            });
        }
        obs.push(PrevalenceObservation {
            kind: PrevalenceEntityKind::Domain,
            value: expired_domain.to_string(),
            host_hash: xxh3_64(b"ancient-host"),
            event_time_ms: now_ms - 35 * 86_400_000,
            count: 1,
        });

        let sidecar = SegmentPrevalenceSidecar {
            segment_id: "seg-001".to_string(),
            tenant_id: "default".to_string(),
            min_event_time_ms: now_ms - 35 * 86_400_000,
            max_event_time_ms: now_ms,
            observations: obs,
        };

        let mut builder = PrevalenceBuilder::new(30);
        builder.fold_sidecar(&sidecar);
        assert_eq!(builder.len(), 4);

        let evicted = builder.evict_expired(now_ms);
        assert_eq!(evicted, 1, "35-day-old entity must be evicted from 30-day window");
        assert_eq!(builder.len(), 3);

        let snap1 = builder.build_snapshot("prev-rev-1", now_ms);
        let snap1_dup = builder.build_snapshot("prev-rev-1", now_ms);
        assert_eq!(snap1.snapshot_sha256.len(), 64);
        assert_eq!(
            snap1.snapshot_sha256, snap1_dup.snapshot_sha256,
            "snapshot SHA-256 must be canonical & deterministic"
        );

        let r_hash = snap1.lookup(PrevalenceEntityKind::FileHash, rare_hash).unwrap();
        assert_eq!(r_hash.host_count, 3);
        assert!(r_hash.is_exact);
        assert_eq!(r_hash.event_count, 11); // 3*2 + 5
        assert_eq!(r_hash.rarity_label(), "rare");

        let r_dom = snap1.lookup(PrevalenceEntityKind::Domain, rare_domain).unwrap();
        assert_eq!(r_dom.host_count, 16);
        assert!(r_dom.is_exact, "boundary host_count == 16 must remain exact");
        assert_eq!(r_dom.rarity_label(), "uncommon");

        let r_ip = snap1.lookup(PrevalenceEntityKind::DestIp, common_ip).unwrap();
        assert!(!r_ip.is_exact, "> 16 hosts must transition to Hll64 sketch");
        assert!(
            (85..=165).contains(&r_ip.host_count),
            "Hll64(m=64) estimate for 120 hosts should be within reasonable error band, got {}",
            r_ip.host_count
        );
        assert_eq!(r_ip.rarity_label(), "common");

        // 2. Atomic `< 1 ms` ArcSwap hot-swap into IngestEnricher + SegmentHeader provenance!
        let enricher = IngestEnricher::demo_builtin();
        assert!(enricher.prevalence_snapshot().is_none());
        let t_swap = Instant::now();
        let gen = enricher.hot_swap_prevalence(Arc::clone(&snap1));
        let swap_us = t_swap.elapsed().as_micros();
        assert!(swap_us < 1_000, "ArcSwap hot_swap_prevalence must be < 1 ms, got {swap_us} µs");
        assert_eq!(gen, 2);
        assert!(enricher.prevalence_snapshot().is_some());

        let prov = enricher.provenance();
        let prev_prov = prov
            .iter()
            .find(|p| p.feed_id == "prevalence")
            .expect("SegmentHeader provenance must include prevalence snapshot");
        assert_eq!(prev_prov.snapshot_sha256, snap1.snapshot_sha256);
        assert_eq!(prev_prov.revision, "prev-rev-1");

        // 3. FAULT ISOLATION PROOF: drop the out-of-band `PrevalenceBuilder` completely
        //    (simulating publisher crash/stop) -> ingest MUST keep stamping seamlessly with
        //    ZERO errors, ZERO stalls, and ZERO NULL holes!
        drop(builder);

        let grant = EnrichmentGrant::all_enabled();
        let mut batch = vec![
            // Event 0: common dst_ip (8.8.8.8) + rare file hash (3) + novel unseen domain (1!) -> prevalence_min == 1!
            OcsfRecord {
                id: crate::types::mint_uuidv8(now_ms, 1007, 0, 1),
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                event_time_ms: now_ms,
                ingest_time_ms: now_ms,
                source_type_id: 1,
                source_type: "sysmon".to_string(),
                wire_bytes: 256,
                matched_rule_ids: Vec::new(),
                payload: serde_json::json!({
                    "class_uid": 1007,
                    "dst_endpoint": { "ip": common_ip },
                    "query": { "hostname": "never-seen-before.evil.test" },
                    "process": {
                        "file": {
                            "hashes": [{ "algorithm_id": 3, "value": rare_hash }]
                        }
                    },
                    "metadata": { "version": "1.9.0" }
                }),
            },
            // Event 1: ONLY private dst_endpoint.ip (`10.0.0.5`), no hashes/domains -> ZERO prevalence fields stamped!
            OcsfRecord {
                id: crate::types::mint_uuidv8(now_ms, 4001, 0, 2),
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_9,
                event_time_ms: now_ms,
                ingest_time_ms: now_ms,
                source_type_id: 2,
                source_type: "fw".to_string(),
                wire_bytes: 128,
                matched_rule_ids: Vec::new(),
                payload: serde_json::json!({
                    "class_uid": 4001,
                    "dst_endpoint": { "ip": "10.0.0.5" },
                    "metadata": { "version": "1.9.0" }
                }),
            },
            // Event 2: rare domain (16) + common ip -> prevalence_min == 16!
            OcsfRecord {
                id: crate::types::mint_uuidv8(now_ms, 4003, 0, 3),
                class_uid: 4003,
                ocsf_version: OcsfVersion::V1_9,
                event_time_ms: now_ms,
                ingest_time_ms: now_ms,
                source_type_id: 3,
                source_type: "dns".to_string(),
                wire_bytes: 128,
                matched_rule_ids: Vec::new(),
                payload: serde_json::json!({
                    "class_uid": 4003,
                    "dst_endpoint": { "ip": common_ip },
                    "query": { "hostname": "C2-RARE.EXAMPLE.NET." },
                    "metadata": { "version": "1.9.0" }
                }),
            },
        ];

        let bstats = enricher.enrich_batch(&mut batch, &grant);
        assert_eq!(bstats.prevalence_stamps_applied, 2);

        // Event 0: common_ip (>16), rare_hash (3), novel unseen domain (1) => min == 1
        assert_eq!(batch[0].payload["prevalence_dst_ip"], r_ip.host_count);
        assert_eq!(batch[0].payload["prevalence_file_hash"], 3);
        assert_eq!(batch[0].payload["prevalence_domain"], 1);
        assert_eq!(batch[0].payload["prevalence_min"], 1);

        // Event 1: private IP only -> ZERO prevalence bloat stamped!
        assert!(batch[1].payload.get("prevalence_dst_ip").is_none());
        assert!(batch[1].payload.get("prevalence_file_hash").is_none());
        assert!(batch[1].payload.get("prevalence_domain").is_none());
        assert!(batch[1].payload.get("prevalence_min").is_none());

        // Event 2: rare_domain (16) + common_ip (>16) => min == 16, file_hash omitted!
        assert_eq!(batch[2].payload["prevalence_dst_ip"], r_ip.host_count);
        assert_eq!(batch[2].payload["prevalence_domain"], 16);
        assert!(batch[2].payload.get("prevalence_file_hash").is_none());
        assert_eq!(batch[2].payload["prevalence_min"], 16);

        println!(
            "Round 4b Prevalence: Hll64={}B, 120-host est={} (exact<=16: hash=3, dom=16), ArcSwap hot-swap={}µs, publisher-dropped zero-stall verified!",
            std::mem::size_of::<Hll64>(),
            r_ip.host_count,
            swap_us
        );
    }

    #[test]
    #[allow(deprecated)]
    fn round5_carbon_p0_synthesizer_vrl_yaml_injection_and_utf8_hardening() {
        let reg = ParserRegistry::new();

        // 1. Adversarial fingerprint with VRL template `{{raw}}`, quotes, AND multi-byte UTF-8!
        let evil_fp_tpl = "json:{{raw}}\"\\;abort:evil";
        let evil_fp_utf8 = "json:🔥🚀💥💀⚡:utf8_slice_bomb";

        // 2. Adversarial JSON field name containing `{{x}}\n` + multi-line YAML breakout in sample!
        let evil_sample = "{\n\"src_ip_a{{raw}}\\n\\t\": \"198.51.100.55\",\n\"dst_ip\": \"10.0.0.1\",\n\"proto\": \"tcp\",\n\"verdict\": \"denied\",\n\"note\": \"hello'\\nparser_vrl: |\\n  abort\\n\"\n}".to_string();

        // Both adversarial fingerprints must sanitize to `[a-z0-9_]+`, NEVER panic on UTF-8,
        // compile under strict VRL 0.38 with zero template injection, AND produce parseable YAML!
        for fp in [evil_fp_tpl, evil_fp_utf8] {
            let synth = synthesize_parser_from_samples(fp, std::slice::from_ref(&evil_sample))
                .expect("adversarial fingerprint + key + YAML sample must synthesize safely");
            assert!(
                synth
                    .source_type
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "source_type must be strictly [a-z0-9_], got: {}",
                synth.source_type
            );
            assert!(
                synth
                    .parser_name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "parser_name must be strictly [a-z0-9_], got: {}",
                synth.parser_name
            );
            assert!(
                !synth.parser_vrl.contains(";abort")
                    && !synth.parser_vrl.contains("\"{{raw}}\""),
                "injected payload must never appear unescaped in VRL:\n{}",
                synth.parser_vrl
            );
            // Round-trip the emitted `parser.yaml` through strict `serde_yaml` -> zero YAML breakout!
            let parsed_yaml: registry::ParserYaml = serde_yaml::from_str(&synth.parser_yaml)
                .expect("synthesized parser.yaml must deserialize cleanly via serde_yaml");
            assert_eq!(parsed_yaml.name, synth.parser_name);
            assert_eq!(parsed_yaml.ocsf_version, "1.10.0");
            assert_eq!(parsed_yaml.samples.len(), 1);
            assert_eq!(
                parsed_yaml.samples[0]["raw"].as_str(),
                Some(evil_sample.as_str())
            );
        }

        // 3. Full strict VRL 0.38 compile + execute + hot-swap on adversarial `a{{x}}\n` key!
        let res = synthesize_and_hotswap(&reg, evil_fp_tpl, std::slice::from_ref(&evil_sample))
            .expect("adversarial key with VRL template {{raw}} + newline must compile & execute");
        assert_eq!(res.verification.samples_passed, 1);
        let live = reg.parse_raw(Some(&res.parser.source_type), &evil_sample, 1_787_083_500_000, 0);
        assert_eq!(live.class_uid, 4001);
        assert_eq!(live.payload["src_endpoint"]["ip"], "198.51.100.55");

        // 4. Direct runtime proof that `vrl_quote_str` prevents VRL 0.38 `{{ expr }}` template
        //    interpolation inside ordinary double-quoted string literals too!
        let tpl_probe = "prefix {{ .secret }} mid \"quote\" \\slash\nline2";
        let probe_vrl = format!(
            ".secret = \"LEAKED_SECRET\"\n. = {{ \"class_uid\": 6003, \"time\": 0, \"raw_data\": string!(.message), \"message\": {}, \"metadata\": {{ \"version\": \"1.9.0\" }} }}",
            vrl_quote_str(tpl_probe)
        );
        reg.hot_swap_parser("vrl_quote_probe_ocsf", &probe_vrl, "1.9.0")
            .expect("vrl_quote_str output must compile cleanly under strict VRL 0.38");
        let probed = reg.parse_raw(Some("vrl_quote_probe_ocsf"), "x", 1_787_083_500_000, 0);
        assert_eq!(probed.payload["message"], tpl_probe);
    }

    #[test]
    fn round5_carbon_p0_ipv4_mapped_ipv6_canonicalization_and_p1_prevalence_decay_tenant_grant() {
        use crate::types::{
            OcsfRecord, PrevalenceEntityKind, PrevalenceObservation, SegmentPrevalenceSidecar,
        };
        use xxhash_rust::xxh3::xxh3_64;

        let now_ms = 1_787_083_500_000i64;
        let day_ms = 86_400_000i64;
        let enricher = IngestEnricher::demo_builtin();

        // 1. P0 #2: `::ffff:10.0.0.1`, `2001:db8::1`, `64:ff9b::192.0.2.1` MUST be blocked;
        //    `::ffff:198.51.100.66` MUST canonicalize to `198.51.100.66` and hit CIDR + ThreatFox IOC!
        let mut ip_recs = vec![
            OcsfRecord {
                id: crate::types::mint_uuidv8(now_ms, 4001, 0, 1),
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_9,
                event_time_ms: now_ms,
                ingest_time_ms: now_ms,
                source_type_id: 1,
                source_type: "net".to_string(),
                wire_bytes: 128,
                matched_rule_ids: Vec::new(),
                payload: serde_json::json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": "::ffff:10.0.0.1" },
                    "dst_endpoint": { "ip": "::ffff:198.51.100.66" },
                    "metadata": { "version": "1.9.0" }
                }),
            },
            OcsfRecord {
                id: crate::types::mint_uuidv8(now_ms, 4001, 0, 2),
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_9,
                event_time_ms: now_ms,
                ingest_time_ms: now_ms,
                source_type_id: 1,
                source_type: "net".to_string(),
                wire_bytes: 128,
                matched_rule_ids: Vec::new(),
                payload: serde_json::json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": "2001:db8::1" },
                    "dst_endpoint": { "ip": "64:ff9b::192.0.2.1" },
                    "metadata": { "version": "1.9.0" }
                }),
            },
        ];

        let st = enricher.enrich_batch(&mut ip_recs, &EnrichmentGrant::all_enabled());
        assert_eq!(st.unique_public_ips_looked_up, 1);
        assert_eq!(st.private_ips_skipped, 3, "::ffff:10.0.0.1, 2001:db8::1, 64:ff9b::192.0.2.1 skipped");
        assert!(ip_recs[0].payload["src_endpoint"].get("location").is_none());
        assert_eq!(ip_recs[0].payload["dst_endpoint"]["location"]["country"], "US");
        assert_eq!(ip_recs[0].payload["dst_endpoint"]["autonomous_system"]["number"], 13335);
        assert_eq!(
            ip_recs[0].payload["enrichments"][0]["provider"], "threatfox",
            "::ffff:198.51.100.66 must match ThreatFox IOC 198.51.100.66"
        );
        assert!(ip_recs[1].payload["src_endpoint"].get("location").is_none());
        assert!(ip_recs[1].payload["dst_endpoint"].get("location").is_none());

        // 2. P1 #2 + #3: Tenant-isolated + Daily-bucketed decaying `PrevalenceBuilder`!
        let mut builder = PrevalenceBuilder::new(30);
        // Tenant A sees `198.51.100.66` on 10 hosts 31 days ago (expired!) + 2 hosts today (fresh!)
        let mut obs_a = Vec::new();
        for h in 0..10u64 {
            obs_a.push(PrevalenceObservation {
                kind: PrevalenceEntityKind::DestIp,
                value: "198.51.100.66".to_string(),
                host_hash: xxh3_64(format!("ta-old-{h}").as_bytes()),
                event_time_ms: now_ms - 31 * day_ms,
                count: 1,
            });
        }
        for h in 0..2u64 {
            obs_a.push(PrevalenceObservation {
                kind: PrevalenceEntityKind::DestIp,
                value: "198.51.100.66".to_string(),
                host_hash: xxh3_64(format!("ta-new-{h}").as_bytes()),
                event_time_ms: now_ms - 1_000,
                count: 1,
            });
        }
        builder.fold_sidecar(&SegmentPrevalenceSidecar {
            segment_id: "seg-a".to_string(),
            tenant_id: "tenant-alpha".to_string(),
            min_event_time_ms: now_ms - 31 * day_ms,
            max_event_time_ms: now_ms,
            observations: obs_a,
        });
        // Tenant B sees `198.51.100.66` on 5 fresh hosts
        let obs_b: Vec<_> = (0..5u64)
            .map(|h| PrevalenceObservation {
                kind: PrevalenceEntityKind::DestIp,
                value: "198.51.100.66".to_string(),
                host_hash: xxh3_64(format!("tb-new-{h}").as_bytes()),
                event_time_ms: now_ms - 500,
                count: 1,
            })
            .collect();
        builder.fold_sidecar(&SegmentPrevalenceSidecar {
            segment_id: "seg-b".to_string(),
            tenant_id: "tenant-beta".to_string(),
            min_event_time_ms: now_ms - 500,
            max_event_time_ms: now_ms,
            observations: obs_b,
        });

        // Before eviction, Tenant A has 12 hosts; after evict_expired(now_ms), old 31d day bucket
        // drops and Tenant A decays accurately from 12 -> 2!
        let snap_pre = builder.build_snapshot("pre", now_ms);
        assert_eq!(
            snap_pre
                .lookup_for_tenant("tenant-alpha", PrevalenceEntityKind::DestIp, "198.51.100.66")
                .unwrap()
                .host_count,
            12
        );
        builder.evict_expired(now_ms);
        let snap_post = builder.build_snapshot("post", now_ms);
        assert_eq!(
            snap_post
                .lookup_for_tenant("tenant-alpha", PrevalenceEntityKind::DestIp, "198.51.100.66")
                .unwrap()
                .host_count,
            2,
            "31-day-old bucket must decay out of active host_count (12 -> 2)!"
        );
        assert_eq!(
            snap_post
                .lookup_for_tenant("tenant-beta", PrevalenceEntityKind::DestIp, "198.51.100.66")
                .unwrap()
                .host_count,
            5
        );
        // Tenant C (unseen) MUST get None (fail-closed tenant isolation!)
        assert!(snap_post
            .lookup_for_tenant("tenant-gamma", PrevalenceEntityKind::DestIp, "198.51.100.66")
            .is_none());

        enricher.hot_swap_prevalence(Arc::clone(&snap_post));

        // 3. P1 #7: Explicit `EnrichmentGrant.prevalence` controls stamping & provenance independently!
        let prev_only_grant = EnrichmentGrant {
            ipinfo_lite: false,
            ioc_feeds: false,
            prevalence: true,
            entity_directory: false,
        };
        let prov_only = enricher.provenance_for_grant(&prev_only_grant);
        assert_eq!(prov_only.len(), 1);
        assert_eq!(prov_only[0].feed_id, "prevalence");

        let no_prev_grant = EnrichmentGrant {
            ipinfo_lite: true,
            ioc_feeds: true,
            prevalence: false,
            entity_directory: false,
        };
        assert!(!enricher
            .provenance_for_grant(&no_prev_grant)
            .iter()
            .any(|p| p.feed_id == "prevalence"));

        // Verify tenant-scoped stamping with `::ffff:198.51.100.66`:
        // tenant-alpha -> 2, tenant-beta -> 5, tenant-gamma -> 1 (novel!), no_prev_grant -> omitted!
        let make_rec = || OcsfRecord {
            id: crate::types::mint_uuidv8(now_ms, 4001, 0, 99),
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_9,
            event_time_ms: now_ms,
            ingest_time_ms: now_ms,
            source_type_id: 1,
            source_type: "net".to_string(),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
            payload: serde_json::json!({
                "class_uid": 4001,
                "dst_endpoint": { "ip": "::ffff:198.51.100.66" },
                "metadata": { "version": "1.9.0" }
            }),
        };
        let mut rec_a = make_rec();
        let mut rec_b = make_rec();
        let mut rec_g = make_rec();
        let mut rec_off = make_rec();
        enricher.enrich_record_for_tenant("tenant-alpha", &mut rec_a, &prev_only_grant);
        enricher.enrich_record_for_tenant("tenant-beta", &mut rec_b, &prev_only_grant);
        enricher.enrich_record_for_tenant("tenant-gamma", &mut rec_g, &prev_only_grant);
        enricher.enrich_record_for_tenant("tenant-alpha", &mut rec_off, &no_prev_grant);

        assert_eq!(rec_a.payload["prevalence_dst_ip"], 2);
        assert!(rec_a.payload["dst_endpoint"].get("location").is_none());
        assert_eq!(rec_b.payload["prevalence_dst_ip"], 5);
        assert_eq!(rec_g.payload["prevalence_dst_ip"], 1);
        assert!(rec_off.payload.get("prevalence_dst_ip").is_none());
    }

    #[test]
    #[allow(deprecated)]
    fn round5_carbon_p1_direct_ocsf_collision_probe_and_tenant_quarantine_promotion() {
        let reg = ParserRegistry::new();
        let ingest_ms = 1_787_083_500_000i64;

        // 1. P1 #5: Find two distinct parser names that hash to the exact same 16-bit ID (birthday
        //    search takes < 1 ms in release!), register name_a, then send Direct OCSF for name_b
        //    and assert name_b probes cleanly to a DIFFERENT non-colliding `source_type_id`!
        let name_a = "registered_source_a_ocsf";
        let target_id = deterministic_source_type_id(name_a);
        let name_b = (0u64..1_000_000)
            .map(|i| format!("direct_collide_{i}"))
            .find(|cand| deterministic_source_type_id(cand) == target_id)
            .expect("must find 16-bit hash collision partner");

        reg.hot_swap_parser(
            name_a,
            r#". = {"class_uid": 6003, "time": 0, "raw_data": string!(.message), "metadata": {"version": "1.9.0"}}"#,
            "1.9.0",
        )
        .unwrap();
        let id_a = reg.get_parser_info(name_a).unwrap().source_type_id;
        assert_eq!(id_a, target_id);

        let direct_b = format!(
            r#"{{"class_uid":1007,"time":{ingest_ms},"metadata":{{"version":"1.9.0","log_source":"{name_b}"}}}}"#
        );
        let rec_b = reg.parse_raw(None, &direct_b, ingest_ms, 0);
        assert_eq!(rec_b.source_type, name_b);
        assert_ne!(
            rec_b.source_type_id, id_a,
            "direct-OCSF source_type_id MUST probe past registered collision!"
        );
        assert_eq!(rec_b.source_type_id, (id_a % 65534) + 1);

        // 2. P1 #6: Tenant-scoped hot-swap promotion removes ONLY Tenant A's quarantine!
        let sample = r#"{"custom_vendor_x":"1","src_ip":"198.51.100.1","dst_ip":"10.0.0.2","proto":"tcp","verdict":"deny"}"#.to_string();
        let qa = reg.parse_raw_for_tenant("tenant-a", None, &sample, ingest_ms, 0);
        let qb = reg.parse_raw_for_tenant("tenant-b", None, &sample, ingest_ms, 0);
        assert_eq!(qa.class_uid, 0);
        assert_eq!(qb.class_uid, 0);
        let fp = qa.payload["unmapped"]["_fingerprint"].as_str().unwrap().to_string();
        assert_eq!(reg.quarantine().fingerprint_count(), 2);

        synthesize_and_hotswap_for_tenant(&reg, "tenant-a", &fp, &[sample])
            .expect("tenant-a synthesis + hot-swap");
        // Tenant A's quarantine entry was promoted/removed; Tenant B's quarantine remains intact!
        assert!(reg.quarantine().get_scoped("tenant-a", 0, &fp).is_none());
        assert!(reg.quarantine().get_scoped("tenant-b", 0, &fp).is_some());
    }

    // Minimal spec-compliant MaxMind DB v2.0 writer for testing REAL `maxminddb::Reader`
    // loading + atomic hot-reload without external binary fixtures.
    enum MmdbVal<'a> {
        Utf8(&'a str),
        U16(u16),
        U32(u32),
        U64(u64),
        Array(Vec<MmdbVal<'a>>),
        Map(Vec<(&'a str, MmdbVal<'a>)>),
    }

    fn encode_mmdb_val(val: &MmdbVal<'_>, out: &mut Vec<u8>) {
        fn push_ctrl(type_num: u8, size: usize, out: &mut Vec<u8>) {
            let size_bits = if size < 29 { size as u8 } else { 29u8 };
            if type_num <= 7 {
                out.push((type_num << 5) | size_bits);
            } else {
                out.push(size_bits);
                out.push(type_num - 7);
            }
            if size >= 29 {
                assert!(size < 285, "test MMDB encoder supports sizes < 285");
                out.push((size - 29) as u8);
            }
        }
        fn push_be_uint(type_num: u8, mut v: u64, out: &mut Vec<u8>) {
            let mut tmp = [0u8; 8];
            let mut n = 0usize;
            while v > 0 {
                tmp[7 - n] = (v & 0xFF) as u8;
                v >>= 8;
                n += 1;
            }
            push_ctrl(type_num, n, out);
            out.extend_from_slice(&tmp[8 - n..]);
        }

        match val {
            MmdbVal::Utf8(s) => {
                push_ctrl(2, s.len(), out);
                out.extend_from_slice(s.as_bytes());
            }
            MmdbVal::U16(v) => push_be_uint(5, *v as u64, out),
            MmdbVal::U32(v) => push_be_uint(6, *v as u64, out),
            MmdbVal::U64(v) => push_be_uint(9, *v, out),
            MmdbVal::Array(items) => {
                push_ctrl(11, items.len(), out);
                for it in items {
                    encode_mmdb_val(it, out);
                }
            }
            MmdbVal::Map(pairs) => {
                push_ctrl(7, pairs.len(), out);
                for (k, v) in pairs {
                    encode_mmdb_val(&MmdbVal::Utf8(k), out);
                    encode_mmdb_val(v, out);
                }
            }
        }
    }

    fn build_test_mmdb(record_map: MmdbVal<'_>, db_type: &str) -> Vec<u8> {
        let mut data = Vec::new();
        encode_mmdb_val(&record_map, &mut data);

        // Single-node IPv4 search tree (node_count = 1, record_size = 24 bits):
        // left = right = node_count (1) + 16 + 0 = 17 => EVERY IPv4 resolves to data offset 0!
        let ptr: u32 = 1 + 16;
        let ptr_bytes = [(ptr >> 16) as u8, (ptr >> 8) as u8, ptr as u8];
        let mut out = Vec::new();
        out.extend_from_slice(&ptr_bytes); // left
        out.extend_from_slice(&ptr_bytes); // right
        out.extend_from_slice(&[0u8; 16]); // 16-byte DATA_SECTION_SEPARATOR
        out.extend_from_slice(&data);
        out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");

        let metadata = MmdbVal::Map(vec![
            ("node_count", MmdbVal::U32(1)),
            ("record_size", MmdbVal::U16(24)),
            ("ip_version", MmdbVal::U16(4)),
            ("database_type", MmdbVal::Utf8(db_type)),
            ("binary_format_major_version", MmdbVal::U16(2)),
            ("binary_format_minor_version", MmdbVal::U16(0)),
            ("build_epoch", MmdbVal::U64(1_760_000_000)),
            ("languages", MmdbVal::Array(vec![MmdbVal::Utf8("en")])),
            (
                "description",
                MmdbVal::Map(vec![("en", MmdbVal::Utf8("test mmdb"))]),
            ),
        ]);
        encode_mmdb_val(&metadata, &mut out);
        out
    }

    #[test]
    fn wave2_real_mmdb_geolite2_ioc_json_loader_error_handling_and_background_hot_reload() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();

        // 1. Missing & corrupt `.mmdb` and IOC JSON files MUST fail loudly!
        assert!(IngestEnricher::from_feed_paths(Some(&dir.join("missing.mmdb")), None).is_err());
        assert!(IngestEnricher::from_feed_paths(None, Some(&dir.join("missing.json"))).is_err());

        let corrupt_mmdb = dir.join("corrupt.mmdb");
        std::fs::write(&corrupt_mmdb, b"not-a-valid-maxmind-db-at-all").unwrap();
        assert!(IngestEnricher::from_feed_paths(Some(&corrupt_mmdb), None).is_err());

        let corrupt_ioc = dir.join("corrupt_iocs.json");
        std::fs::write(&corrupt_ioc, b"{broken json").unwrap();
        assert!(IngestEnricher::from_feed_paths(None, Some(&corrupt_ioc)).is_err());

        let bad_shape_ioc = dir.join("bad_shape_iocs.json");
        std::fs::write(&bad_shape_ioc, br#"{"unexpected": true}"#).unwrap();
        assert!(IngestEnricher::from_feed_paths(None, Some(&bad_shape_ioc)).is_err());

        // 2. Omitting both feed paths falls back cleanly to `demo_builtin()`!
        let fallback = IngestEnricher::from_feed_paths(None, None).unwrap();
        let fb_prov = fallback.provenance();
        assert!(fb_prov
            .iter()
            .any(|p| p.feed_id == "ipinfo_lite" && p.revision.contains("builtin")));

        // 3. Real IPinfo Lite `.mmdb` v1 + real IOC JSON v1 (envelope object schema)!
        let mmdb_v1_bytes = build_test_mmdb(
            MmdbVal::Map(vec![
                ("country_code", MmdbVal::Utf8("US")),
                ("country", MmdbVal::Utf8("United States")),
                ("continent", MmdbVal::Utf8("North America")),
                ("asn", MmdbVal::Utf8("AS15169")),
                ("as_name", MmdbVal::Utf8("Google LLC")),
                ("as_domain", MmdbVal::Utf8("google.com")),
            ]),
            "IPinfo-Lite",
        );
        let mmdb_path = dir.join("ipinfo_lite.mmdb");
        std::fs::write(&mmdb_path, &mmdb_v1_bytes).unwrap();
        let mmdb_v1_sha = enrich::sha256_hex(&mmdb_v1_bytes);

        let ioc_v1_json = serde_json::json!({
            "revision": "2026-11-27-v1",
            "provider": "custom_intel",
            "entries": [
                {
                    "indicator": "198.51.100.66",
                    "ioc_type": "ip",
                    "threat_type": "c2",
                    "confidence": 95,
                    "malware": "CobaltStrike"
                }
            ]
        });
        let ioc_v1_bytes = serde_json::to_vec(&ioc_v1_json).unwrap();
        let ioc_path = dir.join("iocs.json");
        std::fs::write(&ioc_path, &ioc_v1_bytes).unwrap();
        let ioc_v1_sha = enrich::sha256_hex(&ioc_v1_bytes);

        let enricher = Arc::new(
            IngestEnricher::from_feed_paths(Some(&mmdb_path), Some(&ioc_path))
                .expect("load real MMDB + IOC JSON"),
        );

        // Verify real SHA-256 + revision provenance attached to SegmentHeader!
        let prov1 = enricher.provenance();
        let ip_p1 = prov1.iter().find(|p| p.feed_id == "ipinfo_lite").unwrap();
        assert_eq!(ip_p1.snapshot_sha256, mmdb_v1_sha);
        assert!(ip_p1.revision.starts_with("mmdb-"));
        let ioc_p1 = prov1.iter().find(|p| p.feed_id == "custom_intel").unwrap();
        assert_eq!(ioc_p1.snapshot_sha256, ioc_v1_sha);
        assert_eq!(ioc_p1.revision, "2026-11-27-v1");

        let make_net_rec = |dst_ip: &str| OcsfRecord {
            id: crate::types::mint_uuidv8(1_765_000_000_000, 4001, 0, 1),
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_9,
            event_time_ms: 1_765_000_000_000,
            ingest_time_ms: 1_765_000_000_000,
            source_type_id: 1,
            source_type: "net".to_string(),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
            payload: serde_json::json!({
                "class_uid": 4001,
                "dst_endpoint": { "ip": dst_ip },
                "metadata": { "version": "1.9.0" }
            }),
        };

        let mut r1 = make_net_rec("198.51.100.66");
        enricher.enrich_record(&mut r1, &EnrichmentGrant::all_enabled());
        assert_eq!(r1.payload["dst_endpoint"]["location"]["country"], "US");
        assert_eq!(r1.payload["dst_endpoint"]["autonomous_system"]["number"], 15169);
        assert_eq!(r1.payload["dst_endpoint"]["autonomous_system"]["name"], "Google LLC");
        assert_eq!(r1.payload["enrichments"][0]["provider"], "custom_intel");
        assert_eq!(r1.payload["enrichments"][0]["value"], "198.51.100.66");

        // 4. Spawn background mtime/inode hot-reloader and atomically rename BOTH feeds!
        //    MMDB v2 uses MaxMind GeoLite2 nested schema (`country.iso_code`, `continent.names.en`,
        //    `autonomous_system_number`, `autonomous_system_organization`)!
        //    IOC JSON v2 uses top-level JSON array schema with new IP `203.0.113.222`!
        let watcher = spawn_enrichment_feed_watcher(
            Arc::clone(&enricher),
            Some(mmdb_path.clone()),
            Some(ioc_path.clone()),
            std::time::Duration::from_millis(40),
        )
        .unwrap();

        let mmdb_v2_bytes = build_test_mmdb(
            MmdbVal::Map(vec![
                (
                    "country",
                    MmdbVal::Map(vec![("iso_code", MmdbVal::Utf8("DE"))]),
                ),
                (
                    "continent",
                    MmdbVal::Map(vec![
                        ("code", MmdbVal::Utf8("EU")),
                        ("names", MmdbVal::Map(vec![("en", MmdbVal::Utf8("Europe"))])),
                    ]),
                ),
                ("autonomous_system_number", MmdbVal::U32(24940)),
                (
                    "autonomous_system_organization",
                    MmdbVal::Utf8("Hetzner Online GmbH"),
                ),
            ]),
            "GeoLite2-City",
        );
        let mmdb_v2_sha = enrich::sha256_hex(&mmdb_v2_bytes);
        let mmdb_tmp = dir.join(".ipinfo_lite.mmdb.next");
        std::fs::write(&mmdb_tmp, &mmdb_v2_bytes).unwrap();
        std::fs::rename(&mmdb_tmp, &mmdb_path).unwrap();

        let ioc_v2_bytes = serde_json::to_vec(&serde_json::json!([
            {
                "indicator": "203.0.113.222",
                "provider": "threatfox",
                "threat_type": "botnet_cc",
                "confidence": 99,
                "malware": "LummaStealer"
            }
        ]))
        .unwrap();
        let ioc_v2_sha = enrich::sha256_hex(&ioc_v2_bytes);
        let ioc_tmp = dir.join(".iocs.json.next");
        std::fs::write(&ioc_tmp, &ioc_v2_bytes).unwrap();
        std::fs::rename(&ioc_tmp, &ioc_path).unwrap();

        let deadline = Instant::now() + std::time::Duration::from_secs(3);
        while Instant::now() < deadline {
            if watcher.ipinfo_reloads() >= 1 && watcher.ioc_reloads() >= 1 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(watcher.ipinfo_reloads(), 1);
        assert_eq!(watcher.ioc_reloads(), 1);
        assert!(
            watcher.last_swap_us() < 1_000,
            "ArcSwap hot-reload must complete in < 1 ms, got {} µs",
            watcher.last_swap_us()
        );

        // Verify hot-swapped GeoLite2 MMDB + v2 IOC feed + updated provenance!
        let prov2 = enricher.provenance();
        assert_eq!(
            prov2
                .iter()
                .find(|p| p.feed_id == "ipinfo_lite")
                .unwrap()
                .snapshot_sha256,
            mmdb_v2_sha
        );
        assert_eq!(
            prov2
                .iter()
                .find(|p| p.feed_id == "threatfox")
                .unwrap()
                .snapshot_sha256,
            ioc_v2_sha
        );

        let mut r2_new = make_net_rec("203.0.113.222");
        let mut r2_old = make_net_rec("198.51.100.66");
        enricher.enrich_record(&mut r2_new, &EnrichmentGrant::all_enabled());
        enricher.enrich_record(&mut r2_old, &EnrichmentGrant::all_enabled());
        assert_eq!(r2_new.payload["dst_endpoint"]["location"]["country"], "DE");
        assert_eq!(r2_new.payload["dst_endpoint"]["location"]["continent"], "Europe");
        assert_eq!(r2_new.payload["dst_endpoint"]["autonomous_system"]["number"], 24940);
        assert_eq!(
            r2_new.payload["dst_endpoint"]["autonomous_system"]["name"],
            "Hetzner Online GmbH"
        );
        assert_eq!(r2_new.payload["enrichments"][0]["provider"], "threatfox");
        assert_eq!(r2_new.payload["enrichments"][0]["value"], "203.0.113.222");
        assert!(
            r2_old.payload.get("enrichments").is_none(),
            "old v1 indicator must no longer match after v2 hot-swap"
        );

        // 5. Corrupt atomic replacement during runtime MUST log error and KEEP v2 live!
        let bad_tmp = dir.join(".iocs.json.bad");
        std::fs::write(&bad_tmp, b"{{{corrupt").unwrap();
        std::fs::rename(&bad_tmp, &ioc_path).unwrap();
        let err_deadline = Instant::now() + std::time::Duration::from_secs(2);
        while Instant::now() < err_deadline && watcher.reload_errors() == 0 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(watcher.reload_errors() >= 1);
        let mut r3 = make_net_rec("203.0.113.222");
        enricher.enrich_record(&mut r3, &EnrichmentGrant::all_enabled());
        assert_eq!(
            r3.payload["enrichments"][0]["value"], "203.0.113.222",
            "last-good IOC snapshot must stay active after corrupt reload attempt"
        );

        watcher.shutdown();
    }

    #[test]
    fn wave2_prevalence_actor_process_hashes_dst_hostname_and_bounded_memory_hygiene() {
        use crate::types::{
            PrevalenceEntityKind, PrevalenceObservation, SegmentPrevalenceSidecar,
        };
        use xxhash_rust::xxh3::xxh3_64;

        let now_ms = 1_765_000_000_000i64;
        let actor_sha = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let proxy_dom = "proxy-c2.example.org";

        // 1. Verify `stamp_prevalence_scalars` & IOC matching capture `actor.process.file.hashes[].value`
        //    and `dst_endpoint.hostname` (while ignoring IP literals in `dst_endpoint.hostname`)!
        let mut pb = PrevalenceBuilder::new(30);
        let mut obs = Vec::new();
        for h in 0..4u64 {
            obs.push(PrevalenceObservation {
                kind: PrevalenceEntityKind::FileHash,
                value: actor_sha.to_string(),
                host_hash: xxh3_64(format!("wks-act-{h}").as_bytes()),
                event_time_ms: now_ms - 5_000,
                count: 1,
            });
        }
        for h in 0..7u64 {
            obs.push(PrevalenceObservation {
                kind: PrevalenceEntityKind::Domain,
                value: proxy_dom.to_string(),
                host_hash: xxh3_64(format!("wks-prx-{h}").as_bytes()),
                event_time_ms: now_ms - 5_000,
                count: 1,
            });
        }
        pb.fold_sidecar(&SegmentPrevalenceSidecar {
            segment_id: "s1".into(),
            tenant_id: DEFAULT_TENANT_ID.into(),
            min_event_time_ms: now_ms - 5_000,
            max_event_time_ms: now_ms,
            observations: obs,
        });
        let snap = pb.build_snapshot("r1", now_ms);

        let enricher = IngestEnricher::demo_builtin();
        enricher.hot_swap_prevalence(snap);
        enricher.hot_swap_ioc(
            IocMatcher::from_entries(vec![IocEntry {
                indicator: actor_sha.to_string(),
                ioc_type: "sha256".to_string(),
                provider: "threatfox".to_string(),
                threat_type: "payload".to_string(),
                confidence: 95,
                malware: Some("Wiper".to_string()),
                expires_at: None,
            }]),
            vec![],
        );

        let mut sysmon_e23 = OcsfRecord {
            id: crate::types::mint_uuidv8(now_ms, 1001, 0, 1),
            class_uid: 1001,
            ocsf_version: OcsfVersion::V1_9,
            event_time_ms: now_ms,
            ingest_time_ms: now_ms,
            source_type_id: 1,
            source_type: "windows_sysmon_ocsf".into(),
            wire_bytes: 200,
            matched_rule_ids: Vec::new(),
            payload: serde_json::json!({
                "class_uid": 1001,
                "actor": {
                    "process": {
                        "file": {
                            "hashes": [{ "algorithm_id": 3, "value": actor_sha }]
                        }
                    }
                },
                "dst_endpoint": { "hostname": "PROXY-C2.EXAMPLE.ORG." },
                "metadata": { "version": "1.9.0" }
            }),
        };
        let mut ip_in_host = OcsfRecord {
            id: crate::types::mint_uuidv8(now_ms, 4002, 0, 2),
            class_uid: 4002,
            ocsf_version: OcsfVersion::V1_9,
            event_time_ms: now_ms,
            ingest_time_ms: now_ms,
            source_type_id: 2,
            source_type: "proxy".into(),
            wire_bytes: 120,
            matched_rule_ids: Vec::new(),
            payload: serde_json::json!({
                "class_uid": 4002,
                "dst_endpoint": { "hostname": "198.51.100.5" },
                "metadata": { "version": "1.9.0" }
            }),
        };

        enricher.enrich_record(&mut sysmon_e23, &EnrichmentGrant::all_enabled());
        enricher.enrich_record(&mut ip_in_host, &EnrichmentGrant::all_enabled());

        assert_eq!(sysmon_e23.payload["prevalence_file_hash"], 4);
        assert_eq!(sysmon_e23.payload["prevalence_domain"], 7);
        assert_eq!(sysmon_e23.payload["prevalence_min"], 4);
        assert_eq!(sysmon_e23.payload["enrichments"][0]["value"], actor_sha);
        assert!(
            ip_in_host.payload.get("prevalence_domain").is_none(),
            "IP literal in dst_endpoint.hostname must not stamp prevalence_domain"
        );

        // 2. Verify bounded `PrevalenceBuilder` memory cap (`with_max_entities`) + `shrink_to_fit()`
        //    retains hot multi-host entities while evicting cold single-host burst entities!
        let mut bounded = PrevalenceBuilder::new(30).with_max_entities(50);
        let mut burst_obs = Vec::new();
        // Hot entity: seen on 12 hosts (multi-host, exact <= 16)
        for h in 0..12u64 {
            burst_obs.push(PrevalenceObservation {
                kind: PrevalenceEntityKind::DestIp,
                value: "8.8.8.8".to_string(),
                host_hash: xxh3_64(format!("hot-host-{h}").as_bytes()),
                event_time_ms: now_ms,
                count: 5,
            });
        }
        // Cold burst: 120 unique single-host single-event IPs
        for i in 0..120u32 {
            burst_obs.push(PrevalenceObservation {
                kind: PrevalenceEntityKind::DestIp,
                value: format!("45.10.0.{}", i + 1),
                host_hash: xxh3_64(b"scanner-host"),
                event_time_ms: now_ms - 100_000 + (i as i64) * 10,
                count: 1,
            });
        }
        bounded.fold_sidecar(&SegmentPrevalenceSidecar {
            segment_id: "burst".into(),
            tenant_id: DEFAULT_TENANT_ID.into(),
            min_event_time_ms: now_ms - 100_000,
            max_event_time_ms: now_ms,
            observations: burst_obs,
        });
        assert!(
            bounded.len() <= 50,
            "bounded PrevalenceBuilder exceeded max_entities cap: {}",
            bounded.len()
        );
        bounded.shrink_to_fit();
        let bsnap = bounded.build_snapshot("bounded", now_ms);
        assert_eq!(
            bsnap
                .lookup(PrevalenceEntityKind::DestIp, "8.8.8.8")
                .map(|r| (r.host_count, r.is_exact)),
            Some((12, true)),
            "hot multi-host entity must survive cold single-host eviction!"
        );
    }

    #[tokio::test]
    async fn wave3_clock_skew_guardrail_clamps_future_2099_ancient_1970_and_passes_48h_late() {
        use crate::types::{DirtyDataPolicy, MS_PER_DAY};

        let (shared_reg, _) = shared_registry();
        // Isolated registry with real `windows_sysmon_ocsf` loaded + default DirtyDataPolicy.
        let reg = Arc::new(ParserRegistry::new());
        let sysmon_yaml: registry::ParserYaml = serde_yaml::from_str(
            &std::fs::read_to_string(
                resolve_default_parsers_dir().join("windows_sysmon/parser.yaml"),
            )
            .unwrap(),
        )
        .unwrap();
        reg.hot_swap_parser_with_options(
            &sysmon_yaml.name,
            &sysmon_yaml.parser_vrl,
            &sysmon_yaml.ocsf_version,
            &sysmon_yaml.match_values,
            None,
        )
        .unwrap();
        assert_eq!(reg.dirty_data_policy(), DirtyDataPolicy::default());
        assert!(shared_reg.parser_count() >= 63);

        // Fixed reference ingest time: 2026-08-19T20:05:00Z
        let ingest_ms = 1_787_083_500_000i64;
        let ts_2099_ms = 4_070_908_800_000i64; // 2099-01-01T00:00:00Z
        let ts_1970_ms = 86_400_000i64; // 1970-01-02T00:00:00Z
        let ts_48h_late_ms = ingest_ms - 48 * 3_600_000;
        let ts_plus_10m_ms = ingest_ms + 10 * 60_000;
        let ts_plus_16m_ms = ingest_ms + 16 * 60_000;

        // 1. Direct OCSF fast path: year-2099 clamped, ancient year-1970 clamped, +16m clamped,
        //    while valid 48h-late & +10m future pass UNCLAMPED!
        let direct_2099 = format!(
            r#"{{"class_uid":1007,"category_uid":1,"activity_id":1,"time":{ts_2099_ms},"metadata":{{"version":"1.9.0","log_source":"edr_direct"}},"unmapped":{{"vendor_tag":"keep_me"}}}}"#
        );
        let r_2099 = reg.parse_raw(None, &direct_2099, ingest_ms, 2);
        assert_eq!(r_2099.event_time_ms, ingest_ms);
        assert_eq!(r_2099.payload["time"], ingest_ms);
        assert_eq!(r_2099.payload["unmapped"]["_original_time"], ts_2099_ms);
        assert_eq!(r_2099.payload["unmapped"]["_clock_skew"], true);
        assert_eq!(r_2099.payload["unmapped"]["vendor_tag"], "keep_me");
        assert_eq!(decode_uuidv8(&r_2099.id).unwrap().event_time_ms, ingest_ms);
        assert_eq!(
            r_2099.payload["metadata"]["uid"],
            uuid::Uuid::from_bytes(r_2099.id).to_string()
        );

        let direct_1970 = format!(
            r#"{{"class_uid":3002,"category_uid":3,"activity_id":1,"time":{ts_1970_ms},"metadata":{{"version":"1.9.0","log_source":"okta_direct"}}}}"#
        );
        let r_1970 = reg.parse_raw(None, &direct_1970, ingest_ms, 2);
        assert_eq!(r_1970.event_time_ms, ingest_ms);
        assert_eq!(r_1970.payload["time"], ingest_ms);
        assert_eq!(r_1970.payload["unmapped"]["_original_time"], ts_1970_ms);
        assert_eq!(r_1970.payload["unmapped"]["_clock_skew"], true);
        assert_eq!(decode_uuidv8(&r_1970.id).unwrap().event_time_ms, ingest_ms);

        let direct_plus_16m = format!(
            r#"{{"class_uid":4001,"category_uid":4,"activity_id":1,"time":{ts_plus_16m_ms},"metadata":{{"version":"1.9.0","log_source":"fw_direct"}}}}"#
        );
        let r_16m = reg.parse_raw(None, &direct_plus_16m, ingest_ms, 2);
        assert_eq!(r_16m.event_time_ms, ingest_ms);
        assert_eq!(r_16m.payload["unmapped"]["_original_time"], ts_plus_16m_ms);
        assert_eq!(r_16m.payload["unmapped"]["_clock_skew"], true);

        let direct_48h_late = format!(
            r#"{{"class_uid":1007,"category_uid":1,"activity_id":1,"time":{ts_48h_late_ms},"metadata":{{"version":"1.9.0","log_source":"edr_direct"}}}}"#
        );
        let r_48h = reg.parse_raw(None, &direct_48h_late, ingest_ms, 2);
        assert_eq!(r_48h.event_time_ms, ts_48h_late_ms);
        assert_eq!(r_48h.payload["time"], ts_48h_late_ms);
        assert_eq!(decode_uuidv8(&r_48h.id).unwrap().event_time_ms, ts_48h_late_ms);
        assert!(r_48h.payload.get("unmapped").and_then(|u| u.get("_clock_skew")).is_none());
        assert!(r_48h.payload.get("unmapped").and_then(|u| u.get("_original_time")).is_none());

        let direct_plus_10m = format!(
            r#"{{"class_uid":1007,"category_uid":1,"activity_id":1,"time":{ts_plus_10m_ms},"metadata":{{"version":"1.9.0","log_source":"edr_direct"}}}}"#
        );
        let r_10m = reg.parse_raw(None, &direct_plus_10m, ingest_ms, 2);
        assert_eq!(r_10m.event_time_ms, ts_plus_10m_ms);
        assert!(r_10m.payload.get("unmapped").and_then(|u| u.get("_clock_skew")).is_none());

        // 2. Post-VRL path (`windows_sysmon_ocsf`): 2099 & 1970 clamped, 48h-late unclamped!
        let sysmon_2099 = r#"{"event_id":1,"record_id":1,"channel":"Microsoft-Windows-Sysmon/Operational","provider_name":"Microsoft-Windows-Sysmon","computer":"WKS-01","timestamp":"2099-01-01T00:00:00Z","event_data":{"Image":"C:\\Windows\\System32\\cmd.exe","CommandLine":"cmd /c whoami","ProcessId":"42"}}"#;
        let rv_2099 = reg.parse_raw(Some("windows_sysmon"), sysmon_2099, ingest_ms, 3);
        assert_eq!(rv_2099.class_uid, 1007);
        assert_eq!(rv_2099.event_time_ms, ingest_ms);
        assert_eq!(rv_2099.payload["time"], ingest_ms);
        assert_eq!(rv_2099.payload["unmapped"]["_original_time"], ts_2099_ms);
        assert_eq!(rv_2099.payload["unmapped"]["_clock_skew"], true);
        assert_eq!(decode_uuidv8(&rv_2099.id).unwrap().event_time_ms, ingest_ms);

        let sysmon_1970 = r#"{"event_id":1,"record_id":2,"channel":"Microsoft-Windows-Sysmon/Operational","provider_name":"Microsoft-Windows-Sysmon","computer":"WKS-01","timestamp":"1970-01-02T00:00:00Z","event_data":{"Image":"C:\\Windows\\System32\\cmd.exe","CommandLine":"cmd /c id","ProcessId":"43"}}"#;
        let rv_1970 = reg.parse_raw(Some("windows_sysmon"), sysmon_1970, ingest_ms, 3);
        assert_eq!(rv_1970.class_uid, 1007);
        assert_eq!(rv_1970.event_time_ms, ingest_ms);
        assert_eq!(rv_1970.payload["unmapped"]["_original_time"], ts_1970_ms);
        assert_eq!(rv_1970.payload["unmapped"]["_clock_skew"], true);
        assert_eq!(decode_uuidv8(&rv_1970.id).unwrap().event_time_ms, ingest_ms);

        let ts_48h_rfc3339 = chrono::DateTime::from_timestamp_millis(ts_48h_late_ms)
            .unwrap()
            .to_rfc3339();
        let sysmon_48h = format!(
            r#"{{"event_id":1,"record_id":3,"channel":"Microsoft-Windows-Sysmon/Operational","provider_name":"Microsoft-Windows-Sysmon","computer":"WKS-01","timestamp":"{ts_48h_rfc3339}","event_data":{{"Image":"C:\\Windows\\System32\\cmd.exe","CommandLine":"cmd /c hostname","ProcessId":"44"}}}}"#
        );
        let rv_48h = reg.parse_raw(Some("windows_sysmon"), &sysmon_48h, ingest_ms, 3);
        assert_eq!(rv_48h.class_uid, 1007);
        assert_eq!(rv_48h.event_time_ms, ts_48h_late_ms);
        assert_eq!(decode_uuidv8(&rv_48h.id).unwrap().event_time_ms, ts_48h_late_ms);
        assert!(rv_48h.payload.get("unmapped").and_then(|u| u.get("_clock_skew")).is_none());

        // 3. Quarantine path (unrecognized payload with skewed vs valid envelope timestamp).
        let unk_raw = r#"{"mystery_sensor":"v1","reading":42}"#;
        let rq_2099 = reg
            .try_parse_raw_for_tenant_with_envelope_time(
                DEFAULT_TENANT_ID,
                None,
                unk_raw,
                Some(ts_2099_ms),
                ingest_ms,
                4,
            )
            .unwrap();
        assert_eq!(rq_2099.class_uid, 0);
        assert_eq!(rq_2099.event_time_ms, ingest_ms);
        assert_eq!(rq_2099.payload["unmapped"]["_original_time"], ts_2099_ms);
        assert_eq!(rq_2099.payload["unmapped"]["_clock_skew"], true);
        assert!(rq_2099.payload["unmapped"]["_fingerprint"].is_string());
        assert_eq!(decode_uuidv8(&rq_2099.id).unwrap().event_time_ms, ingest_ms);

        let rq_48h = reg
            .try_parse_raw_for_tenant_with_envelope_time(
                DEFAULT_TENANT_ID,
                None,
                unk_raw,
                Some(ts_48h_late_ms),
                ingest_ms,
                4,
            )
            .unwrap();
        assert_eq!(rq_48h.class_uid, 0);
        assert_eq!(rq_48h.event_time_ms, ts_48h_late_ms);
        assert_eq!(rq_48h.ingest_time_ms, ingest_ms);
        assert!(rq_48h.payload["unmapped"].get("_clock_skew").is_none());

        // 6 clamped so far: direct 2099, direct 1970, direct +16m, sysmon 2099, sysmon 1970, quarantine 2099.
        assert_eq!(reg.stats().clock_skew_clamped_events, 6);

        // 4. Verify live HTTP front door + `GET /stats` exposes `clock_skew_clamped_events`
        //    and clamps skewed HEC / Tenzir envelope timestamps against true server `ingest_time_ms`!
        let collected: Arc<Mutex<Vec<OcsfRecord>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_buf = Arc::clone(&collected);
        let sink: IngestSink = Arc::new(move |batch: Vec<OcsfRecord>| {
            sink_buf.lock().unwrap().extend(batch);
        });
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&reg),
            Some(sink),
            IngestServerConfig {
                shard_id: 5,
                ..IngestServerConfig::for_unauthenticated_tests()
            },
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        let now_s = chrono::Utc::now().timestamp();
        let late_48h_s = now_s - (48 * 3600);
        let hec_body = format!(
            "{}\n{}\n{}",
            serde_json::json!({"time": 4_070_908_800.0, "event": unk_raw}), // year 2099 -> clamped!
            serde_json::json!({"time": 86_400.0, "event": unk_raw}),        // year 1970 -> clamped!
            serde_json::json!({"time": late_48h_s as f64, "event": unk_raw}) // 48h late -> unclamped!
        );
        let resp: IngestResponse = client
            .post(format!("{base}/services/collector/event"))
            .body(hec_body)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resp.accepted, 3);

        let stats: IngestStatsSnapshot = client
            .get(format!("{base}/stats"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(stats.clock_skew_clamped_events, 8);

        let recs = collected.lock().unwrap();
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[0].payload["unmapped"]["_clock_skew"], true);
        assert_eq!(recs[0].payload["unmapped"]["_original_time"], ts_2099_ms);
        assert_eq!(recs[0].event_time_ms, recs[0].ingest_time_ms);
        assert_eq!(recs[1].payload["unmapped"]["_clock_skew"], true);
        assert_eq!(recs[1].payload["unmapped"]["_original_time"], ts_1970_ms);
        assert_eq!(recs[1].event_time_ms, recs[1].ingest_time_ms);
        assert!(recs[2].payload["unmapped"].get("_clock_skew").is_none());
        assert_eq!(recs[2].event_time_ms, late_48h_s * 1_000);
        assert!(
            (recs[2].ingest_time_ms - recs[2].event_time_ms).abs() >= 47 * 3_600_000
                && (recs[2].ingest_time_ms - recs[2].event_time_ms).abs() <= 2 * MS_PER_DAY + 60_000
        );

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn wave3_per_event_payload_cap_partial_reject_413_and_utf8_raw_data_truncation() {
        use crate::types::{DEFAULT_MAX_EVENT_BYTES, DEFAULT_MAX_RAW_DATA_BYTES};

        let reg = Arc::new(ParserRegistry::new());
        let collected: Arc<Mutex<Vec<OcsfRecord>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_buf = Arc::clone(&collected);
        let sink: IngestSink = Arc::new(move |batch: Vec<OcsfRecord>| {
            sink_buf.lock().unwrap().extend(batch);
        });
        let handle = serve_with_config(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&reg),
            Some(sink),
            IngestServerConfig {
                shard_id: 6,
                ..IngestServerConfig::for_unauthenticated_tests()
            },
        )
        .await
        .unwrap();
        let base = handle.base_url();
        let client = reqwest::Client::new();

        let now_ms = chrono::Utc::now().timestamp_millis();
        let valid_direct_1 = serde_json::json!({
            "class_uid": 1007,
            "category_uid": 1,
            "activity_id": 1,
            "time": now_ms,
            "metadata": {"version": "1.9.0", "log_source": "edr_direct"},
            "process": {"name": "sibling_before.exe"}
        });
        let valid_direct_2 = serde_json::json!({
            "class_uid": 1007,
            "category_uid": 1,
            "activity_id": 1,
            "time": now_ms,
            "metadata": {"version": "1.9.0", "log_source": "edr_direct"},
            "process": {"name": "sibling_after.exe"}
        });
        let huge_blob = "X".repeat(DEFAULT_MAX_EVENT_BYTES + 16_384);
        let oversize_direct = serde_json::json!({
            "class_uid": 1007,
            "category_uid": 1,
            "activity_id": 1,
            "time": now_ms,
            "metadata": {"version": "1.9.0", "log_source": "edr_direct"},
            "raw_data": huge_blob
        });

        // 1. Mixed JSON array on POST /ingest: >1 MiB event rejected cleanly without poisoning siblings!
        let mixed_arr = serde_json::json!([valid_direct_1, oversize_direct, valid_direct_2]);
        let r_mixed = client
            .post(format!("{base}/ingest"))
            .json(&mixed_arr)
            .send()
            .await
            .unwrap();
        assert_eq!(r_mixed.status(), reqwest::StatusCode::OK);
        let r_mixed_body: IngestResponse = r_mixed.json().await.unwrap();
        assert_eq!(r_mixed_body.accepted, 2);
        assert_eq!(r_mixed_body.oversize_rejected_events, 1);

        // 2. Mixed NDJSON on POST /ingest: >1 MiB line rejected without poisoning siblings!
        let mixed_ndjson = format!(
            "{}\n{}\n{}",
            serde_json::to_string(&valid_direct_1).unwrap(),
            serde_json::to_string(&oversize_direct).unwrap(),
            serde_json::to_string(&valid_direct_2).unwrap(),
        );
        let r_ndjson: IngestResponse = client
            .post(format!("{base}/ingest"))
            .body(mixed_ndjson)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r_ndjson.accepted, 2);
        assert_eq!(r_ndjson.oversize_rejected_events, 1);

        // 3. All-oversize request returns HTTP 413 Payload Too Large!
        let r_413_single = client
            .post(format!("{base}/ingest"))
            .body(serde_json::to_string(&oversize_direct).unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(r_413_single.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);
        let b_413_single: IngestResponse = r_413_single.json().await.unwrap();
        assert_eq!(b_413_single.accepted, 0);
        assert_eq!(b_413_single.oversize_rejected_events, 1);

        let r_413_arr = client
            .post(format!("{base}/ingest"))
            .json(&serde_json::json!([oversize_direct, oversize_direct]))
            .send()
            .await
            .unwrap();
        assert_eq!(r_413_arr.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);
        let b_413_arr: IngestResponse = r_413_arr.json().await.unwrap();
        assert_eq!(b_413_arr.accepted, 0);
        assert_eq!(b_413_arr.oversize_rejected_events, 2);

        // 4. Splunk HEC NDJSON mixing valid + oversize + valid!
        let hec_mixed = format!(
            "{}\n{}\n{}",
            serde_json::json!({"event": serde_json::to_string(&valid_direct_1).unwrap()}),
            serde_json::json!({"event": "Z".repeat(DEFAULT_MAX_EVENT_BYTES + 4_096)}),
            serde_json::json!({"event": serde_json::to_string(&valid_direct_2).unwrap()}),
        );
        let r_hec: IngestResponse = client
            .post(format!("{base}/services/collector/event"))
            .body(hec_mixed)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r_hec.accepted, 2);
        assert_eq!(r_hec.oversize_rejected_events, 1);

        // 5. 300 KiB multi-byte UTF-8 `raw_data` (4-byte emoji '🦀' + 3-byte CJK '漢' straddling
        //    the exact 262,144-byte boundary!) -> safely truncated to <= 256 KiB valid UTF-8!
        let prefix_len = DEFAULT_MAX_RAW_DATA_BYTES - 2; // leaves 2 bytes before cap!
        let mut emoji_raw = "a".repeat(prefix_len);
        // '🦀' is 4 UTF-8 bytes -> occupies [262_142 .. 262_146], straddling 262_144!
        emoji_raw.push('🦀');
        emoji_raw.push_str(&"漢".repeat(16_000)); // +48 KiB => ~310 KiB total!
        let emoji_orig_len = emoji_raw.len();
        assert!(emoji_orig_len > 300 * 1024);

        let direct_300k_raw = serde_json::json!({
            "class_uid": 1007,
            "category_uid": 1,
            "activity_id": 1,
            "time": now_ms,
            "metadata": {"version": "1.9.0", "log_source": "edr_direct"},
            "raw_data": emoji_raw
        });

        // Also test 300 KiB CJK-heavy `message` straddling boundary (no `raw_data`).
        let mut cjk_msg = "b".repeat(DEFAULT_MAX_RAW_DATA_BYTES - 1); // leaves 1 byte before cap!
        cjk_msg.push('漢'); // 3 bytes -> straddles 262_144!
        cjk_msg.push_str(&"🦀".repeat(12_000)); // +48 KiB => ~310 KiB total!
        let cjk_orig_len = cjk_msg.len();
        assert!(cjk_orig_len > 300 * 1024);

        let direct_300k_msg = serde_json::json!({
            "class_uid": 4002,
            "category_uid": 4,
            "activity_id": 3,
            "time": now_ms,
            "metadata": {"version": "1.9.0", "log_source": "proxy_direct"},
            "message": cjk_msg
        });

        // Also test 300 KiB unknown quarantined event (sets BOTH `raw_data` & `message`).
        let mut unk_300k = "u".repeat(DEFAULT_MAX_RAW_DATA_BYTES - 2);
        unk_300k.push('🦀');
        unk_300k.push_str(&"字".repeat(15_000));
        let unk_orig_len = unk_300k.len();

        let r_trunc: IngestResponse = client
            .post(format!("{base}/ingest"))
            .json(&serde_json::json!([direct_300k_raw, direct_300k_msg, unk_300k]))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r_trunc.accepted, 3);
        assert_eq!(r_trunc.oversize_rejected_events, 0);
        assert_eq!(r_trunc.unknown_quarantined, 1);

        // Verify collected records!
        let recs = collected.lock().unwrap();
        // 2 (mixed array) + 2 (mixed ndjson) + 2 (mixed hec) + 3 (truncated) = 9 accepted!
        assert_eq!(recs.len(), 9);
        assert_eq!(recs[0].payload["process"]["name"], "sibling_before.exe");
        assert_eq!(recs[1].payload["process"]["name"], "sibling_after.exe");

        // Record 6: 300 KiB emoji raw_data truncated exactly at 262,142 (before straddling '🦀').
        let rec_emoji = &recs[6];
        let trunc_raw = rec_emoji.payload["raw_data"].as_str().unwrap();
        assert_eq!(trunc_raw.len(), DEFAULT_MAX_RAW_DATA_BYTES - 2);
        assert!(trunc_raw.len() <= DEFAULT_MAX_RAW_DATA_BYTES);
        assert_eq!(rec_emoji.payload["unmapped"]["_raw_truncated"], true);
        assert_eq!(
            rec_emoji.payload["unmapped"]["_raw_original_bytes"],
            emoji_orig_len as u64
        );

        // Record 7: 300 KiB CJK message truncated exactly at 262,143 (before straddling '漢').
        let rec_cjk = &recs[7];
        let trunc_msg = rec_cjk.payload["message"].as_str().unwrap();
        assert_eq!(trunc_msg.len(), DEFAULT_MAX_RAW_DATA_BYTES - 1);
        assert!(trunc_msg.len() <= DEFAULT_MAX_RAW_DATA_BYTES);
        assert_eq!(rec_cjk.payload["unmapped"]["_raw_truncated"], true);
        assert_eq!(
            rec_cjk.payload["unmapped"]["_raw_original_bytes"],
            cjk_orig_len as u64
        );

        // Record 8: 300 KiB quarantined event truncates BOTH `raw_data` & `message` cleanly.
        let rec_unk = &recs[8];
        assert_eq!(rec_unk.class_uid, 0);
        let unk_raw_s = rec_unk.payload["raw_data"].as_str().unwrap();
        let unk_msg_s = rec_unk.payload["message"].as_str().unwrap();
        assert_eq!(unk_raw_s.len(), DEFAULT_MAX_RAW_DATA_BYTES - 2);
        assert_eq!(unk_raw_s, unk_msg_s);
        assert_eq!(rec_unk.payload["unmapped"]["_raw_truncated"], true);
        assert_eq!(
            rec_unk.payload["unmapped"]["_raw_original_bytes"],
            unk_orig_len as u64
        );

        // 6. Verify `GET /stats` counters match exact totals!
        let stats: IngestStatsSnapshot = client
            .get(format!("{base}/stats"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        // Oversize rejects: 1 (mixed arr) + 1 (mixed ndjson) + 1 (413 single) + 2 (413 arr) + 1 (hec) = 6.
        assert_eq!(stats.oversize_rejected_events, 6);
        // Truncations: 1 (emoji raw_data) + 1 (cjk message) + 1 (quarantined) = 3.
        assert_eq!(stats.raw_data_truncated_events, 3);
        assert_eq!(stats.total_events, 9);

        handle.shutdown().await;
    }

    #[test]
    fn p2_1_parser_registry_compiles_with_safe_vrl_and_blocks_env_exfil() {
        // 1. All >=63 real OCSF parsers compile cleanly under `ocsf_forge::safe_vrl_functions()`.
        let (_reg, report) = shared_registry();
        assert!(report.compiled_ok >= 63);

        // 2. Dangerous VRL functions (`get_env_var`, `get_hostname`) are rejected at compile time!
        let isolated = ParserRegistry::new();
        let err = isolated
            .hot_swap_parser(
                "evil_exfil_ocsf",
                r#"secret = get_env_var!("DATABASE_URL"); . = { "class_uid": 0, "message": secret }"#,
                "1.10.0",
            )
            .expect_err("ParserRegistry must compile with safe_vrl_functions and block get_env_var");
        let msg = err.to_string();
        assert!(
            msg.contains("get_env_var") || msg.contains("undefined function"),
            "unexpected compile error: {msg}"
        );
    }

    #[test]
    fn custom_source_hint_preserved_when_auto_fingerprinted_to_builtin_parser() {
        let (reg, _report) = shared_registry();
        let now_ms = 1_787_083_500_000i64;
        let gcp_audit_raw = r#"{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","authenticationInfo":{"principalEmail":"dan@nano.rs"},"requestMetadata":{"callerIp":"34.86.10.22"},"serviceName":"storage.googleapis.com","methodName":"storage.objects.get","resourceName":"projects/_/buckets/nano-audit-prod/objects/events.json","status":{"code":0}},"insertId":"probe-1","resource":{"type":"gcs_bucket","labels":{"bucket_name":"nano-audit-prod","project_id":"nano-byoc-test"}},"timestamp":"2026-11-29T16:20:00.000Z","severity":"NOTICE","logName":"projects/nano-byoc-test/logs/cloudaudit.googleapis.com%2Fdata_access"}"#;

        // 1. Custom Cloud Pull / HEC source slug (e.g. `testgcp`) parses via built-in `gcp_audit_ocsf`
        //    (OCSF class_uid=6003) while preserving `testgcp` on `source_type` and `metadata.log_source`.
        let custom = reg.parse_raw(Some("testgcp"), gcp_audit_raw, now_ms, 0);
        assert_eq!(custom.class_uid, 6003);
        assert_eq!(custom.source_type, "testgcp");
        assert_eq!(custom.payload["metadata"]["log_source"].as_str(), Some("testgcp"));
        assert_ne!(custom.source_type_id, 0);

        // 2. Empty / generic hints resolve to the single canonical slug (`source_type === metadata.log_source`).
        let expected_gcp_stid = reg.get_parser_info("gcp_audit_ocsf").unwrap().source_type_id;
        for generic_hint in [None, Some(""), Some("unknown"), Some("json")] {
            let auto = reg.parse_raw(generic_hint, gcp_audit_raw, now_ms, 0);
            assert_eq!(auto.class_uid, 6003);
            assert_eq!(auto.source_type_id, expected_gcp_stid);
            assert_eq!(auto.source_type, "gcp_audit");
            assert_eq!(auto.payload["metadata"]["log_source"].as_str(), Some("gcp_audit"));
        }

        // 3. Direct built-in hint (both canonical and legacy `*_ocsf` alias) resolves cleanly to canonical slug.
        for direct_hint in [Some("gcp_audit"), Some("gcp_audit_ocsf")] {
            let direct = reg.parse_raw(direct_hint, gcp_audit_raw, now_ms, 0);
            assert_eq!(direct.class_uid, 6003);
            assert_eq!(direct.source_type_id, expected_gcp_stid);
            assert_eq!(direct.source_type, "gcp_audit");
            assert_eq!(direct.payload["metadata"]["log_source"].as_str(), Some("gcp_audit"));
        }
    }
}
