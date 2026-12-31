// SPDX-License-Identifier: AGPL-3.0-or-later

//! Stage-1 Deterministic Log Profiler, Native VRL 0.38 Format Prober, Pure-Rust Drain
//! Template Miner, and Conditional Key Mutual Information Multi-Event Sub-Splitter.
//! Owned by Worker 2 (`NAN-6004`).

use crate::ir::DiscriminatorNormalize;
use crate::types::{
    ClassCandidate, DetectedFormat, EnvelopeKind, FeedProfile, FieldShapeProfile,
    SubClusterProfile, TextTemplate,
};
use chrono::{DateTime, NaiveDateTime, SecondsFormat};
use regex::Regex;
use serde_json::{Map as JsonMap, Number as JsonNumber, Value as JsonValue};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;
use vrl::compiler::runtime::Runtime;
use vrl::compiler::{compile, Program, TargetValue, TimeZone};
use vrl::value::{KeyString, ObjectMap, Secrets, Value as VrlValue};

type ParsedObject = JsonMap<String, JsonValue>;
type ParsedBatch = (Vec<ParsedObject>, Vec<usize>);
type ParsedCsvBatch = (Vec<String>, Vec<ParsedObject>, Vec<usize>);

const MAX_UNWRAP_DEPTH: usize = 4;
const MAX_FLATTEN_DEPTH: usize = 12;
const ENVELOPE_MATCH_RATIO: f64 = 0.70;
const FORMAT_MATCH_RATIO: f64 = 0.85;
const DISCRIMINATOR_MIN_COVERAGE: f64 = 0.55;
const DISCRIMINATOR_MIN_MI: f64 = 0.15;
const DISCRIMINATOR_MIN_WEIGHTED_MI: f64 = 0.08;
const DISCRIMINATOR_MIN_VARYING_FRAC: f64 = 0.25;
const DISCRIMINATOR_MAX_DISTINCT: usize = 1024;
/// Ceiling on the fields profiled while scoring named columns as discriminators: 16 passes over
/// the largest batch a request may carry (about 250,000 fields in 2 MiB), and thousands of passes
/// over an ordinary one.
const DISCRIMINATOR_MAX_SEMANTIC_CELLS: usize = 4_000_000;
/// Ceiling on the (key pattern, row) pairs read while scoring discriminators by mutual
/// information; one second of work or so. A batch of 500 rows with 300 optional fields and 300
/// candidates stays below it (NAN-6314).
const DISCRIMINATOR_MAX_MI_CELLS: usize = 100_000_000;
const KV_ARRAY_MAX_SAMPLE_ELEMENTS: usize = 32;
const DRAIN_MAX_DEPTH: usize = 4;
const DRAIN_SIM_THRESHOLD: f64 = 0.50;
const DRAIN_MAX_CHILDREN: usize = 100;
const DRAIN_MAX_TOKENS: usize = 256;
const MAX_SAMPLE_VALUES: usize = 5;
const MAX_REPRESENTATIVE_SAMPLES: usize = 5;
const MAX_SAMPLE_VALUE_CHARS: usize = 200;

/// Profile raw unlabeled samples into a structured [`FeedProfile`] with recursive envelope
/// detection, native VRL 0.38 format probes, Drain template mining, conditional key mutual
/// information multi-event sub-splitting, and per-sub-cluster field shape + candidate OCSF 1.9
/// class rankings.
pub fn profile_samples(samples: &[String]) -> FeedProfile {
    if samples.is_empty() {
        return FeedProfile::default();
    }
    // Strip leading UTF-8 BOM (`\u{feff}`) from incoming lines (common in IIS W3C, Exchange,
    // Excel/Windows CSV exports) so `#Software:` / `#Fields:` and header row 0 parse cleanly.
    let cleaned_samples: Vec<String> = samples
        .iter()
        .map(|s| s.strip_prefix('\u{feff}').unwrap_or(s).to_string())
        .collect();
    let samples = cleaned_samples.as_slice();

    let (mut envelope, mut unwrapped_samples) = unwrap_envelopes(samples);
    let (mut format, mut parsed_rows, mut data_indices) =
        detect_and_parse_format(&unwrapped_samples);
    // If optimistic envelope unwrapping (e.g. syslog-prefix stripping when >=70% of lines have
    // inline KV, while 30% have extra prose words) leaves an unstructured body, revert to the raw
    // lines so native `DetectedFormat::Syslog` + `enrich_syslog_inline_kv` can parse the whole batch.
    if envelope != EnvelopeKind::None && matches!(format, DetectedFormat::UnstructuredText) {
        let (raw_fmt, raw_rows, raw_idxs) = detect_and_parse_format(samples);
        if !matches!(raw_fmt, DetectedFormat::UnstructuredText) {
            envelope = EnvelopeKind::None;
            unwrapped_samples = samples.to_vec();
            format = raw_fmt;
            parsed_rows = raw_rows;
            data_indices = raw_idxs;
        }
    }
    if matches!(format, DetectedFormat::Cef | DetectedFormat::Leef) {
        for (obj, &orig_idx) in parsed_rows.iter_mut().zip(data_indices.iter()) {
            if let Some(raw) = samples.get(orig_idx) {
                enrich_cef_leef_prefix_meta_single(raw.trim(), &format, obj);
            }
        }
    }

    let sub_clusters = match format {
        DetectedFormat::UnstructuredText => {
            let templates = mine_drain_templates(&unwrapped_samples);
            let mut profile_hints = extract_vendor_msg_id_hints(&unwrapped_samples);
            if let Some((dyn_prof, dyn_objs, dyn_idxs)) =
                crate::profiles::global_profile_registry()
                    .extract_with_regex_profile(&unwrapped_samples)
            {
                let obj_refs: Vec<&JsonMap<String, JsonValue>> = dyn_objs.iter().collect();
                let fields = profile_cluster_fields(&obj_refs);
                if let Some(pat) = dyn_prof.spec.framing.extract_regex.as_deref() {
                    profile_hints.push(format!("positional_regex:{pat}"));
                }
                profile_hints.push(format!("dynamic_forge_profile:{}", dyn_prof.spec.id));
                let structured = rank_structured_candidates(
                    &DetectedFormat::UnstructuredText,
                    &fields,
                    &unwrapped_samples,
                    &templates,
                );
                let textual = rank_unstructured_candidates(&unwrapped_samples, &templates);
                let candidate_classes = merge_candidate_lists(structured, textual);
                let representative_samples = collect_representative_samples(samples, &dyn_idxs);
                vec![SubClusterProfile {
                    cluster_id: "default".to_string(),
                    discriminator_value: None,
                    sample_count: samples.len(),
                    sample_indices: dyn_idxs,
                    fields,
                    candidate_classes,
                    representative_samples,
                    templates,
                    profile_hints,
                }]
            } else if let Some((pos_regex, pos_objs, pos_idxs)) =
                try_profile_positional_unstructured(&unwrapped_samples).filter(|(pat, objs, _)| {
                    let anon_only = objs
                        .first()
                        .is_some_and(|m| m.keys().all(|k| k.starts_with("col_")));
                    if !anon_only {
                        return true;
                    }
                    if try_profile_app_security_prose(&unwrapped_samples).is_some() {
                        return false;
                    }
                    let is_tabular_or_http = pat.contains(r"\t")
                        || pat.contains(r"\|")
                        || pat.contains("http_method");
                    if !is_tabular_or_http
                        && !crate::prose_inducer::matches_existing_unstructured_domain_grammar(
                            &unwrapped_samples,
                        )
                    {
                        if let Some(ind) =
                            crate::prose_inducer::induce_prose_templates(&unwrapped_samples)
                        {
                            let body_named = crate::prose_inducer::extracted_field_names(&ind)
                                .keys()
                                .filter(|k| {
                                    !matches!(
                                        k.as_str(),
                                        "timestamp" | "hostname" | "appname" | "procid" | "message"
                                    )
                                })
                                .count();
                            if ind.coverage_ratio >= 0.80
                                && ind.total_preposition_bound_slots >= 1
                                && body_named >= 2
                                && ind.templates.iter().any(|t| t.has_high_signal_entity)
                            {
                                return false;
                            }
                        }
                    }
                    true
                })
            {
                let obj_refs: Vec<&JsonMap<String, JsonValue>> = pos_objs.iter().collect();
                let fields = profile_cluster_fields(&obj_refs);
                profile_hints.push(format!("positional_regex:{pos_regex}"));
                let structured = rank_structured_candidates(
                    &DetectedFormat::UnstructuredText,
                    &fields,
                    &unwrapped_samples,
                    &templates,
                );
                let textual = rank_unstructured_candidates(&unwrapped_samples, &templates);
                let candidate_classes = merge_candidate_lists(structured, textual);
                let representative_samples = collect_representative_samples(samples, &pos_idxs);
                vec![SubClusterProfile {
                    cluster_id: "default".to_string(),
                    discriminator_value: None,
                    sample_count: samples.len(),
                    sample_indices: pos_idxs,
                    fields,
                    candidate_classes,
                    representative_samples,
                    templates,
                    profile_hints,
                }]
            } else if let Some((prose_objs, prose_idxs)) =
                try_profile_app_security_prose(&unwrapped_samples)
            {
                let obj_refs: Vec<&JsonMap<String, JsonValue>> = prose_objs.iter().collect();
                let fields = profile_cluster_fields(&obj_refs);
                profile_hints.push("app_security_prose".to_string());
                let structured = rank_structured_candidates(
                    &DetectedFormat::UnstructuredText,
                    &fields,
                    &unwrapped_samples,
                    &templates,
                );
                let textual = rank_unstructured_candidates(&unwrapped_samples, &templates);
                let candidate_classes = merge_candidate_lists(structured, textual);
                let representative_samples = collect_representative_samples(samples, &prose_idxs);
                vec![SubClusterProfile {
                    cluster_id: "default".to_string(),
                    discriminator_value: None,
                    sample_count: samples.len(),
                    sample_indices: prose_idxs,
                    fields,
                    candidate_classes,
                    representative_samples,
                    templates,
                    profile_hints,
                }]
            } else {
                let is_known_domain_grammar =
                    crate::prose_inducer::matches_existing_unstructured_domain_grammar(
                        &unwrapped_samples,
                    );
                let induced_opt = crate::prose_inducer::induce_prose_templates(&unwrapped_samples);
                if let Some(ind) = induced_opt.as_ref().filter(|ind| {
                    !is_known_domain_grammar
                        && ind.coverage_ratio >= 0.60
                        && ind.total_preposition_bound_slots >= 1
                        && ind.templates.iter().any(|t| t.has_high_signal_entity)
                }) {
                    let obj_refs: Vec<&JsonMap<String, JsonValue>> =
                        ind.extracted_rows.iter().collect();
                    let fields = profile_cluster_fields(&obj_refs);
                    for tpl in &ind.templates {
                        profile_hints.push(format!("positional_regex:{}", tpl.regex_pattern));
                    }
                    profile_hints.push("prose_induced".to_string());
                    profile_hints.push("drain_slot_profiled".to_string());
                    let candidate_classes = rank_prose_induced_candidates(
                        ind,
                        &fields,
                        &unwrapped_samples,
                        &templates,
                    );
                    let representative_samples =
                        collect_representative_samples(samples, &ind.matched_indices);
                    vec![SubClusterProfile {
                        cluster_id: "default".to_string(),
                        discriminator_value: None,
                        sample_count: samples.len(),
                        sample_indices: ind.matched_indices.clone(),
                        fields,
                        candidate_classes,
                        representative_samples,
                        templates,
                        profile_hints,
                    }]
                } else {
                    let indices: Vec<usize> = (0..samples.len()).collect();
                    let (mut fields, has_slots) = if let Some(slot_fields) =
                        try_profile_drain_capture_slots(&unwrapped_samples, &templates)
                    {
                        (slot_fields, true)
                    } else {
                        (BTreeMap::new(), false)
                    };
                    // Enrich existing domain-grammar unstructured feeds (e.g. Java stacktraces,
                    // Exim, Vaultwarden) with semantically named header/entity fields (like
                    // `timestamp`) from `prose_inducer` WITHOUT emitting `positional_regex:` so
                    // Stage-2 domain routers remain untouched and Stage-4 dead-time checks align.
                    if let Some(ind) = induced_opt {
                        let obj_refs: Vec<&JsonMap<String, JsonValue>> =
                            ind.extracted_rows.iter().collect();
                        let prose_fields = profile_cluster_fields(&obj_refs);
                        for (k, v) in prose_fields {
                            fields.entry(k).or_insert(v);
                        }
                    }
                    let candidate_classes = if has_slots || !fields.is_empty() {
                        if has_slots {
                            profile_hints.push("drain_slot_profiled".to_string());
                        }
                        let structured = rank_structured_candidates(
                            &DetectedFormat::UnstructuredText,
                            &fields,
                            &unwrapped_samples,
                            &templates,
                        );
                        let textual = rank_unstructured_candidates(&unwrapped_samples, &templates);
                        merge_candidate_lists(structured, textual)
                    } else {
                        rank_unstructured_candidates(&unwrapped_samples, &templates)
                    };
                    let representative_samples = collect_representative_samples(samples, &indices);
                    vec![SubClusterProfile {
                        cluster_id: "default".to_string(),
                        discriminator_value: None,
                        sample_count: samples.len(),
                        sample_indices: indices,
                        fields,
                        candidate_classes,
                        representative_samples,
                        templates,
                        profile_hints,
                    }]
                }
            }
        }
        _ => {
            if matches!(format, DetectedFormat::Syslog) {
                if let Some(ind) =
                    try_fallback_syslog_to_prose_induction(&parsed_rows, &unwrapped_samples)
                {
                    let templates = mine_drain_templates(&unwrapped_samples);
                    let mut profile_hints = extract_vendor_msg_id_hints(&unwrapped_samples);
                    for tpl in &ind.templates {
                        profile_hints.push(format!("positional_regex:{}", tpl.regex_pattern));
                    }
                    profile_hints.push("prose_induced".to_string());
                    let obj_refs: Vec<&JsonMap<String, JsonValue>> =
                        ind.extracted_rows.iter().collect();
                    let fields = profile_cluster_fields(&obj_refs);
                    let candidate_classes = rank_prose_induced_candidates(
                        &ind,
                        &fields,
                        &unwrapped_samples,
                        &templates,
                    );
                    let representative_samples =
                        collect_representative_samples(samples, &ind.matched_indices);
                    return FeedProfile {
                        envelope,
                        format: DetectedFormat::UnstructuredText,
                        total_samples: samples.len(),
                        discriminator_path: None,
                        discriminator_normalize: None,
                        discriminator_mutual_info: 0.0,
                        sub_clusters: vec![SubClusterProfile {
                            cluster_id: "default".to_string(),
                            discriminator_value: None,
                            sample_count: samples.len(),
                            sample_indices: ind.matched_indices,
                            fields,
                            candidate_classes,
                            representative_samples,
                            templates,
                            profile_hints,
                        }],
                        unwrapped_samples,
                        raw_samples: samples.to_vec(),
                    };
                }
            }
            let syslog_has_structured_kv = matches!(format, DetectedFormat::Syslog)
                && !parsed_rows.is_empty()
                && parsed_rows
                    .iter()
                    .filter(|row| {
                        row.keys()
                            .filter(|k| {
                                !matches!(
                                    k.as_str(),
                                    "appname"
                                        | "facility"
                                        | "hostname"
                                        | "message"
                                        | "procid"
                                        | "severity"
                                        | "timestamp"
                                        | "version"
                                        | "relay"
                                )
                            })
                            .count()
                            >= 4
                    })
                    .count()
                    * 2
                    >= parsed_rows.len();
            let allow_split = syslog_has_structured_kv
                || matches!(
                    format,
                    DetectedFormat::Json
                        | DetectedFormat::NativeOcsf
                        | DetectedFormat::JsonOrKv
                        | DetectedFormat::Xml
                        | DetectedFormat::Cef
                        | DetectedFormat::Leef
                        | DetectedFormat::KeyValue
                        | DetectedFormat::SectionKv
                        | DetectedFormat::Csv { .. }
                );
            let (disc_path, disc_norm, disc_mi, groups) =
                if allow_split && parsed_rows.len() >= 2 {
                    discover_discriminator_and_split(&parsed_rows, &data_indices)
                } else {
                    (None, None, 0.0, vec![(None, data_indices.clone())])
                };

            let clusters = build_sub_clusters(
                samples,
                &unwrapped_samples,
                &format,
                &parsed_rows,
                &data_indices,
                disc_path.as_deref(),
                groups,
            );

            return FeedProfile {
                envelope,
                format,
                total_samples: samples.len(),
                discriminator_path: disc_path,
                discriminator_normalize: disc_norm,
                discriminator_mutual_info: disc_mi,
                sub_clusters: clusters,
                unwrapped_samples,
                raw_samples: samples.to_vec(),
            };
        }
    };

    FeedProfile {
        envelope,
        format,
        total_samples: samples.len(),
        discriminator_path: None,
        discriminator_normalize: None,
        discriminator_mutual_info: 0.0,
        sub_clusters,
        unwrapped_samples,
        raw_samples: samples.to_vec(),
    }
}

// ============================================================================
// 1. Recursive Outer Transport Envelope Unwrapping
// ============================================================================

/// Detect and recursively unwrap outer transport envelopes (`SingleMessageJson`,
/// `AwsEventBridge`, `AzureEventHub`, `SplunkHec`, `SyslogPrefix`) across a batch.
pub fn unwrap_envelopes(samples: &[String]) -> (EnvelopeKind, Vec<String>) {
    let mut current: Vec<String> = samples.to_vec();
    let mut primary_envelope = EnvelopeKind::None;

    for _depth in 0..MAX_UNWRAP_DEPTH {
        let non_empty_count = current.iter().filter(|s| !s.trim().is_empty()).count();
        if non_empty_count == 0 {
            break;
        }

        let mut votes: BTreeMap<u8, usize> = BTreeMap::new();
        let mut candidates: Vec<Option<(EnvelopeKind, String)>> = Vec::with_capacity(current.len());

        for line in &current {
            if line.trim().is_empty() {
                candidates.push(None);
                continue;
            }
            let detected = try_unwrap_single(line);
            if let Some((kind, _)) = &detected {
                *votes.entry(envelope_discriminant(*kind)).or_default() += 1;
            }
            candidates.push(detected);
        }

        let Some((best_code, best_count)) = votes
            .into_iter()
            .max_by(|(k1, c1), (k2, c2)| c1.cmp(c2).then_with(|| k2.cmp(k1)))
        else {
            break;
        };

        if (best_count as f64) / (non_empty_count as f64) < ENVELOPE_MATCH_RATIO {
            break;
        }

        let winning_kind = envelope_from_discriminant(best_code);
        if primary_envelope == EnvelopeKind::None {
            primary_envelope = winning_kind;
        }

        let mut changed = false;
        for (slot, cand) in current.iter_mut().zip(candidates) {
            if let Some((kind, inner)) = cand {
                if kind == winning_kind && inner != *slot {
                    *slot = inner;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    (primary_envelope, current)
}

fn envelope_discriminant(kind: EnvelopeKind) -> u8 {
    match kind {
        EnvelopeKind::None => 0,
        EnvelopeKind::SingleMessageJson => 1,
        EnvelopeKind::AwsEventBridge => 2,
        EnvelopeKind::AzureEventHub => 3,
        EnvelopeKind::SplunkHec => 4,
        EnvelopeKind::SyslogPrefix => 5,
    }
}

fn envelope_from_discriminant(code: u8) -> EnvelopeKind {
    match code {
        1 => EnvelopeKind::SingleMessageJson,
        2 => EnvelopeKind::AwsEventBridge,
        3 => EnvelopeKind::AzureEventHub,
        4 => EnvelopeKind::SplunkHec,
        5 => EnvelopeKind::SyslogPrefix,
        _ => EnvelopeKind::None,
    }
}

fn try_unwrap_single(line: &str) -> Option<(EnvelopeKind, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    if trimmed.starts_with('{') {
        if let Ok(JsonValue::Object(obj)) = serde_json::from_str::<JsonValue>(trimmed) {
            if let Some(inner) = unwrap_json_envelope(&obj) {
                return Some(inner);
            }
        }
        return None;
    }

    // Peel double-wrapped syslog collector prefix (`2022-01-01 00:00:00 host :<11>Nov 14 ...`)
    static RE_DOUBLE_SYSLOG: OnceLock<Regex> = OnceLock::new();
    let re_dw = RE_DOUBLE_SYSLOG.get_or_init(|| {
        Regex::new(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+\S+\s*:\s*(?P<inner><\d{1,3}>.*)$")
            .expect("valid double syslog prefix regex")
    });
    if let Some(caps) = re_dw.captures(trimmed) {
        if let Some(inner) = caps.name("inner").map(|m| m.as_str().trim()) {
            if let Some(body) = strip_syslog_prefix_if_structured_inner(inner) {
                return Some((EnvelopeKind::SyslogPrefix, body));
            }
            return Some((EnvelopeKind::SyslogPrefix, inner.to_string()));
        }
    }

    if has_syslog_pri_prefix(trimmed) {
        if let Some(body) = strip_syslog_prefix_if_structured_inner(trimmed) {
            return Some((EnvelopeKind::SyslogPrefix, body));
        }
    }

    if let Some(cri_body) = strip_k8s_cri_prefix(trimmed) {
        if !cri_body.is_empty() {
            return Some((EnvelopeKind::SyslogPrefix, cri_body.to_string()));
        }
    }

    // Trailing inline JSON object after arbitrary non-<PRI> app prefix (`[ts] host: {...}`,
    // `ts [info][Auth]: msg {...}`, Fastly `ts ip  {...}`). Mirrors `vrl_compiler.rs` 1:1.
    if let Some(inline_json) = extract_trailing_inline_json(trimmed) {
        return Some((EnvelopeKind::SyslogPrefix, inline_json));
    }

    None
}

fn strip_k8s_cri_prefix(line: &str) -> Option<&str> {
    static RE_CRI: OnceLock<Regex> = OnceLock::new();
    let re = RE_CRI.get_or_init(|| {
        Regex::new(r"^\d{4}-\d{2}-\d{2}T\S+\s+(?:stdout|stderr)\s+[FP]\s+(?P<body>.+)$")
            .expect("valid k8s cri regex")
    });
    re.captures(line)
        .and_then(|c| c.name("body"))
        .map(|m| m.as_str().trim())
}

fn unwrap_json_envelope(obj: &JsonMap<String, JsonValue>) -> Option<(EnvelopeKind, String)> {
    // 1. SingleMessageJson: {"message": "<inner>"}
    if obj.len() == 1 {
        if let Some(JsonValue::String(msg)) = obj.get("message") {
            let inner = msg.trim();
            if !inner.is_empty() {
                let cleaned = strip_k8s_cri_prefix(inner).unwrap_or(inner);
                return Some((EnvelopeKind::SingleMessageJson, cleaned.to_string()));
            }
        }
    }

    // 2. AwsEventBridge: {"detail": {...}|"<str>", "detail-type"|"source"|"region": ...}
    if let Some(detail) = obj.get("detail") {
        let has_eb_meta = obj.contains_key("detail-type")
            || obj.contains_key("source")
            || obj.contains_key("region");
        if has_eb_meta {
            if let Some(inner) = json_value_to_unwrapped_string(detail) {
                return Some((EnvelopeKind::AwsEventBridge, inner));
            }
        }
    }

    // 3. AzureEventHub: {"records": [{...}]}
    if obj.len() <= 3 && !obj.contains_key("event_id") && !obj.contains_key("eventName") {
        if let Some(JsonValue::Array(records)) = obj.get("records") {
            if let Some(first) = records.first() {
                if first.is_object() {
                    if let Ok(serialized) = serde_json::to_string(first) {
                        return Some((EnvelopeKind::AzureEventHub, serialized));
                    }
                }
            }
        }
    }

    // 4a. Logstash / ECS shipper wrapper carrying raw inner event in `event.original`
    //     (e.g. `{"@version":"1","host":{...},"event":{"original":"<38>Nov 28 ..."}}`).
    //     Must run BEFORE SplunkHec so `host` + `event` doesn't unwrap to `{"original":...}`.
    if obj.contains_key("@version") || obj.contains_key("tags") || obj.contains_key("ecs") {
        if let Some(JsonValue::Object(ev_obj)) = obj.get("event") {
            if let Some(JsonValue::String(orig)) = ev_obj.get("original") {
                let inner = orig.trim();
                if !inner.is_empty() {
                    return Some((EnvelopeKind::SingleMessageJson, inner.to_string()));
                }
            }
        }
    }

    // 4. SplunkHec: {"event": ..., "sourcetype"|"host"|"index"|"time": ...}
    // Exclude Elastic Common Schema (ECS) documents where `event` is a sub-object alongside
    // `@timestamp`, `ecs`, `destination`, `network`, or `agent`.
    let is_ecs_doc = obj.contains_key("@timestamp")
        || obj.contains_key("ecs")
        || obj.contains_key("destination")
        || obj.contains_key("network")
        || obj.contains_key("agent");
    if obj.len() <= 8 && !is_ecs_doc {
        if let Some(event_val) = obj.get("event") {
            let has_hec_meta = obj.contains_key("sourcetype")
                || obj.contains_key("host")
                || obj.contains_key("index")
                || obj.contains_key("time");
            if has_hec_meta {
                if let Some(inner) = json_value_to_unwrapped_string(event_val) {
                    return Some((EnvelopeKind::SplunkHec, inner));
                }
            }
        }
    }

    // 4b. AWS CloudWatch Logs Subscription (`{"messageType":"DATA_MESSAGE","logEvents":[{"message": "..."}]}`)
    if let Some(JsonValue::Array(log_events)) = obj.get("logEvents") {
        if let Some(JsonValue::Object(first_ev)) = log_events.first() {
            if let Some(JsonValue::String(msg)) = first_ev.get("message") {
                let inner = msg.trim();
                if !inner.is_empty() {
                    return Some((EnvelopeKind::SingleMessageJson, inner.to_string()));
                }
            }
        }
    }

    // 4d. Cribl / Vector / Splunk `_raw` string payload wrapper
    if let Some(JsonValue::String(raw_s)) = obj.get("_raw") {
        let inner = raw_s.trim();
        if !inner.is_empty() {
            return Some((EnvelopeKind::SingleMessageJson, inner.to_string()));
        }
    }

    // 4d2. Vector / Fluent / Docker / Sentinel Syslog JSON wrapper carrying raw syslog/KV/HTTP/CEF
    //      string in `message`, `Message`, or `log` alongside shipper metadata.
    if obj.len() <= 10
        && (obj.contains_key("vector_host")
            || obj.contains_key("source_type")
            || obj.contains_key("cribl_pipe")
            || (obj.contains_key("facility") && obj.contains_key("severity")))
    {
        if let Some(JsonValue::String(msg)) = obj.get("message") {
            let trimmed = msg.trim();
            let candidate = strip_k8s_cri_prefix(trimmed).unwrap_or(trimmed);
            let looks_raw_structured = !candidate.starts_with('{')
                && (candidate.starts_with('<')
                    || candidate.starts_with("CEF:")
                    || candidate.starts_with("LEEF:")
                    || (candidate.contains('=')
                        && candidate.bytes().next().is_some_and(|b| b.is_ascii_digit())));
            if looks_raw_structured {
                return Some((EnvelopeKind::SingleMessageJson, candidate.to_string()));
            }
        }
    }
    // 4d3. Docker JSON-file logging driver (`{"log":"<raw line>\n","stream":"stdout","time":"..."}`)
    if obj.len() <= 4 && obj.contains_key("stream") && obj.contains_key("time") {
        if let Some(JsonValue::String(log_s)) = obj.get("log") {
            let inner = log_s.trim();
            if !inner.is_empty() {
                let cleaned = strip_k8s_cri_prefix(inner).unwrap_or(inner);
                return Some((EnvelopeKind::SingleMessageJson, cleaned.to_string()));
            }
        }
    }
    // 4d4. Azure Sentinel / Log Analytics raw Syslog wrapper (`{"Message":"<raw>","SourceSystem":...,"Type":...}`)
    if obj.len() <= 8 && (obj.contains_key("SourceSystem") || obj.contains_key("Type")) {
        if let Some(JsonValue::String(msg_s)) = obj.get("Message") {
            let trimmed = msg_s.trim();
            let looks_raw_structured = !trimmed.is_empty()
                && !trimmed.starts_with('{')
                && (trimmed.starts_with('<')
                    || trimmed.starts_with("CEF:")
                    || trimmed.starts_with("LEEF:")
                    || trimmed.matches('=').count() >= 3);
            if looks_raw_structured {
                return Some((EnvelopeKind::SingleMessageJson, trimmed.to_string()));
            }
        }
    }

    // 4e. AWS SNS Notification wrapper (`{"Type":"Notification","Message":"{...}"}`),
    //     recursively unwrapping inner EventBridge `detail` when present.
    if obj
        .get("Type")
        .and_then(JsonValue::as_str)
        .is_some_and(|t| t.eq_ignore_ascii_case("Notification"))
        || obj.contains_key("TopicArn")
    {
        if let Some(JsonValue::String(msg)) = obj.get("Message") {
            let trimmed = msg.trim();
            if trimmed.starts_with('{') {
                if let Ok(JsonValue::Object(inner_map)) = serde_json::from_str::<JsonValue>(trimmed)
                {
                    if let Some(detail) = inner_map.get("detail") {
                        if inner_map.contains_key("detail-type") || inner_map.contains_key("source")
                        {
                            if let Some(inner_d) = json_value_to_unwrapped_string(detail) {
                                return Some((EnvelopeKind::SingleMessageJson, inner_d));
                            }
                        }
                    }
                    if !inner_map.is_empty() {
                        return Some((EnvelopeKind::SingleMessageJson, trimmed.to_string()));
                    }
                }
            }
        }
    }

    // 5. Multi-key JSON envelope carrying a double-encoded JSON string or K8s CRI-prefixed JSON
    //    payload under `payload` / `message` / `log` / `body` (e.g. Filebeat ECS / custom collector).
    //    Preserves outer `host`, `kubernetes`, and `collector` metadata under `_envelope` without
    //    clobbering inner payload fields (such as inner HTTP `host`).
    for key in ["payload", "message", "log", "body"] {
        if let Some(JsonValue::String(raw)) = obj.get(key) {
            let trimmed = raw.trim();
            let candidate = strip_k8s_cri_prefix(trimmed).unwrap_or(trimmed);
            if candidate.starts_with('{') {
                if let Ok(JsonValue::Object(mut inner_map)) =
                    serde_json::from_str::<JsonValue>(candidate)
                {
                    if !inner_map.is_empty() {
                        let mut env_meta = JsonMap::new();
                        for meta_key in ["host", "kubernetes", "collector"] {
                            if let Some(v) = obj.get(meta_key) {
                                env_meta.insert(meta_key.to_string(), v.clone());
                            }
                        }
                        if !env_meta.is_empty() && !inner_map.contains_key("_envelope") {
                            inner_map
                                .insert("_envelope".to_string(), JsonValue::Object(env_meta));
                        }
                        if let Ok(serialized) = serde_json::to_string(&JsonValue::Object(inner_map))
                        {
                            return Some((EnvelopeKind::SingleMessageJson, serialized));
                        }
                    }
                }
            }
        }
    }

    // 5b. Azure Diagnostic / Cloud nested JSON-encoded string under `properties.log` / `properties.message`
    //     (e.g. AKS `kube-audit` wrapping `audit.k8s.io/v1` Event as a JSON string inside `properties.log`).
    if let Some(JsonValue::Object(props)) = obj.get("properties") {
        for sub_key in ["log", "message"] {
            if let Some(JsonValue::String(raw)) = props.get(sub_key) {
                let trimmed = raw.trim();
                if trimmed.starts_with('{') {
                    if let Ok(JsonValue::Object(mut inner_map)) =
                        serde_json::from_str::<JsonValue>(trimmed)
                    {
                        if !inner_map.is_empty() {
                            let mut env_meta = JsonMap::new();
                            for meta_key in ["host", "kubernetes", "collector"] {
                                if let Some(v) = obj.get(meta_key) {
                                    env_meta.insert(meta_key.to_string(), v.clone());
                                }
                            }
                            if !env_meta.is_empty() && !inner_map.contains_key("_envelope") {
                                inner_map
                                    .insert("_envelope".to_string(), JsonValue::Object(env_meta));
                            }
                            if let Ok(serialized) =
                                serde_json::to_string(&JsonValue::Object(inner_map))
                            {
                                return Some((EnvelopeKind::SingleMessageJson, serialized));
                            }
                        }
                    }
                }
            }
        }
    }

    None
}

fn json_value_to_unwrapped_string(val: &JsonValue) -> Option<String> {
    match val {
        JsonValue::Object(m) if !m.is_empty() => serde_json::to_string(val).ok(),
        JsonValue::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        _ => None,
    }
}

fn has_syslog_pri_prefix(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^<\d{1,3}>").expect("valid pri regex"));
    re.is_match(s)
}

fn has_bsd_syslog_prefix(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r"^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+",
        )
        .expect("valid bsd syslog regex")
    });
    re.is_match(s)
}

fn strip_syslog_prefix_if_structured_inner(line: &str) -> Option<String> {
    // Check CEF/LEEF before VRL `parse_syslog`, because `syslog_loose` treats `CEF:`/`LEEF:`
    // right after the hostname as an RFC3164 `appname:` tag and strips it from `.message`.
    if let Some(cef_pos) = find_cef_start(line) {
        if cef_pos > 0 && line.as_bytes()[cef_pos - 1].is_ascii_whitespace() {
            return Some(line[cef_pos..].trim().to_string());
        }
    }
    if let Some(leef_pos) = find_leef_start(line) {
        if leef_pos > 0 && line.as_bytes()[leef_pos - 1].is_ascii_whitespace() {
            return Some(line[leef_pos..].trim().to_string());
        }
    }

    // Bare `<PRI>` directly followed by structured key=value (e.g. FortiGate `<189>date=2024-10-30 time=...`)
    // must be checked before `parse_syslog`, because `syslog_loose` can consume `date=...` as hostname.
    // Never trigger when `after_pri` begins with a BSD syslog timestamp (`Nov 26 23:35:42 ...`).
    if let Some(after_pri) = line.strip_prefix('<').and_then(|rest| {
        let close = rest.find('>')?;
        if (1..=3).contains(&close) && rest[..close].bytes().all(|b| b.is_ascii_digit()) {
            Some(rest[close + 1..].trim_start())
        } else {
            None
        }
    }) {
        if !has_bsd_syslog_prefix(after_pri) && probe_valid_kv_strict(after_pri).is_some() {
            return Some(after_pri.to_string());
        }
    }

    if let Some(inline_json) = extract_trailing_inline_json(line) {
        return Some(inline_json);
    }

    let body = extract_syslog_body(line)?;
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Inner JSON object
    if trimmed.starts_with('{') {
        if let Ok(JsonValue::Object(m)) = serde_json::from_str::<JsonValue>(trimmed) {
            if !m.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }

    // Inner XML document (e.g. RFC3164/RFC5424 syslog wrapping `<Event>`, `<?xml ...?><EPOEvent>`, `<DGEvent>`)
    let probes = vrl_probes();
    if trimmed.starts_with('<')
        && trimmed.ends_with('>')
        && trimmed.contains("</")
        && run_vrl_probe_object(probes.xml(), trimmed).is_some()
    {
        return Some(trimmed.to_string());
    }

    // Inner CEF or LEEF (e.g. after RFC5424 structured data)
    if let Some(cef_pos) = find_cef_start(trimmed) {
        return Some(trimmed[cef_pos..].to_string());
    }
    if let Some(leef_pos) = find_leef_start(trimmed) {
        return Some(trimmed[leef_pos..].to_string());
    }

    // Inner Apache / Nginx
    if run_vrl_probe_object(probes.apache_combined(), trimmed).is_some()
        || run_vrl_probe_object(probes.apache_common(), trimmed).is_some()
        || probe_apache_error_line(trimmed).is_some()
        || run_vrl_probe_object(probes.nginx_combined(), trimmed).is_some()
    {
        return Some(trimmed.to_string());
    }

    // Inner structured key=value (>= 3 valid identifier k=v pairs)
    if probe_valid_kv(trimmed).is_some() {
        return Some(trimmed.to_string());
    }

    // Inner structured positional CSV (e.g. PAN-OS syslog-wrapped CSV with >= 6 columns)
    if trimmed.bytes().filter(|&b| b == b',').count() >= 5 {
        if let Some(cols) = parse_csv_row(probes.csv(), trimmed) {
            if (6..=128).contains(&cols.len()) && count_csv_data_like_cells(&cols) >= 2 {
                return Some(trimmed.to_string());
            }
        }
    }

    // Trailing inline JSON object after arbitrary app prefix (`[ts] host: {...}`, `ts [info]: msg {...}`)
    if let Some(inline_json) = extract_trailing_inline_json(line) {
        return Some(inline_json);
    }

    None
}

/// Extract trailing inline JSON object from prefix+JSON app logs (e.g. Magento/Jellyseerr/Overseerr:
/// `[2022-02-11 13:41:28] host: {"type":"ADMIN_LOGIN_FAILED",...}` or
/// `2022-06-20T09:52:34.281Z [info][Auth]: Failed login ... {"account":{"ip":...}}`).
fn extract_trailing_inline_json(line: &str) -> Option<String> {
    let mut trimmed = line.trim();
    if let Some(stem) = trimmed.strip_suffix(" []") {
        trimmed = stem.trim_end();
    }
    if trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return None;
    }
    for (idx, _) in trimmed.match_indices('{') {
        if idx == 0 {
            continue;
        }
        let prev = trimmed.as_bytes()[idx - 1];
        if !prev.is_ascii_whitespace() && prev != b':' {
            continue;
        }
        let tail = &trimmed[idx..];
        if let Ok(JsonValue::Object(m)) = serde_json::from_str::<JsonValue>(tail) {
            if m.len() >= 2 {
                return Some(tail.to_string());
            }
        }
    }
    None
}

/// Universal linear-time extractor for unstructured application auth / HTTP / TLS security prose
/// (e.g. Calibre-Web, Dropbear, FreeSWITCH, HestiaCP, Home Assistant, Immich, ISPConfig, Jellyfin,
/// LiteSpeed, Proxmox Backup, Go/Gin HTTP access logs). Mirrors `vrl_compiler.rs` 1:1.
fn parse_app_security_prose_line(line: &str) -> Option<JsonMap<String, JsonValue>> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('{') {
        return None;
    }
    // 1. Go / Gin / Gotify pipe-delimited HTTP access log:
    //    `[GIN] 2022/02/07 - 10:49:33 | 401 | 505.317µs | 10.1.2.3 | POST "/client"`
    static RE_GIN_HTTP: OnceLock<Regex> = OnceLock::new();
    let re_gin = RE_GIN_HTTP.get_or_init(|| {
        Regex::new(r#"^(?:\[GIN\]\s+)?(?P<timestamp>\d{4}[-/]\d{2}[-/]\d{2}(?:[T ]|\s+-\s+)\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s*\|\s*(?P<http_status>\d{3})\s*\|\s*[^|]+\|\s*(?P<src_ip>[0-9a-fA-F.:]+)\s*\|\s*(?P<http_method>GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT)\s+"?(?P<url>[^"\s]+)"?"#)
            .expect("valid gin http regex")
    });
    if let Some(c) = re_gin.captures(trimmed) {
        let mut obj = JsonMap::new();
        for k in ["timestamp", "http_status", "src_ip", "http_method", "url"] {
            if let Some(m) = c.name(k) {
                obj.insert(k.to_string(), JsonValue::String(m.as_str().to_string()));
            }
        }
        obj.insert("message".to_string(), JsonValue::String(trimmed.to_string()));
        return Some(obj);
    }

    // 1b. Python Uvicorn / FastAPI HTTP access line (`INFO: 192.0.2.1:0 - "POST /api/... HTTP/1.1" 400`)
    static RE_UVICORN_HTTP: OnceLock<Regex> = OnceLock::new();
    let re_uv = RE_UVICORN_HTTP.get_or_init(|| {
        Regex::new(r#"(?i)(?:INFO|WARN|WARNING|ERROR):\s+(?P<src_ip>[0-9a-fA-F.:]+)(?::(?P<src_port>\d+))?\s+-\s+"(?P<http_method>GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT)\s+(?P<url>\S+)\s+HTTP/[\d.]+"\s+(?P<http_status>\d{3})"#)
            .expect("valid uvicorn http regex")
    });
    if let Some(c) = re_uv.captures(trimmed) {
        let mut obj = JsonMap::new();
        for k in ["src_ip", "src_port", "http_method", "url", "http_status"] {
            if let Some(m) = c.name(k) {
                obj.insert(k.to_string(), JsonValue::String(m.as_str().to_string()));
            }
        }
        obj.insert("message".to_string(), JsonValue::String(trimmed.to_string()));
        return Some(obj);
    }

    // 2. Headerless Juniper SRX `RT_FLOW_SESSION_*:` flow prose (`10.x/port->10.y/port`)
    if trimmed.starts_with("RT_FLOW_SESSION_") {
        static RE_SRX_HL: OnceLock<Regex> = OnceLock::new();
        let re_srx = RE_SRX_HL.get_or_init(|| {
            Regex::new(r"^(?P<event_type>RT_FLOW_SESSION_[A-Z_]+):\s+.*?(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})/(?P<src_port>\d+)->(?P<dst_ip>\d{1,3}(?:\.\d{1,3}){3})/(?P<dst_port>\d+)(?:\s+(?P<app_name>\S+))?")
                .expect("valid srx headerless regex")
        });
        if let Some(c) = re_srx.captures(trimmed) {
            let mut obj = JsonMap::new();
            for k in ["event_type", "src_ip", "src_port", "dst_ip", "dst_port", "app_name"] {
                if let Some(m) = c.name(k) {
                    obj.insert(k.to_string(), JsonValue::String(m.as_str().to_string()));
                }
            }
            obj.insert("message".to_string(), JsonValue::String(trimmed.to_string()));
            return Some(obj);
        }
    }

    // 2b. Snort / Suricata fast.log (`07/11/2022-06:09:52.602489 [**] [1:2034125:4] ET EXPLOIT ... {TCP} src:p -> dst:p`)
    if trimmed.contains("[**]") {
        static RE_SNORT_FAST: OnceLock<Regex> = OnceLock::new();
        let re_sn = RE_SNORT_FAST.get_or_init(|| {
            Regex::new(r"^(?P<timestamp>\d{2}/\d{2}/\d{4}-\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+\[\*\*\]\s+\[(?P<signature_id>[^\]]+)\]\s+(?P<signature>.+?)\s+\[\*\*\](?:.*?\{(?P<proto>[A-Za-z0-9_-]+)\}\s+(?P<src_ip>[0-9a-fA-F.:]+?)(?::(?P<src_port>\d+))?\s*->\s*(?P<dst_ip>[0-9a-fA-F.:]+?)(?::(?P<dst_port>\d+))?)?")
                .expect("valid snort fastlog regex")
        });
        if let Some(c) = re_sn.captures(trimmed) {
            let mut obj = JsonMap::new();
            for k in ["timestamp", "signature_id", "signature", "proto", "src_ip", "src_port", "dst_ip", "dst_port"] {
                if let Some(m) = c.name(k) {
                    obj.insert(k.to_string(), JsonValue::String(m.as_str().to_string()));
                }
            }
            obj.insert("message".to_string(), JsonValue::String(trimmed.to_string()));
            return Some(obj);
        }
    }

    // 2c. tcpdump (`11:29:42.550554 IP 172.1.2.3.22 > 1.2.3.4.43436: ...`)
    static RE_TCPDUMP: OnceLock<Regex> = OnceLock::new();
    let re_td = RE_TCPDUMP.get_or_init(|| {
        Regex::new(r"^(?P<timestamp>\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(?P<proto>IP6?|ARP)\s+(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})\.(?P<src_port>\d+)\s*>\s*(?P<dst_ip>\d{1,3}(?:\.\d{1,3}){3})\.(?P<dst_port>\d+):")
            .expect("valid tcpdump regex")
    });
    if let Some(c) = re_td.captures(trimmed) {
        let mut obj = JsonMap::new();
        for k in ["timestamp", "proto", "src_ip", "src_port", "dst_ip", "dst_port"] {
            if let Some(m) = c.name(k) {
                obj.insert(k.to_string(), JsonValue::String(m.as_str().to_string()));
            }
        }
        obj.insert("message".to_string(), JsonValue::String(trimmed.to_string()));
        return Some(obj);
    }

    // 2d. Universal vsftpd / FTP daemon log (`Sat Nov 28 14:22:01 2026 [pid 18421] [alice] OK LOGIN: Client "198.51.100.44"`)
    if trimmed.contains("[pid ") && trimmed.contains(": Client \"") {
        static RE_VSFTPD: OnceLock<Regex> = OnceLock::new();
        let re_ftp = RE_VSFTPD.get_or_init(|| {
            Regex::new(r#"^(?P<timestamp>(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+\[pid\s+(?P<pid>\d+)\]\s+(?:\[(?P<user>[^\]]+)\]\s+)?(?P<event_type>(?:OK|FAIL)\s+[A-Z]+|CONNECT):\s+Client\s+"(?P<src_ip>[0-9a-fA-F.:]+)"(?:,\s*"(?P<file_path>[^"]+)")?"#)
                .expect("valid vsftpd regex")
        });
        if let Some(c) = re_ftp.captures(trimmed) {
            let mut obj = JsonMap::new();
            for k in ["timestamp", "pid", "user", "event_type", "src_ip", "file_path"] {
                if let Some(m) = c.name(k) {
                    let v = m.as_str().trim();
                    if !v.is_empty() {
                        obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                    }
                }
            }
            let ev_u = c
                .name("event_type")
                .map(|m| m.as_str().to_ascii_uppercase())
                .unwrap_or_default();
            obj.insert(
                "auth_status".to_string(),
                JsonValue::String(if ev_u.starts_with("FAIL") { "failure" } else { "success" }.to_string()),
            );
            obj.insert("auth_protocol".to_string(), JsonValue::String("FTP".to_string()));
            obj.insert("message".to_string(), JsonValue::String(trimmed.to_string()));
            return Some(obj);
        }
    }

    // 3. Universal Application Auth / Access / TLS Security Prose:
    //    Requires both a security/auth cue AND an extractable IPv4/IPv6 address (or quoted user).
    let lower = trimmed.to_ascii_lowercase();
    let is_auth_fail = lower.contains("login failed")
        || lower.contains("login failure")
        || lower.contains("failed login")
        || lower.contains("failed ssh login")
        || lower.contains("failed to login")
        || lower.contains("failed to auth")
        || lower.contains("failed to validate user")
        || lower.contains("failed password")
        || lower.contains("bad password")
        || lower.contains("bad pam password")
        || lower.contains("wrong password")
        || lower.contains("incorrect password")
        || lower.contains("incorrect username")
        || lower.contains("bad credentials")
        || lower.contains("password authentication failed")
        || lower.contains("invalid user")
        || lower.contains("invalid auth")
        || lower.contains("invalid cred")
        || lower.contains("invalid handshake initiation")
        || lower.contains("authentication fail")
        || lower.contains("authentication error")
        || lower.contains("authentication attempt")
        || lower.contains("auth failure")
        || lower.contains("auth-failure")
        || lower.contains("auth-unauthorized")
        || lower.contains("auth-invalid")
        || lower.contains("mfa failure")
        || lower.contains("can't find user")
        || lower.contains("unknown user")
        || lower.contains("no such user found")
        || lower.contains("access denied")
        || lower.contains("unauthorized")
        || lower.contains("forbidden")
        || lower.contains("ssl handshake failure")
        || lower.contains("blocked in csf")
        || lower.contains("rate-limited")
        || lower.contains("to denylist")
        || lower.contains("banning ")
        || lower.contains("failed sign-in")
        || lower.contains("client login failed")
        || lower.contains("does not exist")
        || lower.contains("logon failed")
        || lower.contains("mislukte login")
        || lower.contains("echec de la tentative de connexion")
        || lower.contains("unable to negotiate with")
        || lower.contains("banner exchange: connection from")
        || lower.contains("disconnected from authenticating user")
        || lower.contains("nt_status_")
        || lower.contains("fail login: client")
        || lower.contains("530 permission denied")
        || lower.contains("attempted to login");
    let is_auth_ok = !is_auth_fail
        && (lower.contains("has succeeded")
            || lower.contains("logged in")
            || lower.contains("login succeeded")
            || lower.contains("auth-success")
            || lower.contains("authenticated")
            || lower.contains("accepted password")
            || lower.contains("accepted publickey")
            || lower.contains("close session: user"));
    if !is_auth_fail && !is_auth_ok {
        return None;
    }

    static RE_PROSE_IP: OnceLock<Regex> = OnceLock::new();
    let re_ip = RE_PROSE_IP.get_or_init(|| {
        Regex::new(r"(?:::ffff:)?(?P<src_ip>(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?:(?::|\s+port\s+)(?P<src_port>\d{1,5}))?")
            .expect("valid prose ip regex")
    });
    let ip_caps = re_ip.captures(trimmed);

    static RE_PROSE_USER: OnceLock<Regex> = OnceLock::new();
    let re_user = RE_PROSE_USER.get_or_init(|| {
        Regex::new(r#"(?i)(?:invalid\s+user\s+|for\s+(?:invalid\s+user\s+|username\s+|user\s+)?|user(?:name)?\s*[=:\s\[]+|role\s+|login:\s+)['"]?(?P<user>[A-Za-z0-9_.@\\-]{2,64})['"\]]?"#)
            .expect("valid prose user regex")
    });
    static RE_PROSE_PGB_USER: OnceLock<Regex> = OnceLock::new();
    let re_pgb_user = RE_PROSE_PGB_USER.get_or_init(|| {
        Regex::new(r"/(?P<user>[A-Za-z_][A-Za-z0-9_.-]{1,63})@\d{1,3}\.")
            .expect("valid pgbouncer user regex")
    });
    let user_val = re_user
        .captures(trimmed)
        .or_else(|| re_pgb_user.captures(trimmed))
        .and_then(|c| {
            let u = c.name("user")?.as_str().trim_matches(|ch: char| matches!(ch, '\'' | '"' | '[' | ']' | '(' | ')' | ',' | ';' | ':'));
            if u.is_empty()
                || matches!(
                    u.to_ascii_lowercase().as_str(),
                    "user" | "username" | "from" | "ip" | "the" | "with" | "failed" | "invalid" | "password" | "login" | "auth"
                )
                || u.parse::<std::net::IpAddr>().is_ok()
            {
                None
            } else {
                Some(u.to_string())
            }
        });

    if ip_caps.is_none() && user_val.is_none() {
        return None;
    }

    let mut obj = JsonMap::new();
    static RE_PROSE_TS: OnceLock<Regex> = OnceLock::new();
    let re_ts = RE_PROSE_TS.get_or_init(|| {
        Regex::new(r"(?P<ts>\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:\s*[+-]\d{2}:?\d{2}|Z)?|\d{2}/\d{2}/\d{4},?\s+\d{1,2}:\d{2}:\d{2}(?:\s+[APap][Mm])?|\d{2}/(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)/\d{4}:\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:\s+[+-]\d{4})?|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")
            .expect("valid prose ts regex")
    });
    if let Some(tc) = re_ts.captures(trimmed) {
        if let Some(tm) = tc.name("ts") {
            obj.insert("timestamp".to_string(), JsonValue::String(tm.as_str().to_string()));
        }
    }
    static RE_PROSE_LVL: OnceLock<Regex> = OnceLock::new();
    let re_lvl = RE_PROSE_LVL.get_or_init(|| {
        Regex::new(r"(?i)\b(?P<lvl>CRIT|CRITICAL|ERR|ERROR|WARN|WARNING|INFO|INF|NOTICE|FATAL|AUDIT)\b")
            .expect("valid prose lvl regex")
    });
    if let Some(lc) = re_lvl.captures(trimmed) {
        if let Some(lm) = lc.name("lvl") {
            obj.insert("log_level".to_string(), JsonValue::String(lm.as_str().to_string()));
        }
    }
    obj.insert(
        "auth_status".to_string(),
        JsonValue::String(if is_auth_ok { "success" } else { "failure" }.to_string()),
    );
    if let Some(ic) = ip_caps {
        if let Some(ipm) = ic.name("src_ip") {
            obj.insert("src_ip".to_string(), JsonValue::String(ipm.as_str().to_string()));
        }
        if let Some(pm) = ic.name("src_port") {
            obj.insert("src_port".to_string(), JsonValue::String(pm.as_str().to_string()));
        }
    }
    if let Some(u) = user_val {
        obj.insert("user".to_string(), JsonValue::String(u));
    }
    obj.insert("message".to_string(), JsonValue::String(trimmed.to_string()));
    Some(obj)
}

fn try_profile_app_security_prose(
    samples: &[String],
) -> Option<(Vec<JsonMap<String, JsonValue>>, Vec<usize>)> {
    let non_empty: Vec<(usize, &str)> = samples
        .iter()
        .enumerate()
        .map(|(i, s)| (i, s.trim()))
        .filter(|(_, s)| !s.is_empty() && !s.starts_with('#'))
        .collect();
    if non_empty.is_empty() {
        return None;
    }
    let min_matches = ((non_empty.len() as f64) * 0.65).ceil() as usize;
    let mut objs = Vec::new();
    let mut idxs = Vec::new();
    for (idx, line) in &non_empty {
        if let Some(obj) = parse_app_security_prose_line(line) {
            objs.push(obj);
            idxs.push(*idx);
        }
    }
    if objs.len() >= min_matches && !objs.is_empty() {
        Some((objs, idxs))
    } else {
        None
    }
}

fn extract_syslog_body(line: &str) -> Option<String> {
    // Handle colon-less RFC3164 structured syslog headers BEFORE VRL `parse_syslog` (e.g. Palo
    // Alto PAN-OS `<14>Nov 28 14:22:01 pa-5220-01 1,2026/11/28...`), because `syslog_loose` can
    // consume `1,2026/11/28 14:` as an appname tag and shift CSV columns left by 1!
    // Mirrors `_sm_noc` in `vrl_compiler.rs` 1:1.
    static RE_3164_NOCOLON_STRUCT: OnceLock<Regex> = OnceLock::new();
    let re_noc = RE_3164_NOCOLON_STRUCT.get_or_init(|| {
        Regex::new(
            r"^<\d+>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\S+\s+(?P<body>(?:[0-9]+,|\{|[A-Za-z_][A-Za-z0-9_.-]*=).*)$",
        )
        .expect("valid rfc3164 nocolon struct regex")
    });
    if let Some(caps) = re_noc.captures(line) {
        if let Some(m) = caps.name("body") {
            let b = m.as_str().trim();
            if !b.is_empty() {
                return Some(b.to_string());
            }
        }
    }

    // Handle epoch-timestamped RFC5424-style syslog KV frames (e.g. Cisco Meraki MX/MS/MR:
    // `<134>1 1795875721.123456 mx85-hq-01 urls src=...` or `security_event ids_alerted signature=...`).
    // Mirrors `_sm_ep` in `vrl_compiler.rs` 1:1.
    static RE_5424_EPOCH_KV: OnceLock<Regex> = OnceLock::new();
    let re_ep = RE_5424_EPOCH_KV.get_or_init(|| {
        Regex::new(
            r"^<\d+>1\s+\d{9,10}(?:\.\d+)?\s+\S+\s+[A-Za-z0-9_.-]+\s+(?:[A-Za-z0-9_.-]+\s+)?(?P<body>[A-Za-z_][A-Za-z0-9_.-]*=.*)$",
        )
        .expect("valid rfc5424 epoch kv regex")
    });
    if let Some(caps) = re_ep.captures(line) {
        if let Some(m) = caps.name("body") {
            let b = m.as_str().trim();
            if !b.is_empty() {
                return Some(b.to_string());
            }
        }
    }

    // First try real VRL parse_syslog to extract `.message` cleanly.
    let probes = vrl_probes();
    if let Some(obj) = run_vrl_probe_object(probes.syslog(), line) {
        let msg = obj
            .get("message")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .unwrap_or("");
        if !msg.is_empty() {
            return Some(msg.to_string());
        }
        // RFC 5424 structured-data-only syslog (`<PRI>1 ... [sd@id k="v"]` with empty message)
        // must stay `DetectedFormat::Syslog` so SD-ELEMENTS are flattened instead of falling back
        // to bare `<PRI>` stripping.
        if obj.values().any(JsonValue::is_object) {
            return None;
        }
    }

    // Fallback RFC5424/RFC3164 prefix stripper for edge payloads (e.g., direct CEF/LEEF/JSON).
    static RE_5424: OnceLock<Regex> = OnceLock::new();
    let re5424 = RE_5424.get_or_init(|| {
        Regex::new(
            r"^<\d{1,3}>\d\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(?:-|(?:\[[^\]]+\])+)\s+(?P<body>.+)$",
        )
        .expect("valid rfc5424 regex")
    });
    if let Some(caps) = re5424.captures(line) {
        return caps.name("body").map(|m| m.as_str().trim().to_string());
    }

    static RE_3164: OnceLock<Regex> = OnceLock::new();
    let re3164 = RE_3164.get_or_init(|| {
        Regex::new(
            r"^<\d{1,3}>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\S*)\s+\S+\s+(?:[A-Za-z0-9_.\-/]+(?:\[\d+\])?:\s*)?(?P<body>.+)$",
        )
        .expect("valid rfc3164 regex")
    });
    if let Some(body) = re3164
        .captures(line)
        .and_then(|c| c.name("body"))
        .map(|m| m.as_str().trim().to_string())
    {
        return Some(body);
    }

    // Bare `<PRI>` prefix immediately followed by structured payload (e.g. FortiGate `<189>date=...`).
    // Never strip bare `<PRI>` from lines that already begin with an RFC 5424 or BSD syslog header.
    static RE_BARE_PRI: OnceLock<Regex> = OnceLock::new();
    let re_pri = RE_BARE_PRI.get_or_init(|| {
        Regex::new(r"^<\d{1,3}>\s*(?P<body>.+)$").expect("valid bare pri regex")
    });
    if let Some(body) = re_pri
        .captures(line)
        .and_then(|c| c.name("body"))
        .map(|m| m.as_str().trim())
    {
        if !has_bsd_syslog_prefix(body) && !has_rfc5424_after_pri_prefix(body) {
            return Some(body.to_string());
        }
    }
    None
}

fn has_rfc5424_after_pri_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 12
        && bytes[0].is_ascii_digit()
        && bytes[1] == b' '
        && ((bytes[2..6].iter().all(u8::is_ascii_digit) && bytes[6] == b'-')
            || bytes[2..].starts_with(b"- "))
}

// ============================================================================
// 2. Native C-Speed VRL 0.38 Format Probes
// ============================================================================

#[derive(Default)]
struct VrlProbeSuite {
    apache_combined: OnceLock<Program>,
    apache_common: OnceLock<Program>,
    apache_error: OnceLock<Program>,
    nginx_combined: OnceLock<Program>,
    syslog: OnceLock<Program>,
    cef: OnceLock<Program>,
    kv_space: OnceLock<Program>,
    kv_framing: OnceLock<Program>,
    section_kv_framing: OnceLock<Program>,
    kv_tab: OnceLock<Program>,
    xml: OnceLock<Program>,
    csv: OnceLock<Program>,
}

fn probe_stdlib_fns() -> &'static [Box<dyn vrl::compiler::Function>] {
    static FNS: OnceLock<Vec<Box<dyn vrl::compiler::Function>>> = OnceLock::new();
    FNS.get_or_init(vrl::stdlib::all)
}

fn compile_probe_program(source: &str) -> Program {
    compile(source, probe_stdlib_fns())
        .unwrap_or_else(|diags| panic!("failed to compile built-in VRL probe `{source}`: {diags:?}"))
        .program
}

impl VrlProbeSuite {
    fn apache_combined(&self) -> &Program {
        self.apache_combined.get_or_init(|| {
            compile_probe_program(r#"msg = string!(.message); parse_apache_log!(msg, "combined")"#)
        })
    }

    fn apache_common(&self) -> &Program {
        self.apache_common.get_or_init(|| {
            compile_probe_program(r#"msg = string!(.message); parse_apache_log!(msg, "common")"#)
        })
    }

    fn apache_error(&self) -> &Program {
        self.apache_error.get_or_init(|| {
            compile_probe_program(r#"msg = string!(.message); parse_apache_log!(msg, "error")"#)
        })
    }

    fn nginx_combined(&self) -> &Program {
        self.nginx_combined.get_or_init(|| {
            compile_probe_program(r#"msg = string!(.message); parse_nginx_log!(msg, "combined")"#)
        })
    }

    fn syslog(&self) -> &Program {
        self.syslog
            .get_or_init(|| compile_probe_program(r#"msg = string!(.message); parse_syslog!(msg)"#))
    }

    fn cef(&self) -> &Program {
        self.cef.get_or_init(|| {
            compile_probe_program(
                r#"msg = string!(.message); r, err = parse_cef(msg, translate_custom_fields: true); if err != null { r = parse_cef!(msg, translate_custom_fields: false, strict: false); for_each(["cs1","cs2","cs3","cs4","cs5","cs6","cn1","cn2","cn3"]) -> |_cki, _ck| { _lk = _ck + "Label"; _lbl = get!(r, [_lk]); _val = get!(r, [_ck]); if is_string(_lbl) && string!(_lbl) != "" && _val != null { r = set!(r, [string!(_lbl)], _val); r = remove!(r, [_ck]); r = remove!(r, [_lk]) } } }; r"#,
            )
        })
    }

    fn kv_space(&self) -> &Program {
        self.kv_space.get_or_init(|| {
            compile_probe_program(
                r#"msg = string!(.message); parse_key_value!(msg, accept_standalone_key: false)"#,
            )
        })
    }

    /// Single-source-of-truth VRL KeyValue framing probe compiled directly from
    /// `vrl_compiler::compile_framing_only_vrl` so Stage-1 profiling and Stage-3 VRL execution
    /// share the exact same auditd, timestamp-prefix, `[TAG]`/`ALERT |`, pipe-KV, and Windows
    /// backslash normalization rules.
    fn kv_framing(&self) -> &Program {
        self.kv_framing.get_or_init(|| {
            let src = crate::vrl_compiler::compile_framing_only_vrl(&crate::ir::FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::KeyValue,
                regex_templates: Vec::new(),
            });
            compile_probe_program(&src)
        })
    }

    /// Single-source-of-truth VRL SectionKv framing probe compiled directly from
    /// `vrl_compiler::compile_framing_only_vrl` so Stage-1 profiling, Stage-3 VRL execution,
    /// and Stage-4 semantic linting share the exact same multi-line section/indented-KV parser.
    fn section_kv_framing(&self) -> &Program {
        self.section_kv_framing.get_or_init(|| {
            let src = crate::vrl_compiler::compile_framing_only_vrl(&crate::ir::FramingSpec {
                envelope: EnvelopeKind::None,
                format: DetectedFormat::SectionKv,
                regex_templates: Vec::new(),
            });
            compile_probe_program(&src)
        })
    }

    fn kv_tab(&self) -> &Program {
        self.kv_tab.get_or_init(|| {
            compile_probe_program(
                r#"msg = string!(.message); parse_key_value!(msg, field_delimiter: "\t", accept_standalone_key: false)"#,
            )
        })
    }

    fn xml(&self) -> &Program {
        self.xml
            .get_or_init(|| compile_probe_program(r#"msg = string!(.message); parse_xml!(msg)"#))
    }

    fn csv(&self) -> &Program {
        self.csv
            .get_or_init(|| compile_probe_program(r#"msg = string!(.message); parse_csv!(msg)"#))
    }
}

fn vrl_probes() -> &'static VrlProbeSuite {
    static PROBES: OnceLock<VrlProbeSuite> = OnceLock::new();
    PROBES.get_or_init(VrlProbeSuite::default)
}

fn utc_timezone() -> &'static TimeZone {
    static TZ: OnceLock<TimeZone> = OnceLock::new();
    TZ.get_or_init(|| TimeZone::parse("UTC").expect("UTC timezone"))
}

fn run_vrl_probe(program: &Program, line: &str) -> Option<VrlValue> {
    let mut map = ObjectMap::new();
    map.insert(KeyString::from("message"), VrlValue::from(line));
    let mut target = TargetValue {
        value: VrlValue::Object(map),
        metadata: VrlValue::Object(ObjectMap::new()),
        secrets: Secrets::default(),
    };
    let mut runtime = Runtime::default();
    runtime
        .resolve(&mut target, program, utc_timezone())
        .ok()
}

fn run_vrl_probe_object(program: &Program, line: &str) -> Option<JsonMap<String, JsonValue>> {
    let val = run_vrl_probe(program, line)?;
    match vrl_value_to_json(&val) {
        JsonValue::Object(map) if !map.is_empty() => Some(map),
        _ => None,
    }
}

/// Parse a multi-line section-indented / header-KV sample (e.g. classic WinEventLog text,
/// email headers, indented audit blocks) via the exact VRL 0.38 `SectionKv` framer.
pub(crate) fn parse_section_kv_sample(raw: &str) -> Option<JsonMap<String, JsonValue>> {
    if !raw.contains('\n') {
        return None;
    }
    run_vrl_probe_object(vrl_probes().section_kv_framing(), raw)
}

/// Convert a VRL 0.38 [`vrl::value::Value`] into a [`serde_json::Value`], formatting
/// timestamps as RFC3339 strings so downstream field profilers detect them natively.
pub fn vrl_value_to_json(val: &VrlValue) -> JsonValue {
    match val {
        VrlValue::Bytes(b) => JsonValue::String(String::from_utf8_lossy(b).into_owned()),
        VrlValue::String(s) => JsonValue::String(s.to_string()),
        VrlValue::Regex(r) => JsonValue::String(r.as_str().to_string()),
        VrlValue::Integer(i) => JsonValue::Number(JsonNumber::from(*i)),
        VrlValue::Float(f) => JsonNumber::from_f64(f.into_inner())
            .map(JsonValue::Number)
            .unwrap_or(JsonValue::Null),
        VrlValue::Boolean(b) => JsonValue::Bool(*b),
        VrlValue::Timestamp(dt) => {
            JsonValue::String(dt.to_rfc3339_opts(SecondsFormat::AutoSi, true))
        }
        VrlValue::Object(map) => {
            let mut out = JsonMap::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.to_string(), vrl_value_to_json(v));
            }
            JsonValue::Object(out)
        }
        VrlValue::Array(arr) => JsonValue::Array(arr.iter().map(vrl_value_to_json).collect()),
        VrlValue::Null => JsonValue::Null,
    }
}

fn detect_and_parse_format(
    unwrapped: &[String],
) -> (DetectedFormat, Vec<JsonMap<String, JsonValue>>, Vec<usize>) {
    let non_empty: Vec<(usize, &str)> = unwrapped
        .iter()
        .enumerate()
        .filter_map(|(i, s)| {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some((i, t))
            }
        })
        .collect();

    if non_empty.is_empty() {
        return (DetectedFormat::UnstructuredText, Vec::new(), Vec::new());
    }

    let min_matches = required_matches(non_empty.len());

    // 1. JSON objects (including vendor dirty-JSON with bare `:-` / `:NaN` / `:Infinity` null sentinels)
    if let Some((objs, idxs)) = try_batch_parse(&non_empty, min_matches, parse_json_object_forgiving)
    {
        return (DetectedFormat::Json, objs, idxs);
    }

    let probes = vrl_probes();

    // 2. XML
    if let Some((objs, idxs)) = try_batch_parse(&non_empty, min_matches, |s| {
        if !s.starts_with('<') || has_syslog_pri_prefix(s) {
            return None;
        }
        run_vrl_probe_object(probes.xml(), s)
    }) {
        return (DetectedFormat::Xml, objs, idxs);
    }

    // 3. CEF (slice to `CEF:` and preserve pre-CEF syslog timestamp/hostname when CEF lacks them)
    if let Some((objs, idxs)) = try_batch_parse(&non_empty, min_matches, |s| {
        parse_cef_line_with_prefix(s, probes.cef())
    }) {
        return (DetectedFormat::Cef, objs, idxs);
    }

    // 4. LEEF
    if let Some((objs, idxs)) = try_batch_parse(&non_empty, min_matches, parse_leef_line) {
        return (DetectedFormat::Leef, objs, idxs);
    }

    // 5. Apache Combined vs Nginx Combined (with Nginx compression extension)
    if let Some((apache_objs, apache_idxs)) = try_batch_parse(&non_empty, min_matches, |s| {
        run_vrl_probe_object(probes.apache_combined(), s)
    }) {
        // If lines carry Nginx's trailing quoted compression ratio field, classify as NginxCombined.
        if let Some((nginx_objs, nginx_idxs)) = try_batch_parse(&non_empty, min_matches, |s| {
            run_vrl_probe_object(probes.nginx_combined(), s)
        }) {
            let compression_hits = nginx_objs
                .iter()
                .filter(|m| m.contains_key("compression"))
                .count();
            if compression_hits * 2 >= nginx_objs.len() {
                return (DetectedFormat::NginxCombined, nginx_objs, nginx_idxs);
            }
        }
        return (DetectedFormat::ApacheCombined, apache_objs, apache_idxs);
    }

    // 6. Apache Common
    if let Some((objs, idxs)) = try_batch_parse(&non_empty, min_matches, |s| {
        run_vrl_probe_object(probes.apache_common(), s)
    }) {
        return (DetectedFormat::ApacheCommon, objs, idxs);
    }

    // 7. Apache Error (native VRL probe + general Apache 2.4 / bracketed `[key "val"]` fallback)
    if let Some((objs, idxs)) = try_batch_parse(&non_empty, min_matches, probe_apache_error_line) {
        return (DetectedFormat::ApacheError, objs, idxs);
    }

    // 8. Nginx Combined
    if let Some((objs, idxs)) = try_batch_parse(&non_empty, min_matches, |s| {
        run_vrl_probe_object(probes.nginx_combined(), s)
    }) {
        return (DetectedFormat::NginxCombined, objs, idxs);
    }

    // 9. Structured RFC5424/3164 Syslog (without inner JSON/CEF/LEEF), headerless ISO-8601/RFC3339
    //    syslog (e.g. Dovecot/MikroTik/Endlessh), and VMware double-timestamp syslog.
    if let Some((objs, idxs)) = try_batch_parse(&non_empty, min_matches, parse_syslog_line) {
        return (DetectedFormat::Syslog, objs, idxs);
    }

    // 9b. Multi-line Section-KV / indented-block logs (e.g. classic Splunk/NXLog WinEventLog text,
    //     indented audit blocks, RFC-822 header blocks) via single-source-of-truth VRL SectionKv framer.
    let multiline_count = non_empty.iter().filter(|(_, s)| s.contains('\n')).count();
    if multiline_count * 2 >= non_empty.len() {
        if let Some((objs, idxs)) =
            try_batch_parse(&non_empty, min_matches, parse_section_kv_sample)
        {
            return (DetectedFormat::SectionKv, objs, idxs);
        }
    }

    // 9c. Headered CSV (evaluated BEFORE KeyValue so CSV feeds carrying quoted `k=v` inside a
    //     `details` column never get misclassified as raw KeyValue; header row 0 must have valid
    //     column identifiers with zero `=` signs and zero data-like cells).
    if let Some((headers, objs, idxs)) = try_parse_headered_csv(&non_empty) {
        return (DetectedFormat::Csv { headers }, objs, idxs);
    }

    // 10. Strict Key-Value (valid identifier `key=val` pairs; allows short pure 2-pair lines
    //     like `OUID="root" OGID="root"` when mixed into a batch containing `>= 3`-pair KV lines)
    if let Some((objs, idxs)) =
        try_batch_parse(&non_empty, min_matches, |s| probe_valid_kv_inner(s, true))
    {
        if objs.iter().any(|o| o.len() >= 3) {
            return (DetectedFormat::KeyValue, objs, idxs);
        }
    }

    // 10b. Mixed JSON + Key-Value (`JsonOrKv`, e.g. Grafana JSON + Logfmt dual-format feeds)
    if non_empty.len() >= 2 {
        let mut json_hits = 0usize;
        let mut kv_hits = 0usize;
        let mut objs = Vec::with_capacity(non_empty.len());
        let mut idxs = Vec::with_capacity(non_empty.len());
        for &(orig_idx, line) in &non_empty {
            if let Some(m) = parse_json_object_forgiving(line) {
                json_hits += 1;
                objs.push(m);
                idxs.push(orig_idx);
                continue;
            }
            if let Some(kv_obj) = probe_valid_kv_inner(line, true) {
                kv_hits += 1;
                objs.push(kv_obj);
                idxs.push(orig_idx);
            }
        }
        let total = non_empty.len() as f64;
        let json_ratio = json_hits as f64 / total;
        let kv_ratio = kv_hits as f64 / total;
        if json_ratio >= 0.15
            && kv_ratio >= 0.15
            && (json_ratio + kv_ratio) >= 0.85
            && objs.iter().any(|o| o.len() >= 3)
        {
            return (DetectedFormat::JsonOrKv, objs, idxs);
        }
    }

    // 11. Headerless positional CSV (e.g. PAN-OS traffic/threat syslog CSV)
    if let Some((headers, objs, idxs)) = try_parse_headerless_csv(&non_empty) {
        return (DetectedFormat::Csv { headers }, objs, idxs);
    }

    // 13. Dirty JSON quorum (>= 50% and >= 3 valid JSON objects when non-JSON lines are truncated/garbage)
    if non_empty.len() >= 4 {
        let dirty_min = ((non_empty.len() as f64) * 0.50).ceil() as usize;
        let dirty_min = dirty_min.max(3);
        if let Some((objs, idxs)) = try_batch_parse(&non_empty, dirty_min, |s| {
            if !s.starts_with('{') {
                return None;
            }
            match serde_json::from_str::<JsonValue>(s).ok()? {
                JsonValue::Object(m) if !m.is_empty() => Some(maybe_unflatten_dotted_json(m)),
                _ => None,
            }
        }) {
            return (DetectedFormat::Json, objs, idxs);
        }
        // 13b. Dirty SectionKv quorum (>= 50% and >= 3 valid multi-line section-KV events alongside garbage)
        if multiline_count * 2 >= non_empty.len() {
            if let Some((objs, idxs)) =
                try_batch_parse(&non_empty, dirty_min, parse_section_kv_sample)
            {
                return (DetectedFormat::SectionKv, objs, idxs);
            }
        }
    }

    // 14. Fallback to Unstructured Text (Drain template mining)
    (DetectedFormat::UnstructuredText, Vec::new(), Vec::new())
}

/// Parse structured objects from `samples` using the profiler's envelope unwrapping and wire-format
/// parsers (JSON, JsonOrKv, XML, CEF, LEEF, KV, Syslog, Apache/Nginx, CSV).
/// Individual malformed lines are skipped (absent from the returned map) instead of aborting.
pub(crate) fn extract_parsed_objects_for_samples(
    samples: &[String],
    format_hint: Option<&DetectedFormat>,
) -> BTreeMap<usize, JsonMap<String, JsonValue>> {
    let (_, unwrapped) = unwrap_envelopes(samples);
    let mut out: BTreeMap<usize, JsonMap<String, JsonValue>> = BTreeMap::new();

    if let Some(fmt) = format_hint {
        if !matches!(fmt, DetectedFormat::UnstructuredText) {
            for (idx, line) in unwrapped.iter().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(mut obj) = parse_single_line_for_format(trimmed, fmt) {
                    if let Some(raw) = samples.get(idx) {
                        enrich_cef_leef_prefix_meta_single(raw.trim(), fmt, &mut obj);
                    }
                    out.insert(idx, obj);
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }

    let (detected, objs, idxs) = detect_and_parse_format(&unwrapped);
    for (idx, mut obj) in idxs.into_iter().zip(objs.into_iter()) {
        if let Some(raw) = samples.get(idx) {
            enrich_cef_leef_prefix_meta_single(raw.trim(), &detected, &mut obj);
        }
        out.insert(idx, obj);
    }
    if !matches!(detected, DetectedFormat::UnstructuredText) {
        for (idx, line) in unwrapped.iter().enumerate() {
            if out.contains_key(&idx) {
                continue;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(mut obj) = parse_single_line_for_format(trimmed, &detected) {
                if let Some(raw) = samples.get(idx) {
                    enrich_cef_leef_prefix_meta_single(raw.trim(), &detected, &mut obj);
                }
                out.insert(idx, obj);
            }
        }
    }
    out
}

fn parse_csv_row_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' && cur.is_empty() {
            in_quotes = true;
        } else if c == ',' {
            fields.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    fields.push(cur);
    fields
}

fn parse_single_line_for_format(
    trimmed: &str,
    format: &DetectedFormat,
) -> Option<JsonMap<String, JsonValue>> {
    let probes = vrl_probes();
    match format {
        DetectedFormat::Json | DetectedFormat::NativeOcsf => {
            if !trimmed.starts_with('{') {
                return None;
            }
            match serde_json::from_str::<JsonValue>(trimmed).ok()? {
                JsonValue::Object(m) if !m.is_empty() => Some(m),
                _ => None,
            }
        }
        DetectedFormat::JsonOrKv => {
            if trimmed.starts_with('{') {
                if let Ok(JsonValue::Object(m)) = serde_json::from_str::<JsonValue>(trimmed) {
                    if !m.is_empty() {
                        return Some(m);
                    }
                }
            }
            probe_valid_kv_inner(trimmed, true)
        }
        DetectedFormat::Xml => {
            if !trimmed.starts_with('<') || has_syslog_pri_prefix(trimmed) {
                return None;
            }
            run_vrl_probe_object(probes.xml(), trimmed)
        }
        DetectedFormat::Cef => parse_cef_line_with_prefix(trimmed, probes.cef()),
        DetectedFormat::Leef => parse_leef_line(trimmed),
        DetectedFormat::KeyValue => probe_valid_kv_inner(trimmed, true),
        DetectedFormat::SectionKv => parse_section_kv_sample(trimmed),
        DetectedFormat::ApacheCombined => run_vrl_probe_object(probes.apache_combined(), trimmed),
        DetectedFormat::ApacheCommon => run_vrl_probe_object(probes.apache_common(), trimmed),
        DetectedFormat::ApacheError => probe_apache_error_line(trimmed),
        DetectedFormat::NginxCombined => run_vrl_probe_object(probes.nginx_combined(), trimmed),
        DetectedFormat::Syslog => parse_syslog_line(trimmed),
        DetectedFormat::Csv { headers } => {
            if headers.is_empty() || (headers.len() >= 2 && !trimmed.contains(',')) {
                return None;
            }
            let cells = parse_csv_row_fields(trimmed);
            if cells.len() < headers.len().clamp(1, 2) {
                return None;
            }
            let is_named_header = headers.len() >= 2
                && !headers
                    .iter()
                    .enumerate()
                    .all(|(i, h)| h == &format!("col_{i}"));
            if is_named_header
                && headers
                    .iter()
                    .take(3)
                    .enumerate()
                    .all(|(i, h)| cells.get(i).is_some_and(|c| c.trim() == h))
            {
                return None;
            }
            let mut map = JsonMap::with_capacity(headers.len());
            for (i, hdr) in headers.iter().enumerate() {
                if let Some(cell) = cells.get(i) {
                    map.insert(hdr.clone(), JsonValue::String(cell.clone()));
                }
            }
            if map.is_empty() {
                None
            } else {
                Some(map)
            }
        }
        DetectedFormat::UnstructuredText => None,
    }
}

/// Promote RFC 5424 structured-data SD-ELEMENTS (returned by VRL `parse_syslog` as nested
/// objects keyed by SD-ID such as `junos@2636.1.1.1.2.26` or `meta@12345`) into flat top-level
/// fields with `-` normalized to `_`, preserving top-level syslog header fields on collision.
fn flatten_syslog_sd_elements(obj: JsonMap<String, JsonValue>) -> JsonMap<String, JsonValue> {
    let mut sd_flat: JsonMap<String, JsonValue> = JsonMap::new();
    let mut top_clean: JsonMap<String, JsonValue> = JsonMap::new();
    for (k, v) in obj {
        if let JsonValue::Object(sd_map) = v {
            for (sdk, sdv) in sd_map {
                let norm = sdk.replace('-', "_");
                if !norm.is_empty() && !sd_flat.contains_key(&norm) {
                    sd_flat.insert(norm, sdv);
                }
            }
        } else {
            top_clean.insert(k, v);
        }
    }
    for (k, v) in top_clean {
        sd_flat.insert(k, v);
    }
    sd_flat
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PosTokenKind {
    Bare,
    Quoted,
    Bracketed,
}

fn tokenize_positional_line(line: &str) -> Vec<(PosTokenKind, String)> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        while i < n && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= n {
            break;
        }
        if bytes[i] == b'"' {
            i += 1;
            let start = i;
            while i < n && bytes[i] != b'"' {
                i += 1;
            }
            out.push((PosTokenKind::Quoted, line[start..i].to_string()));
            if i < n && bytes[i] == b'"' {
                i += 1;
            }
        } else if bytes[i] == b'[' {
            i += 1;
            let start = i;
            while i < n && bytes[i] != b']' {
                i += 1;
            }
            out.push((PosTokenKind::Bracketed, line[start..i].to_string()));
            if i < n && bytes[i] == b']' {
                i += 1;
            }
        } else {
            let start = i;
            while i < n && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            out.push((PosTokenKind::Bare, line[start..i].to_string()));
        }
    }
    out
}

/// Sanitize a W3C `#Fields:` / Zeek `#fields` column header into a safe linear-time regex
/// named-capture identifier (`[a-z_][a-z0-9_]*`), e.g. `id.orig_h` -> `id_orig_h`,
/// `cs(User-Agent)` -> `cs_user_agent`, `cs-uri-stem` -> `cs_uri_stem`.
fn sanitize_positional_header_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_us = false;
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() {
            out.push((b as char).to_ascii_lowercase());
            prev_us = false;
        } else if !prev_us && !out.is_empty() {
            out.push('_');
            prev_us = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        return out;
    }
    if out.as_bytes()[0].is_ascii_digit() {
        format!("col_{out}")
    } else {
        out
    }
}

/// Resolve per-slot capture names from an optional W3C `#Fields:` / Zeek `#fields` header list,
/// falling back to `col_{slot}` whenever missing, empty, or duplicated.
fn resolve_positional_slot_names(w3c_headers: Option<&[String]>, count: usize) -> Vec<String> {
    let mut used: HashSet<String> = HashSet::with_capacity(count);
    let mut names = Vec::with_capacity(count);
    for slot in 0..count {
        let candidate = w3c_headers
            .and_then(|hdrs| hdrs.get(slot))
            .filter(|h| !h.is_empty() && h.len() <= 48 && !used.contains(h.as_str()))
            .cloned()
            .unwrap_or_else(|| format!("col_{slot}"));
        used.insert(candidate.clone());
        names.push(candidate);
    }
    names
}

/// Detect quote-and-bracket-aware positional space- or tab-delimited unstructured logs (e.g. AWS
/// VPC Flow, AWS ALB, AWS S3, CloudFront TSV, Zeek TSV, IIS W3C ELFF, HAProxy) and synthesize a
/// linear-time named-capture regex plus extracted `JsonMap` rows for full Stage-1 field profiling
/// and class ranking. Skips `#`-prefixed comment/metadata directives and adopts `#Fields:` /
/// `#fields` column names automatically when present.
#[allow(clippy::type_complexity)]
fn try_profile_positional_unstructured(
    lines: &[String],
) -> Option<(String, Vec<JsonMap<String, JsonValue>>, Vec<usize>)> {
    let mut w3c_headers: Option<Vec<String>> = None;
    let mut non_empty: Vec<(usize, &str)> = Vec::new();
    for (i, s) in lines.iter().enumerate() {
        let t = s.trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with('#') {
            let lower = t.to_ascii_lowercase();
            if let Some(rest) = lower
                .strip_prefix("#fields:")
                .or_else(|| lower.strip_prefix("#fields"))
                .filter(|r| r.is_empty() || r.starts_with(char::is_whitespace))
            {
                let offset = t.len() - rest.len();
                let cols: Vec<String> = t[offset..]
                    .split_whitespace()
                    .map(sanitize_positional_header_name)
                    .filter(|c| !c.is_empty())
                    .collect();
                if cols.len() >= 6 {
                    w3c_headers = Some(cols);
                }
            }
            continue;
        }
        non_empty.push((i, t));
    }
    if non_empty.is_empty() {
        return None;
    }
    // Reject multiline logs (e.g. Java stacktraces) or prose with embedded `k=v` markers.
    if non_empty.iter().any(|(_, s)| s.contains('\n') || s.contains('\r')) {
        return None;
    }

    let min_rows = ((non_empty.len() as f64) * 0.80).ceil() as usize;

    // Fast path for tab-delimited telemetry streams (Zeek TSV, CloudFront TSV, W3C TSV): split
    // strictly on `\t` so values containing internal spaces (e.g. `Not Found`, DNS TXT records,
    // user agents) never shift downstream columns.
    let tab_rows: Vec<(usize, Vec<&str>)> = non_empty
        .iter()
        .filter_map(|&(idx, s)| {
            if s.matches('\t').count() >= 5 {
                let cols: Vec<&str> = s.split('\t').collect();
                if (6..=64).contains(&cols.len()) {
                    return Some((idx, cols));
                }
            }
            None
        })
        .collect();

    let pattern = if tab_rows.len() >= min_rows {
        let mut start_row = 0usize;
        if w3c_headers.is_none() && tab_rows.len() >= 2 {
            let row0_cells: Vec<String> =
                tab_rows[0].1.iter().map(|c| c.trim().to_string()).collect();
            let mut seen = HashSet::new();
            let all_valid_hdr = row0_cells.len() >= 6
                && row0_cells
                    .iter()
                    .all(|c| is_valid_csv_header(c) && seen.insert(c.to_ascii_lowercase()))
                && count_csv_data_like_cells(&row0_cells) == 0;
            if all_valid_hdr {
                w3c_headers = Some(
                    row0_cells
                        .iter()
                        .map(|c| sanitize_positional_header_name(c))
                        .collect(),
                );
                let hdr_orig_idx = tab_rows[0].0;
                non_empty.retain(|&(idx, _)| idx != hdr_orig_idx);
                start_row = 1;
            }
        }
        let common_len = tab_rows[start_row..]
            .iter()
            .map(|(_, cols)| cols.len())
            .min()
            .unwrap_or(0)
            .min(32);
        if common_len < 6 {
            return None;
        }
        let slot_names = resolve_positional_slot_names(w3c_headers.as_deref(), common_len);
        let mut pat = String::from("^");
        for (slot, name) in slot_names.iter().enumerate() {
            if slot > 0 {
                pat.push_str(r"\t");
            }
            pat.push_str(&format!(r"(?P<{name}>[^\t]*)"));
        }
        pat.push_str(r"(?:\t.*)?$");
        pat
    } else if non_empty
        .iter()
        .filter(|(_, s)| {
            s.matches('|').count() >= 5
                && !is_cef_or_leef_payload(s)
                && (6..=64).contains(&s.split('|').count())
        })
        .count()
        >= min_rows
    {
        // Pipe-delimited (`|`) positional telemetry (e.g. PingFederate audit, proxy/IdP pipe logs).
        let pipe_rows: Vec<(usize, Vec<&str>)> = non_empty
            .iter()
            .filter_map(|&(idx, s)| {
                if s.matches('|').count() >= 5 && !is_cef_or_leef_payload(s) {
                    let cols: Vec<&str> = s.split('|').collect();
                    if (6..=64).contains(&cols.len()) {
                        return Some((idx, cols));
                    }
                }
                None
            })
            .collect();
        let mut start_row = 0usize;
        if w3c_headers.is_none() && pipe_rows.len() >= 2 {
            let row0_cells: Vec<String> = pipe_rows[0]
                .1
                .iter()
                .map(|c| c.trim().to_string())
                .collect();
            let mut seen = HashSet::new();
            let all_valid_hdr = row0_cells.len() >= 6
                && row0_cells
                    .iter()
                    .all(|c| is_valid_csv_header(c) && seen.insert(c.to_ascii_lowercase()))
                && count_csv_data_like_cells(&row0_cells) == 0;
            if all_valid_hdr {
                w3c_headers = Some(
                    row0_cells
                        .iter()
                        .map(|c| sanitize_positional_header_name(c))
                        .collect(),
                );
                let hdr_orig_idx = pipe_rows[0].0;
                non_empty.retain(|&(idx, _)| idx != hdr_orig_idx);
                start_row = 1;
            }
        }
        let common_len = pipe_rows[start_row..]
            .iter()
            .map(|(_, cols)| cols.len())
            .min()
            .unwrap_or(0)
            .min(32);
        if common_len < 6 {
            return None;
        }
        let slot_names = resolve_positional_slot_names(w3c_headers.as_deref(), common_len);
        let mut pat = String::from("^");
        for (slot, name) in slot_names.iter().enumerate() {
            if slot > 0 {
                pat.push_str(r"\|");
            }
            pat.push_str(&format!(r"\s*(?P<{name}>[^|]*?)\s*"));
        }
        pat.push_str(r"(?:\|.*)?$");
        pat
    } else if non_empty
        .iter()
        .filter(|(_, s)| s.contains(" PACKET ") && s.contains('['))
        .count()
        >= min_rows
    {
        // Windows DNS Server Debug / Analytic log format (12h US AM/PM and 24h DD/MM/YYYY):
        // `11/28/2026 2:22:01 PM 0B4C PACKET  000001A2B3C4D5E1 UDP Rcv 10.20.1.15 a1b1 [R] Q [flags RCODE] QTYPE (3)api(7)example(3)com(0)`
        r"^(?P<timestamp>\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}(?:\s+[AP]M)?)\s+\S+\s+PACKET\s+\S+\s+(?P<proto>UDP|TCP)\s+(?P<direction>Rcv|Snd)\s+(?P<src_ip>[0-9a-fA-F.:]+)\s+(?P<xid>[0-9a-fA-F]+)\s+(?:R\s+)?[QU]\s+\[[^\]]*?\s+(?P<rcode>[A-Z]+)\]\s+(?P<query_type>[A-Z0-9]+)\s+(?P<query_name>\S+)"
            .to_string()
    } else if non_empty
        .iter()
        .filter(|(_, s)| {
            s.len() > 36
                && s.as_bytes().get(4) == Some(&b'-')
                && (s.contains(" <= ") || s.contains(" => ") || s.contains(" -> ") || s.contains(" ** "))
        })
        .count()
        >= min_rows
    {
        // Exim MTA `mainlog` format:
        // `2026-11-28 14:22:01 1tG8a1-0001AA-01 <= partner@vendor.example.org H=mail.vendor.example.org [203.0.113.25]:51234 P=esmtps ... S=14820 id=...`
        r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(?P<queue_id>[A-Za-z0-9]{6}-[A-Za-z0-9]{6}-[A-Za-z0-9]{2})\s+(?P<action><=|=>|->|\*\*|==)\s+(?P<sender>\S+)(?:.*?\[(?P<src_ip>[0-9a-fA-F.:]+)\](?::(?P<src_port>\d+))?)?(?:.*?\bP=(?P<proto>\S+))?(?:.*?\bS=(?P<size>\d+))?(?:.*?\bid=(?P<msgid>\S+))?"
            .to_string()
    } else {
        let tokenized: Vec<(usize, Vec<(PosTokenKind, String)>)> = non_empty
            .iter()
            .map(|&(idx, s)| (idx, tokenize_positional_line(s)))
            .collect();

        let mut qualifying: Vec<&(usize, Vec<(PosTokenKind, String)>)> = tokenized
            .iter()
            .filter(|(_, toks)| toks.len() >= 6 && toks.len() <= 64)
            .collect();
        if qualifying.len() < min_rows {
            return None;
        }
        // Detect space-delimited header row 0 (e.g. AWS VPC Flow Logs `version account-id interface-id srcaddr ...`)
        // when no `#Fields:` directive was provided, matching `tab_rows` header adoption 1:1.
        if w3c_headers.is_none() && qualifying.len() >= 2 {
            let row0_cells: Vec<String> = qualifying[0]
                .1
                .iter()
                .map(|(_, tok)| tok.trim().to_string())
                .collect();
            let mut seen = HashSet::new();
            let all_bare = qualifying[0]
                .1
                .iter()
                .all(|(k, _)| *k == PosTokenKind::Bare);
            let all_valid_hdr = all_bare
                && row0_cells.len() >= 6
                && row0_cells
                    .iter()
                    .all(|c| is_valid_csv_header(c) && seen.insert(c.to_ascii_lowercase()))
                && count_csv_data_like_cells(&row0_cells) == 0;
            if all_valid_hdr {
                w3c_headers = Some(
                    row0_cells
                        .iter()
                        .map(|c| sanitize_positional_header_name(c))
                        .collect(),
                );
                let hdr_orig_idx = qualifying[0].0;
                non_empty.retain(|&(idx, _)| idx != hdr_orig_idx);
                qualifying.remove(0);
            }
        }

        let common_len = qualifying
            .iter()
            .map(|(_, toks)| toks.len())
            .min()
            .unwrap_or(0)
            .min(32);
        if common_len < 6 {
            return None;
        }

        // Require strong token-kind agreement at each slot `0..common_len` AND at least 2 structured
        // telemetry tokens (IP, IP:port, timestamp, HTTP request line, or epoch) so natural English
        // prose sentences are never misclassified as positional telemetry.
        let mut slot_kinds = Vec::with_capacity(common_len);
        for slot in 0..common_len {
            let mut bare = 0usize;
            let mut quoted = 0usize;
            let mut bracketed = 0usize;
            for (_, toks) in &qualifying {
                match toks[slot].0 {
                    PosTokenKind::Bare => bare += 1,
                    PosTokenKind::Quoted => quoted += 1,
                    PosTokenKind::Bracketed => bracketed += 1,
                }
            }
            let best = if quoted >= bare && quoted >= bracketed {
                (PosTokenKind::Quoted, quoted)
            } else if bracketed >= bare && bracketed >= quoted {
                (PosTokenKind::Bracketed, bracketed)
            } else {
                (PosTokenKind::Bare, bare)
            };
            if best.1 < min_rows {
                return None;
            }
            slot_kinds.push(best.0);
        }

        // Detect if any quoted slot carries an HTTP request line `"METHOD TARGET HTTP/ver"` on >= 50%.
        let mut http_req_slot: Option<usize> = None;
        for (slot, &kind) in slot_kinds.iter().enumerate() {
            if kind == PosTokenKind::Quoted {
                let hits = qualifying
                    .iter()
                    .filter(|(_, toks)| {
                        let parts: Vec<&str> = toks[slot].1.split_whitespace().collect();
                        parts.len() == 3
                            && is_http_method(parts[0])
                            && parts[2].starts_with("HTTP/")
                    })
                    .count();
                if hits * 2 >= qualifying.len() {
                    http_req_slot = Some(slot);
                    break;
                }
            }
        }

        let slot_names = resolve_positional_slot_names(w3c_headers.as_deref(), common_len);

        // Build linear-time named-capture regex over `0..common_len`.
        let mut pat = String::from("^");
        for (slot, &kind) in slot_kinds.iter().enumerate() {
            if slot > 0 {
                pat.push_str(r"\s+");
            }
            if Some(slot) == http_req_slot {
                pat.push_str(
                    r#""(?P<http_method>[A-Z]+)\s+(?P<http_target>\S+)\s+(?P<http_version>HTTP/\S+)""#,
                );
            } else {
                let name = &slot_names[slot];
                match kind {
                    PosTokenKind::Quoted => pat.push_str(&format!(r#""(?P<{name}>[^"]*)""#)),
                    PosTokenKind::Bracketed => {
                        pat.push_str(&format!(r"\[(?P<{name}>[^\]]*)\]"))
                    }
                    PosTokenKind::Bare => pat.push_str(&format!(r"(?P<{name}>\S+)")),
                }
            }
        }
        pat.push_str(r"(?:\s+.*)?$");
        pat
    };

    let re = Regex::new(&pattern).ok()?;
    let mut objs = Vec::with_capacity(non_empty.len());
    let mut idxs = Vec::with_capacity(non_empty.len());
    let mut telemetry_hits = 0usize;

    for &(orig_idx, line) in &non_empty {
        if let Some(caps) = re.captures(line) {
            let mut map = JsonMap::new();
            for name in re.capture_names().flatten() {
                if let Some(m) = caps.name(name) {
                    let val = m.as_str().trim();
                    if val.parse::<IpAddr>().is_ok()
                        || is_ip_port_or_iface(val)
                        || is_rfc3339(val)
                        || is_utc_space_ts(val)
                        || is_clf_ts(val)
                        || is_date_only(val)
                        || is_time_only(val)
                        || is_http_method(val)
                        || is_email(val)
                        || val
                            .parse::<f64>()
                            .is_ok_and(|f| f.is_finite() && (1_000_000_000.0..=4_102_444_800.0).contains(&f))
                    {
                        telemetry_hits += 1;
                    }
                    map.insert(name.to_string(), JsonValue::String(val.to_string()));
                }
            }
            objs.push(map);
            idxs.push(orig_idx);
        }
    }

    if objs.len() < min_rows || telemetry_hits < objs.len().saturating_mul(2) {
        return None;
    }

    Some((pattern, objs, idxs))
}

fn is_clf_ts(s: &str) -> bool {
    s.len() >= 20
        && (DateTime::parse_from_str(s, "%d/%b/%Y:%H:%M:%S %z").is_ok()
            || DateTime::parse_from_str(s, "%m/%d/%Y:%H:%M:%S %z").is_ok()
            || DateTime::parse_from_str(s, "%d/%m/%Y:%H:%M:%S %z").is_ok())
}

fn required_matches(total_non_empty: usize) -> usize {
    ((total_non_empty as f64) * FORMAT_MATCH_RATIO).ceil() as usize
}

fn try_batch_parse<F>(
    non_empty: &[(usize, &str)],
    min_matches: usize,
    mut parser: F,
) -> Option<ParsedBatch>
where
    F: FnMut(&str) -> Option<ParsedObject>,
{
    let max_failures = non_empty.len().saturating_sub(min_matches);
    let mut failures = 0usize;
    let mut objs = Vec::with_capacity(non_empty.len());
    let mut idxs = Vec::with_capacity(non_empty.len());

    for &(idx, line) in non_empty {
        if let Some(obj) = parser(line) {
            objs.push(obj);
            idxs.push(idx);
        } else {
            failures += 1;
            if failures > max_failures {
                return None;
            }
        }
    }

    if objs.len() >= min_matches {
        Some((objs, idxs))
    } else {
        None
    }
}

fn find_cef_start(s: &str) -> Option<usize> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"CEF:\s*\d+\|").expect("valid cef regex"));
    if let Some(m) = re.find(s) {
        return Some(m.start());
    }
    // Bare CEF without `CEF:` prefix (e.g. `0|Vendor|Product|Version|SigID|Name|Sev|ext...`)
    static RE_BARE_CEF: OnceLock<Regex> = OnceLock::new();
    let re_bare = RE_BARE_CEF.get_or_init(|| {
        Regex::new(r"^\d+\|[^|]+\|[^|]+\|[^|]*\|[^|]+\|[^|]+\|[^|]+\|").expect("valid bare cef regex")
    });
    re_bare.is_match(s).then_some(0)
}

/// Escape all unescaped `=` characters inside `s` as `\=`, preserving already-escaped `\=`
/// and correctly handling escaped backslashes preceding `=` (`\\=` -> `\\\=`).
fn escape_all_unescaped_cef_equals(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    let mut escaped = false;
    for c in s.chars() {
        if escaped {
            out.push(c);
            escaped = false;
        } else if c == '\\' {
            out.push('\\');
            escaped = true;
        } else if c == '=' {
            out.push_str("\\=");
        } else {
            out.push(c);
        }
    }
    out
}

/// Boundary-aware escaper for unescaped `=` characters inside CEF extension values
/// (URL query params `?a=1&b=2`, X.509/LDAP DNs `cs1=CN=fw-01,OU=Sec,O=Corp` and spaced
/// `cs2=CN=John Doe, OU=IT, O=Corp`, base64 padding `cs3=YWJj==`, parenthesized User-Agents
/// `requestClientApplication=Mozilla/5.0 (x=1)`, and matrix/semicolon params) before VRL
/// `parse_cef`, which strictly requires `\=` inside extension values.
///
/// Operates ONLY on the extension substring after the 7th unescaped `|`, leaving the 7 CEF
/// header fields untouched. Mirrors `vrl_compiler`'s `DetectedFormat::Cef` escaper 1:1.
fn sanitize_cef_unescaped_equals(cef: &str) -> std::borrow::Cow<'_, str> {
    static RE_CEF_SPLIT: OnceLock<Regex> = OnceLock::new();
    let re_split = RE_CEF_SPLIT.get_or_init(|| {
        Regex::new(
            r"^(?P<hdr>CEF:[^|\\]*(?:\\.[^|\\]*)*(?:\|[^|\\]*(?:\\.[^|\\]*)*){6}\|)(?P<ext>[\s\S]*)$",
        )
        .expect("valid cef header/ext split regex")
    });
    let Some(caps) = re_split.captures(cef) else {
        return std::borrow::Cow::Borrowed(cef);
    };
    let hdr = caps.name("hdr").map(|m| m.as_str()).unwrap_or("");
    let ext_raw = caps.name("ext").map(|m| m.as_str()).unwrap_or("");
    if !ext_raw.contains('=') {
        return std::borrow::Cow::Borrowed(cef);
    }

    static RE_CEF_SEMI: OnceLock<Regex> = OnceLock::new();
    let re_semi = RE_CEF_SEMI.get_or_init(|| {
        Regex::new(r"\s*;\s*([A-Za-z_][A-Za-z0-9_.-]{0,47}=)").expect("valid cef semi regex")
    });
    static RE_CEF_EQ_SP: OnceLock<Regex> = OnceLock::new();
    let re_eq_sp = RE_CEF_EQ_SP.get_or_init(|| {
        Regex::new(r"(^|\s)([A-Za-z_][A-Za-z0-9_.-]{0,47})=\s+").expect("valid cef eq sp regex")
    });
    let mut changed = false;
    let ext_step1 = if re_semi.is_match(ext_raw) {
        changed = true;
        re_semi.replace_all(ext_raw, " $1")
    } else {
        std::borrow::Cow::Borrowed(ext_raw)
    };
    let ext_norm = if re_eq_sp.is_match(&ext_step1) {
        changed = true;
        re_eq_sp.replace_all(&ext_step1, "$1$2=").into_owned()
    } else {
        ext_step1.into_owned()
    };
    let ext = ext_norm.as_str();

    static RE_CEF_KEY: OnceLock<Regex> = OnceLock::new();
    let re_key = RE_CEF_KEY.get_or_init(|| {
        Regex::new(r"^[A-Za-z][A-Za-z0-9._-]{0,47}=").expect("valid cef key prefix regex")
    });
    static RE_RDN_KEY: OnceLock<Regex> = OnceLock::new();
    let re_rdn = RE_RDN_KEY.get_or_init(|| {
        Regex::new(r"(?i)^(?:CN|OU|O|DC|L|ST|C|UID|E|EMAILADDRESS)=")
            .expect("valid cef rdn prefix regex")
    });

    let mut out = String::with_capacity(cef.len() + 16);
    out.push_str(hdr);
    let mut prev_comma = false;
    for (idx, tok) in ext.split(' ').enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        if tok.contains('=') {
            let is_cef_key = re_key.is_match(tok) && !(prev_comma && re_rdn.is_match(tok));
            if is_cef_key {
                if let Some((k, v)) = tok.split_once('=') {
                    out.push_str(k);
                    out.push('=');
                    if v.contains('=') {
                        let escaped_v = escape_all_unescaped_cef_equals(v);
                        if escaped_v != v {
                            changed = true;
                        }
                        out.push_str(&escaped_v);
                    } else {
                        out.push_str(v);
                    }
                } else {
                    out.push_str(tok);
                }
            } else {
                let escaped_tok = escape_all_unescaped_cef_equals(tok);
                if escaped_tok != tok {
                    changed = true;
                }
                out.push_str(&escaped_tok);
            }
        } else {
            out.push_str(tok);
        }
        if !tok.is_empty() {
            prev_comma = tok.ends_with(',');
        }
    }

    if changed {
        std::borrow::Cow::Owned(out)
    } else {
        std::borrow::Cow::Borrowed(cef)
    }
}

fn attach_syslog_prefix_meta(raw_line: &str, start: usize, obj: &mut JsonMap<String, JsonValue>) {
    if start == 0 {
        return;
    }
    static RE_PRI: OnceLock<Regex> = OnceLock::new();
    let re_pri =
        RE_PRI.get_or_init(|| Regex::new(r"^<\d{1,3}>(?:\d+\s+)?").expect("valid pri regex"));
    static RE_CEF_PRE: OnceLock<Regex> = OnceLock::new();
    let re_pre = RE_CEF_PRE.get_or_init(|| {
        Regex::new(
            r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+(?:\d{4}\s+)?\d{2}:\d{2}:\d{2}(?:\.\d+)?)(?:\s+(?P<hostname>[A-Za-z0-9_.\-]+))?",
        )
        .expect("valid cef/leef prefix regex")
    });
    let raw_pre = raw_line[..start].trim();
    let cleaned = re_pri.replace(raw_pre, "");
    if let Some(caps) = re_pre.captures(cleaned.trim()) {
        let has_ts = obj.contains_key("timestamp")
            || obj.contains_key("rt")
            || obj.contains_key("deviceReceiptTime")
            || obj.contains_key("devTime");
        if !has_ts {
            if let Some(ts) = caps.name("timestamp") {
                obj.insert(
                    "timestamp".to_string(),
                    JsonValue::String(ts.as_str().to_string()),
                );
            }
        }
        let has_host =
            obj.contains_key("hostname") || obj.contains_key("dvchost") || obj.contains_key("devName");
        if !has_host {
            if let Some(h) = caps.name("hostname") {
                let hs = h.as_str();
                if !hs.is_empty() && !hs.ends_with(':') {
                    obj.insert("hostname".to_string(), JsonValue::String(hs.to_string()));
                }
            }
        }
    }
}

fn enrich_cef_leef_prefix_meta_single(
    raw_line: &str,
    format: &DetectedFormat,
    obj: &mut JsonMap<String, JsonValue>,
) {
    let start = match format {
        DetectedFormat::Cef => find_cef_start(raw_line),
        DetectedFormat::Leef => find_leef_start(raw_line),
        _ => None,
    };
    if let Some(pos) = start.filter(|&p| p > 0) {
        attach_syslog_prefix_meta(raw_line, pos, obj);
    }
}

/// Parse a CEF line starting at `CEF:`, and when a syslog prefix precedes `CEF:`
/// (e.g. `<131>Sep 19 13:53:34 gw-01 ASM:CEF:0|...`), preserve the prefix `timestamp`
/// and `hostname` if the CEF payload does not already carry them.
fn parse_cef_line_with_prefix(
    s: &str,
    cef_probe: &vrl::compiler::Program,
) -> Option<JsonMap<String, JsonValue>> {
    let start = find_cef_start(s)?;
    let slice = &s[start..];
    let with_prefix: std::borrow::Cow<'_, str> = if let Some(rest) = slice.strip_prefix("CEF:") {
        let rest_trim = rest.trim_start();
        if rest_trim.len() == rest.len() {
            std::borrow::Cow::Borrowed(slice)
        } else {
            std::borrow::Cow::Owned(format!("CEF:{rest_trim}"))
        }
    } else {
        std::borrow::Cow::Owned(format!("CEF:{slice}"))
    };
    let sanitized = sanitize_cef_unescaped_equals(&with_prefix);
    let mut obj = run_vrl_probe_object(cef_probe, &sanitized)?;
    attach_syslog_prefix_meta(s, start, &mut obj);
    Some(obj)
}

fn find_leef_start(s: &str) -> Option<usize> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"LEEF:\d+(?:\.\d+)?\|").expect("valid leef regex"));
    re.find(s).map(|m| m.start())
}

fn parse_leef_line(line: &str) -> Option<JsonMap<String, JsonValue>> {
    let start = find_leef_start(line)?;
    let rest = &line[start..];
    // LEEF:1.0|Vendor|Product|Version|EventID|ext...
    // LEEF:2.0|Vendor|Product|Version|EventID|[delim|]ext...
    let mut parts: Vec<&str> = Vec::with_capacity(7);
    let mut remaining = rest;
    for _ in 0..5 {
        let pipe = remaining.find('|')?;
        parts.push(&remaining[..pipe]);
        remaining = &remaining[pipe + 1..];
    }

    let version = parts[0].strip_prefix("LEEF:")?;
    let mut out = JsonMap::new();
    out.insert(
        "leef_version".to_string(),
        JsonValue::String(version.to_string()),
    );
    out.insert(
        "vendor".to_string(),
        JsonValue::String(parts[1].to_string()),
    );
    out.insert(
        "product".to_string(),
        JsonValue::String(parts[2].to_string()),
    );
    out.insert(
        "product_version".to_string(),
        JsonValue::String(parts[3].to_string()),
    );
    out.insert(
        "event_id".to_string(),
        JsonValue::String(parts[4].to_string()),
    );

    let mut delimiter = '\t';
    let mut ext = remaining;
    if version.starts_with('2') {
        if let Some(after_double_pipe) = remaining.strip_prefix("||") {
            // Custom delimiter IS `|` (`LEEF:2.0|v|p|ver|eid|||k=v|k2=v2`)
            delimiter = '|';
            ext = after_double_pipe;
        } else if let Some(pipe) = remaining.find('|') {
            let delim_token = &remaining[..pipe];
            if delim_token.len() == 1 {
                delimiter = delim_token.chars().next().unwrap_or('\t');
                ext = &remaining[pipe + 1..];
            } else if let Some(hex) = delim_token
                .strip_prefix("0x")
                .or_else(|| delim_token.strip_prefix("0X"))
                .or_else(|| delim_token.strip_prefix('x'))
            {
                if let Ok(byte) = u8::from_str_radix(hex, 16) {
                    delimiter = byte as char;
                    ext = &remaining[pipe + 1..];
                }
            }
        }
    }

    let ext_trimmed = ext.trim();
    if !ext_trimmed.is_empty() {
        let probes = vrl_probes();
        let mut parsed_tab = false;
        if delimiter == '\t' {
            if let Some(kv) = run_vrl_probe_object(probes.kv_tab(), ext_trimmed) {
                for (k, v) in kv {
                    out.insert(k, v);
                }
                parsed_tab = true;
            }
        }
        if !parsed_tab {
            // Fallback delimiter splitter for custom LEEF 2.0 delimiters (e.g. `^`, `,`, `;`)
            for pair in ext_trimmed.split(delimiter) {
                if let Some((k, v)) = pair.split_once('=') {
                    let key = k.trim();
                    if is_valid_kv_identifier(key) {
                        out.insert(key.to_string(), JsonValue::String(v.trim().to_string()));
                    }
                }
            }
        }
    }

    attach_syslog_prefix_meta(line, start, &mut out);
    Some(out)
}

fn is_valid_kv_identifier(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn probe_apache_error_line(line: &str) -> Option<JsonMap<String, JsonValue>> {
    let trimmed = line.trim();
    if !trimmed.starts_with('[') || trimmed.contains('\n') || trimmed.contains('\r') {
        return None;
    }

    let probes = vrl_probes();
    let mut obj = if let Some(parsed) = run_vrl_probe_object(probes.apache_error(), trimmed) {
        parsed
    } else {
        parse_apache_error_fallback(trimmed)?
    };

    // Extract bracketed `[key "val"]` attributes (e.g. ModSecurity / Apache module tags)
    // from `message` without overwriting existing Apache header fields.
    if let Some(msg) = obj
        .get("message")
        .and_then(JsonValue::as_str)
        .map(str::to_string)
    {
        extract_bracketed_kv_pairs(&msg, &mut obj);
    }

    Some(obj)
}

fn parse_apache_error_fallback(line: &str) -> Option<JsonMap<String, JsonValue>> {
    static RE_APACHE_ERR: OnceLock<Regex> = OnceLock::new();
    let re = RE_APACHE_ERR.get_or_init(|| {
        Regex::new(
            r"^\[(?P<timestamp>(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+\d{4}|\d{2}/(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)/\d{4}:\d{2}:\d{2}:\d{2}\s+[+-]\d{4})\]\s+\[(?:(?P<module>[A-Za-z0-9_.-]*):)?(?P<severity>[A-Za-z0-9_]+)\](?:\s+\[pid\s+(?P<pid>\d+)(?::tid\s+(?P<tid>\d+))?\])?(?:\s+(?P<os_err>\(\d+\)[^\[\n]+?))?(?:\s+\[client\s+(?P<client>[^\]]+)\])?(?:\s+\[client\s+[^\]]+\])*(?:\s+(?P<message>.*))?$",
        )
        .expect("valid apache error regex")
    });

    let caps = re.captures(line)?;
    let mut map = JsonMap::new();

    if let Some(m) = caps.name("timestamp").map(|m| m.as_str().trim()).filter(|s| !s.is_empty()) {
        map.insert("timestamp".to_string(), JsonValue::String(m.to_string()));
    }
    if let Some(m) = caps.name("module").map(|m| m.as_str().trim()).filter(|s| !s.is_empty()) {
        map.insert("module".to_string(), JsonValue::String(m.to_string()));
    }
    if let Some(m) = caps.name("severity").map(|m| m.as_str().trim()).filter(|s| !s.is_empty()) {
        map.insert("severity".to_string(), JsonValue::String(m.to_string()));
    }
    if let Some(m) = caps.name("pid").map(|m| m.as_str().trim()).filter(|s| !s.is_empty()) {
        if let Ok(n) = m.parse::<i64>() {
            map.insert("pid".to_string(), JsonValue::Number(JsonNumber::from(n)));
        } else {
            map.insert("pid".to_string(), JsonValue::String(m.to_string()));
        }
    }
    if let Some(m) = caps.name("tid").map(|m| m.as_str().trim()).filter(|s| !s.is_empty()) {
        if let Ok(n) = m.parse::<i64>() {
            map.insert("tid".to_string(), JsonValue::Number(JsonNumber::from(n)));
        } else {
            map.insert("tid".to_string(), JsonValue::String(m.to_string()));
        }
    }
    if let Some(raw_cli) = caps.name("client").map(|m| m.as_str().trim()).filter(|s| !s.is_empty()) {
        if raw_cli.parse::<IpAddr>().is_ok() {
            map.insert("client".to_string(), JsonValue::String(raw_cli.to_string()));
        } else if let Some((host, port)) = split_apache_client_host_port(raw_cli) {
            map.insert("client".to_string(), JsonValue::String(host.to_string()));
            map.insert("port".to_string(), JsonValue::Number(JsonNumber::from(port)));
        } else {
            map.insert("client".to_string(), JsonValue::String(raw_cli.to_string()));
        }
    }

    let os_err = caps
        .name("os_err")
        .map(|m| m.as_str().trim())
        .filter(|s| !s.is_empty());
    let msg = caps
        .name("message")
        .map(|m| m.as_str().trim())
        .filter(|s| !s.is_empty());
    match (os_err, msg) {
        (Some(o), Some(m)) => {
            map.insert("message".to_string(), JsonValue::String(format!("{o} {m}")));
        }
        (None, Some(m)) => {
            map.insert("message".to_string(), JsonValue::String(m.to_string()));
        }
        (Some(o), None) => {
            map.insert("message".to_string(), JsonValue::String(o.to_string()));
        }
        (None, None) => {}
    }

    if map.is_empty() {
        None
    } else {
        Some(map)
    }
}

fn split_apache_client_host_port(raw: &str) -> Option<(&str, i64)> {
    let (host_part, port_str) = raw.rsplit_once(':')?;
    let port = port_str.parse::<i64>().ok()?;
    if !(0..=65535).contains(&port) {
        return None;
    }
    let host = host_part
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_part);
    if host.parse::<IpAddr>().is_ok() {
        Some((host, port))
    } else {
        None
    }
}

fn extract_bracketed_kv_pairs(msg: &str, out: &mut JsonMap<String, JsonValue>) {
    if !msg.contains('[') {
        return;
    }
    static RE_BRACKET_KV: OnceLock<Regex> = OnceLock::new();
    let re = RE_BRACKET_KV.get_or_init(|| {
        Regex::new(r#"\[(?P<k>[A-Za-z][A-Za-z0-9_.-]{0,47})\s+"(?P<v>(?:\\.|[^"\\])*)"\]"#)
            .expect("valid bracketed kv regex")
    });
    for caps in re.captures_iter(msg) {
        if let (Some(k), Some(v)) = (caps.name("k"), caps.name("v")) {
            let key = k.as_str();
            if !out.contains_key(key) {
                out.insert(key.to_string(), JsonValue::String(v.as_str().to_string()));
            }
        }
    }
}

/// Count unquoted whitespace-separated tokens (ignoring bare `|` delimiters) that do NOT carry
/// a `key=value` assignment, used to prevent English prose containing incidental `=` tokens from
/// being misclassified as structured KeyValue telemetry.
fn count_unquoted_non_kv_tokens(s: &str) -> usize {
    // Strip common trailing KV prose clauses (e.g. Meraki `request: GET https://...`,
    // `message: ...`, `pattern: ...`) that `emit_lenient_kv_parse` peels into `_kv_extra`.
    let mut work = s;
    for marker in [" request: ", " message: ", " pattern: "] {
        if let Some(pos) = work.find(marker) {
            if work[..pos].contains('=') {
                work = &work[..pos];
            }
        }
    }
    let mut count = 0usize;
    let bytes = work.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        while i < n && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= n {
            break;
        }
        let start = i;
        let mut quote_ch: Option<u8> = None;
        let mut has_eq = false;
        while i < n {
            let b = bytes[i];
            if let Some(q) = quote_ch {
                if b == b'\\' && i + 1 < n && bytes[i + 1] == q {
                    i += 2;
                    continue;
                }
                if b == q {
                    quote_ch = None;
                }
                i += 1;
            } else if b.is_ascii_whitespace() {
                break;
            } else {
                if b == b'"' || (b == b'\'' && has_eq) {
                    quote_ch = Some(b);
                } else if b == b'=' {
                    has_eq = true;
                }
                i += 1;
            }
        }
        let tok = &work[start..i];
        if !has_eq && tok != "|" {
            count += 1;
        }
    }
    count
}

fn probe_valid_kv(line: &str) -> Option<JsonMap<String, JsonValue>> {
    probe_valid_kv_inner(line, false)
}

fn probe_valid_kv_strict(line: &str) -> Option<JsonMap<String, JsonValue>> {
    if line.contains('\n') || line.contains('\r') {
        return None;
    }
    if line.bytes().filter(|&b| b == b'=').count() < 3 {
        return None;
    }
    if line.contains("\"HTTP/") || line.contains(" HTTP/1.") || line.contains(" HTTP/2") {
        return None;
    }
    let probes = vrl_probes();
    let obj = run_vrl_probe_object(probes.kv_space(), line)?;
    if obj.len() < 3 {
        return None;
    }
    let mut valid_pairs = 0usize;
    for (k, v) in &obj {
        if !is_valid_kv_identifier(k) || matches!(v, JsonValue::Bool(true)) {
            return None;
        }
        valid_pairs += 1;
    }
    if valid_pairs >= 3 {
        Some(obj)
    } else {
        None
    }
}

fn is_cef_or_leef_payload(s: &str) -> bool {
    if s.starts_with("CEF:") || s.starts_with("LEEF:") || find_cef_start(s).is_some() {
        return true;
    }
    static RE_CEF_LEEF: OnceLock<Regex> = OnceLock::new();
    let re = RE_CEF_LEEF.get_or_init(|| {
        Regex::new(r"(?:^|[\s:])(?:CEF|LEEF):\d").expect("valid cef/leef guard regex")
    });
    re.is_match(s)
}

fn parse_delimited_row_fields(line: &str, delim: char) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' && cur.is_empty() {
            in_quotes = true;
        } else if c == delim {
            fields.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    fields.push(cur);
    fields
}

fn is_valid_syslog_delimited_cols(cols: &[String], check_first_cell_prose: bool) -> bool {
    if !(6..=128).contains(&cols.len()) {
        return false;
    }
    if count_csv_data_like_cells(cols) < 2 {
        return false;
    }
    let mut non_empty = 0usize;
    let mut total_words = 0usize;
    for (idx, cell) in cols.iter().enumerate() {
        let trimmed = cell.trim();
        if check_first_cell_prose
            && idx == 0
            && !trimmed.is_empty()
            && trimmed.split_whitespace().count() > 6
        {
            return false;
        }
        if !trimmed.is_empty() && trimmed != "-" {
            non_empty += 1;
            total_words += trimmed.split_whitespace().count();
        }
    }
    non_empty >= 2 && total_words <= non_empty.saturating_mul(5)
}

fn insert_syslog_delimited_cols(obj: &mut JsonMap<String, JsonValue>, cols: Vec<String>) {
    for (idx, val) in cols.into_iter().enumerate() {
        let trimmed = val.trim();
        if !trimmed.is_empty() && trimmed != "-" {
            let key = format!("col_{idx}");
            if !obj.contains_key(&key) {
                obj.insert(key, JsonValue::String(trimmed.to_string()));
            }
        }
    }
}

/// Extract structured inline KV or delimited positional fields from a syslog `message` body:
/// 1. Colon-quoted KV (`key:"value"`, e.g. Check Point RFC 5424 `[time:"..."; action:"Drop"; src:"..."; ...]`)
///    checked first so `=` inside X.509 DNs (`originsicname:"CN=fw,O=corp"`) is never misparsed as `=`.
/// 2. Standard `key=val` KV (e.g. Dovecot `user=<...>, method=PLAIN, rip=..., lip=...` or Asterisk
///    `SecurityEvent="...", RemoteAddress="..."`).
/// 3. Delimited positional telemetry payloads: Tab (`\t`), Pipe (`|`, non-CEF/LEEF),
///    Semicolon (`;`, non-colon-quoted-KV), and Comma CSV (`,`).
/// 4. Space-delimited quoted W3C ELFF / proxy telemetry.
/// Never overwrites existing syslog header fields.
fn enrich_syslog_inline_kv(mut obj: JsonMap<String, JsonValue>, raw_line: &str) -> JsonMap<String, JsonValue> {
    let msg_owned = obj
        .get("message")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let msg = msg_owned.as_str();

    // 1. Colon-quoted KV (`key:"value"` or Oracle `KEY:[len] "value"` inside bracketed or semicolon/space-separated bodies).
    //    Check `msg` first, then fall back to `raw_line` because VRL `parse_syslog` silently
    //    discards non-RFC5424 `[key:"value"; ...]` SD blocks (e.g. Check Point Log Exporter),
    //    leaving `message` empty!
    let colon_haystack = if msg.contains(":\"") || msg.contains(":[") {
        Some(msg)
    } else if raw_line.contains(":\"") || raw_line.contains(":[") {
        Some(raw_line)
    } else {
        None
    };
    if let Some(haystack) = colon_haystack {
        static RE_COLON_QUOTED_KV: OnceLock<Regex> = OnceLock::new();
        let re_colon = RE_COLON_QUOTED_KV.get_or_init(|| {
            Regex::new(
                r#"(?:^|[\[\s;,])(?P<k>[A-Za-z_][A-Za-z0-9_.$ -]{0,47}?):(?:\[\d+\])?\s*"(?P<qv>(?:\\.|[^"\\])*)""#,
            )
            .expect("valid syslog colon-quoted kv regex")
        });
        let mut extracted: Vec<(String, String)> = Vec::new();
        let mut seen_keys: HashSet<String> = HashSet::new();
        for caps in re_colon.captures_iter(haystack) {
            let Some(km) = caps.name("k") else { continue };
            let key = km.as_str().trim();
            if key.contains(' ') || !is_valid_kv_identifier(&key.replace('$', "_")) {
                continue;
            }
            let Some(qv) = caps.name("qv") else { continue };
            let val = qv.as_str().replace("\\\"", "\"").replace("\\\\", "\\");
            let norm_key = key.replace('$', "_");
            if !val.is_empty() && seen_keys.insert(norm_key.clone()) {
                extracted.push((norm_key, val));
            }
        }
        if extracted.len() >= 3 {
            for (k, v) in extracted {
                if !obj.contains_key(&k) {
                    obj.insert(k, JsonValue::String(v));
                }
            }
            return obj;
        }
    }

    // 1b. Universal MTA / Postfix / Sendmail embedded KV + SMTP envelope extractor inside syslog.
    //     Checked before generic Step 2 `key=val` so 3+-pair MTA envelope lines (`from=<...>, size=..., nrcpt=...`)
    //     and 0-1-pair SMTP connect lines (`connect from host[ip]`, `client=host[ip]`) emit uniform
    //     `queue_id`, `src_ip`/`dst_ip`, and `event_type` (`email_activity` vs `smtp_connect`).
    let msg_trim = msg.trim();
    if !msg_trim.is_empty()
        && (msg_trim.contains("from=<")
            || msg_trim.contains("to=<")
            || msg_trim.contains("relay=")
            || msg_trim.contains("nrcpt")
            || msg_trim.starts_with("connect from ")
            || (msg_trim.contains("client=") && msg_trim.contains('[')))
    {
        let mut extracted_any = false;
        static RE_MTA_QID: OnceLock<Regex> = OnceLock::new();
        let re_qid = RE_MTA_QID.get_or_init(|| {
            Regex::new(r"^(?P<qid>[A-Za-z0-9]{6,16}):\s+").expect("valid mta qid regex")
        });
        if let Some(caps) = re_qid.captures(msg_trim) {
            if let Some(m) = caps.name("qid") {
                let q = m.as_str();
                if !q.eq_ignore_ascii_case("NOQUEUE") && !obj.contains_key("queue_id") {
                    obj.insert("queue_id".to_string(), JsonValue::String(q.to_string()));
                    extracted_any = true;
                }
            }
        }
        static RE_MTA_KV: OnceLock<Regex> = OnceLock::new();
        let re_mkv = RE_MTA_KV.get_or_init(|| {
            Regex::new(
                r#"(?:^|[\s,;])(?P<k>[A-Za-z_][A-Za-z0-9_.-]{0,47})=(?:"(?P<qv>(?:\\.|[^"\\])*)"|(?P<uv>[^\s,;]+))"#,
            )
            .expect("valid mta kv regex")
        });
        for caps in re_mkv.captures_iter(msg_trim) {
            let Some(km) = caps.name("k") else { continue };
            let key = km.as_str();
            if !is_valid_kv_identifier(key) {
                continue;
            }
            let val = if let Some(qv) = caps.name("qv") {
                qv.as_str().replace("\\\"", "\"").replace("\\\\", "\\")
            } else if let Some(uv) = caps.name("uv") {
                let mut s = uv.as_str().trim_end_matches([',', ';']);
                if s.starts_with('<') && s.ends_with('>') && s.len() >= 3 && !s.contains(' ') {
                    s = &s[1..s.len() - 1];
                }
                s.to_string()
            } else {
                continue;
            };
            if !val.is_empty() && !obj.contains_key(key) {
                obj.insert(key.to_string(), JsonValue::String(val));
                extracted_any = true;
            }
        }
        static RE_MTA_SRC: OnceLock<Regex> = OnceLock::new();
        let re_msrc = RE_MTA_SRC.get_or_init(|| {
            Regex::new(r"(?:connect from |from |client=)(?P<sh>[^\s\[]+)\[(?P<sip>[0-9a-fA-F.:]+)\]")
                .expect("valid mta src regex")
        });
        if let Some(caps) = re_msrc.captures(msg_trim) {
            if let Some(sip) = caps.name("sip") {
                if !obj.contains_key("src_ip") {
                    obj.insert("src_ip".to_string(), JsonValue::String(sip.as_str().to_string()));
                    extracted_any = true;
                }
            }
            if let Some(sh) = caps.name("sh") {
                let h = sh.as_str();
                if !h.eq_ignore_ascii_case("unknown")
                    && h.parse::<IpAddr>().is_err()
                    && !obj.contains_key("src_hostname")
                {
                    obj.insert("src_hostname".to_string(), JsonValue::String(h.to_string()));
                    extracted_any = true;
                }
            }
        }
        static RE_MTA_RELAY: OnceLock<Regex> = OnceLock::new();
        let re_mrel = RE_MTA_RELAY.get_or_init(|| {
            Regex::new(r"relay=(?P<rh>[^\s\[]+)\s*\[(?P<rip>[0-9a-fA-F.:]+)\](?::(?P<rport>\d+))?")
                .expect("valid mta relay regex")
        });
        if let Some(caps) = re_mrel.captures(msg_trim) {
            if let Some(rip) = caps.name("rip") {
                if !obj.contains_key("dst_ip") {
                    obj.insert("dst_ip".to_string(), JsonValue::String(rip.as_str().to_string()));
                    extracted_any = true;
                }
            }
            if let Some(rport) = caps.name("rport") {
                if !obj.contains_key("dst_port") {
                    obj.insert("dst_port".to_string(), JsonValue::String(rport.as_str().to_string()));
                    extracted_any = true;
                }
            }
        }
        if extracted_any {
            if !obj.contains_key("event_type") {
                let et = if obj.contains_key("from") || obj.contains_key("to") {
                    "email_activity"
                } else {
                    "smtp_connect"
                };
                obj.insert("event_type".to_string(), JsonValue::String(et.to_string()));
            }
            if msg_trim.contains("reject:") && !obj.contains_key("action") {
                obj.insert("action".to_string(), JsonValue::String("reject".to_string()));
            }
            return obj;
        }
    }

    // 2. Standard `key=val` inline KV (space, comma, semicolon, pipe, or bracketed SD-less
    //    `[key="val" ...]` — e.g. Dovecot, Asterisk, Aruba WLC, Barracuda CloudGen, Veeam/NXLog).
    //    Skip Access Manager / SSO lines (`AuthAccept`/`AuthReject`/`AzAccept`/`AzReject ...`)
    //    so Step 7h-7 parses their positional user/IP/URL instead of only trailing bracket KVs.
    //    Fall back to `raw_line` when `msg` has no `=` because VRL `parse_syslog` discards
    //    SD-less RFC5424 `[k="v" ...]` blocks, leaving `message` empty!
    let is_sso_access_line = msg_trim.starts_with("AuthAccept ")
        || msg_trim.starts_with("AuthReject ")
        || msg_trim.starts_with("AzAccept ")
        || msg_trim.starts_with("AzReject ")
        || msg_trim.starts_with("ValidateAccept ")
        || msg_trim.starts_with("ValidateReject ")
        || msg_trim.contains("DHCP4_")
        || msg_trim.contains("DHCP6_");
    let kv_haystack = if is_sso_access_line {
        None
    } else if msg.bytes().filter(|&b| b == b'=').count() >= 3 {
        Some(msg)
    } else if obj.len() <= 8
        && raw_line.contains('[')
        && raw_line.contains("=\"")
        && raw_line.bytes().filter(|&b| b == b'=').count() >= 3
    {
        Some(raw_line)
    } else {
        None
    };
    if let Some(kv_src) = kv_haystack {
        static RE_INLINE_KV: OnceLock<Regex> = OnceLock::new();
        let re = RE_INLINE_KV.get_or_init(|| {
            Regex::new(
                r#"(?:^|[\[\s,;|])(?P<k>[A-Za-z_][A-Za-z0-9_.-]{0,47})=(?:"(?P<qv>(?:\\.|[^"\\])*)"|(?P<uv>[^\s,;|\]]+))"#,
            )
            .expect("valid syslog inline kv regex")
        });
        let mut extracted: Vec<(String, String)> = Vec::new();
        let mut seen_keys: HashSet<String> = HashSet::new();
        for caps in re.captures_iter(kv_src) {
            let Some(km) = caps.name("k") else { continue };
            let key = km.as_str();
            if !is_valid_kv_identifier(key) {
                continue;
            }
            let val = if let Some(qv) = caps.name("qv") {
                qv.as_str().replace("\\\"", "\"").replace("\\\\", "\\")
            } else if let Some(uv) = caps.name("uv") {
                let mut s = uv.as_str().trim_end_matches([',', ';', ']']);
                if s.starts_with('<') && s.ends_with('>') && s.len() >= 3 && !s.contains(' ') {
                    s = &s[1..s.len() - 1];
                }
                s.to_string()
            } else {
                continue;
            };
            if !val.is_empty() && seen_keys.insert(key.to_string()) {
                extracted.push((key.to_string(), val));
            }
        }
        if extracted.len() >= 3 {
            for (k, v) in extracted {
                if !obj.contains_key(&k) {
                    obj.insert(k, JsonValue::String(v));
                }
            }
            // Allow VMware ESXi `[Originator@6876 sub=... opID=...] Event ... User root@ip` to
            // ALSO run Step 7e so both structured header KVs and `user`/`src_ip` are extracted.
            if !msg_trim.contains("[Originator@") {
                return obj;
            }
        }
    }

    // 2b. Comma-delimited `Key: Value` inline KV inside syslog `message`
    //     (e.g. Cisco FTD/Firepower `%FTD-6-430002: EventPriority: Low, SrcIP: ..., DstIP: ...`,
    //     Symantec SEP `Site: X,Server: Y,Domain: Z,Virus found,IP Address: ...,Risk name: ...`,
    //     Cisco WSA, Meraki/Proofpoint/cloud alert text). Checked BEFORE Step 3d CSV so named
    //     `Key: Value` streams preserve their semantic keys instead of becoming `col_0..col_N`.
    if !msg_trim.is_empty()
        && !msg_trim.contains(":\"")
        && !msg_trim.contains("[Classification:")
        && msg_trim.contains(": ")
        && msg_trim.contains(',')
    {
        static RE_LEAD_CISCO_TAG: OnceLock<Regex> = OnceLock::new();
        let re_lead = RE_LEAD_CISCO_TAG.get_or_init(|| {
            Regex::new(r"^%[A-Za-z0-9_.-]+:\s+").expect("valid leading cisco tag regex")
        });
        let kv_body = re_lead.replace(msg_trim, "");
        static RE_COMMA_COLON_KV: OnceLock<Regex> = OnceLock::new();
        let re_cckv = RE_COMMA_COLON_KV.get_or_init(|| {
            Regex::new(r"(?:^|,\s*)(?P<k>[A-Za-z][A-Za-z0-9_.-]{0,30}(?:\s[A-Za-z0-9_.-]{1,20})?):\s+(?P<v>[^,]+)")
                .expect("valid comma colon kv regex")
        });
        let mut extracted: Vec<(String, String)> = Vec::new();
        let mut seen_keys: HashSet<String> = HashSet::new();
        for caps in re_cckv.captures_iter(kv_body.as_ref()) {
            let Some(km) = caps.name("k") else { continue };
            let raw_key = km.as_str().trim();
            let key_owned = raw_key.replace(' ', "_");
            let key = key_owned.as_str();
            if !is_valid_kv_identifier(key)
                || matches!(
                    key.to_ascii_lowercase().as_str(),
                    "http" | "https" | "ftp" | "tcp" | "udp" | "client" | "query" | "response"
                )
            {
                continue;
            }
            let Some(vm) = caps.name("v") else { continue };
            let mut val = vm.as_str().trim();
            if val.starts_with('(') && val.ends_with(')') && val.len() >= 3 && !val.contains(' ') {
                val = &val[1..val.len() - 1];
            }
            if !val.is_empty() && seen_keys.insert(key.to_string()) {
                extracted.push((key.to_string(), val.to_string()));
            }
        }
        if extracted.len() >= 4 {
            for (k, v) in extracted {
                if !obj.contains_key(&k) {
                    obj.insert(k, JsonValue::String(v));
                }
            }
            // Capture any bare file path segment (e.g. Symantec SEP trailing `C:\Users\...\file.exe`)
            if !obj.contains_key("file_path") {
                for seg in kv_body.split(',') {
                    let st = seg.trim();
                    if (st.len() >= 4
                        && st.as_bytes()[0].is_ascii_alphabetic()
                        && st.as_bytes()[1] == b':'
                        && st.as_bytes()[2] == b'\\')
                        || (st.starts_with('/') && st.len() >= 3 && !st.contains(": "))
                    {
                        obj.insert("file_path".to_string(), JsonValue::String(st.to_string()));
                        break;
                    }
                }
            }
            return obj;
        }
    }

    // 2c. Dash-separated `Key Value` inline KV after ` : ` (e.g. Citrix NetScaler ADC `0-PPE-0 : default SSLVPN ... : User alice - Client_ip 203.0.113.10 - Nat_ip ... - Vserver ...`).
    if !msg_trim.is_empty() && msg_trim.contains(" : ") && msg_trim.contains(" - ") {
        let body = msg_trim.rsplit_once(" : ").map(|(_, b)| b).unwrap_or(msg_trim);
        let segs: Vec<&str> = body.split(" - ").collect();
        if segs.len() >= 3 {
            static RE_DASH_KV: OnceLock<Regex> = OnceLock::new();
            let re_dkv = RE_DASH_KV.get_or_init(|| {
                Regex::new(r"^(?P<k>[A-Za-z][A-Za-z0-9_.-]{1,40}):?\s+(?P<v>.+)$")
                    .expect("valid dash kv regex")
            });
            let mut extracted: Vec<(String, String)> = Vec::new();
            let mut seen_keys: HashSet<String> = HashSet::new();
            for seg in segs {
                let st = seg.trim();
                if let Some(caps) = re_dkv.captures(st) {
                    let Some(km) = caps.name("k") else { continue };
                    let Some(vm) = caps.name("v") else { continue };
                    let k = km.as_str();
                    let v = vm.as_str().trim().trim_matches('"');
                    if is_valid_kv_identifier(k) && !v.is_empty() && seen_keys.insert(k.to_string()) {
                        extracted.push((k.to_string(), v.to_string()));
                    }
                }
            }
            if extracted.len() >= 3 {
                for (k, v) in extracted {
                    if !obj.contains_key(&k) {
                        obj.insert(k, JsonValue::String(v));
                    }
                }
                return obj;
            }
        }
    }

    // 2d. Parenthesized `KEY(VALUE)` inline KV (e.g. IBM z/OS RACF / ACF2 / TopSecret mainframe syslog
    //     `ICH408I USER(ALICE) GROUP(SYSPROG) CL(DATASET) VOL(PRD001) ...`).
    if !msg_trim.is_empty() && msg_trim.matches('(').count() >= 3 && msg_trim.contains(')') {
        static RE_PAREN_KV: OnceLock<Regex> = OnceLock::new();
        let re_pkv = RE_PAREN_KV.get_or_init(|| {
            Regex::new(r"\b(?P<k>[A-Z][A-Z0-9_]{1,24})\((?P<v>[^()]{1,64})\)")
                .expect("valid paren kv regex")
        });
        let mut extracted: Vec<(String, String)> = Vec::new();
        let mut seen_keys: HashSet<String> = HashSet::new();
        for caps in re_pkv.captures_iter(msg_trim) {
            let Some(km) = caps.name("k") else { continue };
            let Some(vm) = caps.name("v") else { continue };
            let k = km.as_str().to_ascii_lowercase();
            let v = vm.as_str().trim();
            if !v.is_empty() && seen_keys.insert(k.clone()) {
                extracted.push((k, v.to_string()));
            }
        }
        if extracted.len() >= 3 {
            for (k, v) in extracted {
                if !obj.contains_key(&k) {
                    obj.insert(k, JsonValue::String(v));
                }
            }
            static RE_FROM_IP: OnceLock<Regex> = OnceLock::new();
            let re_fip = RE_FROM_IP.get_or_init(|| {
                Regex::new(r"(?i)\bFROM\s+IP\s+(?P<ip>[0-9a-fA-F.:]+)")
                    .expect("valid from ip regex")
            });
            if let Some(c) = re_fip.captures(msg_trim) {
                if let Some(ip) = c.name("ip") {
                    obj.entry("src_ip".to_string())
                        .or_insert_with(|| JsonValue::String(ip.as_str().to_string()));
                }
            }
            return obj;
        }
    }

    // 3a. Tab-separated positional telemetry payload inside syslog `message`
    //     (e.g. Zscaler NSS default TSV, Blue Coat / Squid / appliance TSV over syslog).
    if !msg.is_empty() && msg.bytes().filter(|&b| b == b'\t').count() >= 5 {
        let cols: Vec<String> = msg.split('\t').map(|c| c.trim().to_string()).collect();
        if (6..=128).contains(&cols.len()) && count_csv_data_like_cells(&cols) >= 2 {
            for (idx, val) in cols.into_iter().enumerate() {
                if !val.is_empty() {
                    let key = format!("col_{idx}");
                    if !obj.contains_key(&key) {
                        obj.insert(key, JsonValue::String(val));
                    }
                }
            }
            return obj;
        }
    }

    let msg_is_delim_candidate = !msg_trim.is_empty()
        && !msg_trim.starts_with('{')
        && !msg_trim.starts_with('[')
        && !msg_trim.starts_with('<')
        && !is_cef_or_leef_payload(msg_trim);

    // 3b. Pipe-delimited (`|`) positional telemetry payload inside syslog `message`
    //     (e.g. CyberArk/Imperva/F5/custom appliance pipe-delimited logs, excluding CEF/LEEF).
    if msg_is_delim_candidate && msg_trim.bytes().filter(|&b| b == b'|').count() >= 5 {
        let cols: Vec<String> = msg_trim.split('|').map(|c| c.trim().to_string()).collect();
        if is_valid_syslog_delimited_cols(&cols, false) {
            insert_syslog_delimited_cols(&mut obj, cols);
            return obj;
        }
    }

    // 3c. Semicolon-delimited (`;`) positional telemetry payload inside syslog `message`
    //     (excluding colon-quoted KV).
    if msg_is_delim_candidate
        && !msg_trim.contains(":\"")
        && msg_trim.bytes().filter(|&b| b == b';').count() >= 5
    {
        let cols: Vec<String> = parse_delimited_row_fields(msg_trim, ';')
            .into_iter()
            .map(|c| c.trim().to_string())
            .collect();
        if is_valid_syslog_delimited_cols(&cols, false) {
            insert_syslog_delimited_cols(&mut obj, cols);
            return obj;
        }
    }

    // 3d. Comma-delimited CSV (`,`) positional telemetry payload inside syslog `message`
    //     (e.g. syslog-wrapped CSV not unwrapped at envelope stage such as mixed RFC3164/5424
    //     or double-header syslog).
    if msg_is_delim_candidate
        && !msg_trim.contains(":\"")
        && msg_trim.bytes().filter(|&b| b == b',').count() >= 5
    {
        let cols: Vec<String> = parse_csv_row(vrl_probes().csv(), msg_trim)
            .unwrap_or_else(|| parse_delimited_row_fields(msg_trim, ','))
            .into_iter()
            .map(|c| c.trim().to_string())
            .collect();
        if is_valid_syslog_delimited_cols(&cols, true) {
            insert_syslog_delimited_cols(&mut obj, cols);
            return obj;
        }
    }

    // 4. Space/bracket/quoted positional telemetry inside syslog `message`
    //    (e.g. Broadcom Edge SWG ELFF, HAProxy HTTP/TCP, Squid Native, Varnish, Radware DefensePro, Barracuda WAF/Email).
    if !msg_trim.is_empty()
        && !msg_trim.starts_with('#')
        && !msg_trim.starts_with('[')
        && !msg_trim.contains(" -> ")
        && !msg_trim.contains(" qid ")
    {
        static RE_ELFF_DATE_PREFIX: OnceLock<Regex> = OnceLock::new();
        let re_elff_date = RE_ELFF_DATE_PREFIX.get_or_init(|| {
            Regex::new(r"^(?:\d{4}-\d{2}-\d{2}|\d{2}-\d{2}-\d{4})\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+")
                .expect("valid elff date prefix regex")
        });
        static RE_EPOCH_PREFIX: OnceLock<Regex> = OnceLock::new();
        let re_epoch = RE_EPOCH_PREFIX.get_or_init(|| {
            Regex::new(r"^\d{10}(?:\.\d+|-[A-Za-z0-9-]+(?:\[\d+\])?:)?\s+")
                .expect("valid epoch prefix regex")
        });
        static RE_IPPORT_BRACKET_PREFIX: OnceLock<Regex> = OnceLock::new();
        let re_ipb = RE_IPPORT_BRACKET_PREFIX.get_or_init(|| {
            Regex::new(r"^\d{1,3}(?:\.\d{1,3}){3}:\d+\s+\[")
                .expect("valid ip:port bracket prefix regex")
        });
        let has_elff_date = re_elff_date.is_match(msg_trim);
        let has_epoch_prefix = re_epoch.is_match(msg_trim);
        let has_ipb_prefix = re_ipb.is_match(msg_trim);
        let has_quoted_tabular = msg_trim.contains(" - ") && msg_trim.contains('"');
        if has_elff_date || has_epoch_prefix || has_ipb_prefix || has_quoted_tabular {
            static RE_QUOTED_ELFF_TOK: OnceLock<Regex> = OnceLock::new();
            let re_tok = RE_QUOTED_ELFF_TOK.get_or_init(|| {
                Regex::new(r#"(?:"(?P<q>(?:\\.|[^"\\])*)"|\[(?P<b>[^\]]*)\]|(?P<u>\S+))"#)
                    .expect("valid quoted elff token regex")
            });
            let mut cols: Vec<(bool, String)> = Vec::new();
            for caps in re_tok.captures_iter(msg_trim) {
                if let Some(q) = caps.name("q") {
                    cols.push((
                        true,
                        q.as_str().replace("\\\"", "\"").replace("\\\\", "\\"),
                    ));
                } else if let Some(b) = caps.name("b") {
                    cols.push((false, b.as_str().to_string()));
                } else if let Some(u) = caps.name("u") {
                    cols.push((false, u.as_str().to_string()));
                }
            }
            let plain_cols: Vec<String> = cols.iter().map(|(_, s)| s.clone()).collect();
            let has_ip = plain_cols
                .iter()
                .any(|c| c.parse::<IpAddr>().is_ok() || is_ip_port_or_iface(c));
            let dash_count = plain_cols.iter().filter(|c| c.as_str() == "-").count();
            let min_pos_cols = if has_ipb_prefix { 8 } else { 10 };
            let min_data_cells = if has_ipb_prefix { 2 } else { 3 };
            if (min_pos_cols..=128).contains(&cols.len())
                && has_ip
                && count_csv_data_like_cells(&plain_cols) >= min_data_cells
                && (has_elff_date || has_epoch_prefix || has_ipb_prefix || dash_count >= 2)
            {
                static RE_HTTP_REQ_LINE: OnceLock<Regex> = OnceLock::new();
                let re_req = RE_HTTP_REQ_LINE.get_or_init(|| {
                    Regex::new(
                        r"^(?P<m>GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT)\s+(?P<t>\S+)(?:\s+(?P<v>HTTP/\S+))?$",
                    )
                    .expect("valid http req line regex")
                });
                static RE_CACHE_STATUS: OnceLock<Regex> = OnceLock::new();
                let re_cstat = RE_CACHE_STATUS.get_or_init(|| {
                    Regex::new(r"^(?P<act>[A-Z][A-Z0-9_]{2,})/(?P<code>[1-5]\d\d)$")
                        .expect("valid cache status regex")
                });
                static RE_HIER_IP: OnceLock<Regex> = OnceLock::new();
                let re_hip = RE_HIER_IP.get_or_init(|| {
                    Regex::new(r"^(?P<hier>[A-Z][A-Z0-9_]{2,})/(?P<dip>\d{1,3}(?:\.\d{1,3}){3})$")
                        .expect("valid hier ip regex")
                });
                for (idx, (is_quoted, val)) in cols.into_iter().enumerate() {
                    if !val.is_empty() && val != "-" {
                        if is_quoted {
                            if let Some(rc) = re_req.captures(&val) {
                                if let Some(m) = rc.name("m") {
                                    obj.entry("http_method".to_string())
                                        .or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                                }
                                if let Some(t) = rc.name("t") {
                                    obj.entry("http_target".to_string())
                                        .or_insert_with(|| JsonValue::String(t.as_str().to_string()));
                                }
                                if let Some(v) = rc.name("v") {
                                    obj.entry("http_version".to_string())
                                        .or_insert_with(|| JsonValue::String(v.as_str().to_string()));
                                }
                            }
                        } else {
                            if let Some(sc) = re_cstat.captures(&val) {
                                if let Some(code) = sc.name("code") {
                                    obj.entry("http_status".to_string()).or_insert_with(|| {
                                        JsonValue::String(code.as_str().to_string())
                                    });
                                }
                                if let Some(act) = sc.name("act") {
                                    obj.entry("cache_action".to_string()).or_insert_with(|| {
                                        JsonValue::String(act.as_str().to_string())
                                    });
                                }
                            } else if let Some(hc) = re_hip.captures(&val) {
                                if let Some(dip) = hc.name("dip") {
                                    obj.entry("dst_ip".to_string()).or_insert_with(|| {
                                        JsonValue::String(dip.as_str().to_string())
                                    });
                                }
                            }
                        }
                        let key = format!("col_{idx}");
                        if !obj.contains_key(&key) {
                            obj.insert(key, JsonValue::String(val));
                        }
                    }
                }
                return obj;
            }
        }
    }

    // 5. Universal Snort / Suricata fast-alert IDS/IPS micro-grammar inside syslog `message`:
    //    `[gid:sid:rev] <signature> [Classification: <cls>] [Priority: <n>] {<PROTO>} <src> -> <dst>`
    if !msg_trim.is_empty() && msg_trim.contains("[Classification:") && msg_trim.contains("->") {
        static RE_IDS_FAST: OnceLock<Regex> = OnceLock::new();
        let re_ids = RE_IDS_FAST.get_or_init(|| {
            Regex::new(
                r"^\[(?P<signature_id>\d+:\d+:\d+)\]\s+(?P<signature_name>.+?)\s+\[Classification:\s*(?P<threatclassification>[^\]]+)\]\s+\[Priority:\s*(?P<priority>\d+)\]\s+\{(?P<proto>[^\}]+)\}\s+(?P<src>\S+)\s*->\s*(?P<dst>\S+)",
            )
            .expect("valid ids fast alert regex")
        });
        if let Some(caps) = re_ids.captures(msg_trim) {
            for k in [
                "signature_id",
                "signature_name",
                "threatclassification",
                "priority",
                "proto",
                "src",
                "dst",
            ] {
                if let Some(m) = caps.name(k) {
                    let v = m.as_str().trim();
                    if !v.is_empty() && !obj.contains_key(k) {
                        obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                    }
                }
            }
            return obj;
        }
    }

    // 6. Universal ISC BIND / Infoblox / BlueCat `named` DNS query, RPZ rewrite, & denial micro-grammar.
    if !msg_trim.is_empty()
        && msg_trim.contains("client ")
        && (msg_trim.contains("query") || msg_trim.contains("zone transfer") || msg_trim.contains("rpz "))
    {
        static RE_BIND_QUERY: OnceLock<Regex> = OnceLock::new();
        let re_bq = RE_BIND_QUERY.get_or_init(|| {
            Regex::new(
                r"client\s+(?:@\S+\s+)?(?P<src_ip>[0-9a-fA-F.:]+)#(?P<src_port>\d+)(?:\s+\([^)]*\))?:\s+(?:view\s+\S+:\s+)?(?:(?P<proto>UDP|TCP):\s+)?query:\s+(?P<query_name>\S+)\s+(?P<query_class>[A-Z]+)\s+(?P<query_type>[A-Z0-9]+)(?:\s+(?:response:\s+(?P<rcode>[A-Z]+)\s+[+-](?:\s+(?P<rdata>.+?))?|[+-]\S*(?:\s+\((?P<dst_ip>[0-9a-fA-F.:]+)\))?))?\s*$",
            )
            .expect("valid bind query regex")
        });
        static RE_BIND_RPZ: OnceLock<Regex> = OnceLock::new();
        let re_rpz = RE_BIND_RPZ.get_or_init(|| {
            Regex::new(
                r"client\s+(?:@\S+\s+)?(?P<src_ip>[0-9a-fA-F.:]+)#(?P<src_port>\d+)(?:\s+\([^)]*\))?:\s+(?:view\s+\S+:\s+)?rpz\s+(?P<rpz_type>\S+)\s+(?P<rcode>\S+)\s+rewrite\s+(?P<query_name>[^/\s]+)/(?P<query_type>[A-Z0-9]+)/(?P<query_class>[A-Z]+)",
            )
            .expect("valid bind rpz regex")
        });
        static RE_BIND_DENIED: OnceLock<Regex> = OnceLock::new();
        let re_bd = RE_BIND_DENIED.get_or_init(|| {
            Regex::new(
                r"client\s+(?:@\S+\s+)?(?P<src_ip>[0-9a-fA-F.:]+)#(?P<src_port>\d+)(?:\s+\([^)]*\))?:\s+(?:view\s+\S+:\s+)?(?P<action>query\s+\([^)]+\)|zone\s+transfer)\s+'(?P<query_name>[^/']+)/(?P<query_type>[^/']+)/(?P<query_class>[^']+)'\s+(?P<status>\S+)",
            )
            .expect("valid bind denied regex")
        });
        if let Some(caps) = re_bq.captures(msg_trim) {
            for k in [
                "src_ip",
                "src_port",
                "proto",
                "query_name",
                "query_class",
                "query_type",
                "rcode",
                "rdata",
                "dst_ip",
            ] {
                if let Some(m) = caps.name(k) {
                    let v = m.as_str().trim();
                    if !v.is_empty() && !obj.contains_key(k) {
                        obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                    }
                }
            }
            return obj;
        } else if let Some(caps) = re_rpz.captures(msg_trim) {
            for k in ["src_ip", "src_port", "rpz_type", "rcode", "query_name", "query_type", "query_class"] {
                if let Some(m) = caps.name(k) {
                    let v = m.as_str().trim();
                    if !v.is_empty() && !obj.contains_key(k) {
                        obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                    }
                }
            }
            obj.entry("action".to_string())
                .or_insert_with(|| JsonValue::String("rpz_rewrite".to_string()));
            return obj;
        } else if let Some(caps) = re_bd.captures(msg_trim) {
            for k in [
                "src_ip",
                "src_port",
                "action",
                "query_name",
                "query_type",
                "query_class",
                "status",
            ] {
                if let Some(m) = caps.name(k) {
                    let v = m.as_str().trim();
                    if !v.is_empty() && !obj.contains_key(k) {
                        obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                    }
                }
            }
            if caps
                .name("status")
                .is_some_and(|m| m.as_str().eq_ignore_ascii_case("denied"))
                && !obj.contains_key("rcode")
            {
                obj.insert("rcode".to_string(), JsonValue::String("REFUSED".to_string()));
            }
            return obj;
        }
    }

    // 6b. Universal Unbound & dnsmasq DNS resolver syslog micro-grammars.
    if !msg_trim.is_empty() {
        static RE_UNBOUND_DNS: OnceLock<Regex> = OnceLock::new();
        let re_ub = RE_UNBOUND_DNS.get_or_init(|| {
            Regex::new(
                r"info:\s+(?P<src_ip>[0-9a-fA-F.:]+)\s+(?P<query_name>[A-Za-z0-9_.-]+?)\.?\s+(?P<query_type>[A-Z0-9]+)\s+(?P<query_class>IN|CH|HS)\s+(?P<rcode>[A-Z]+)",
            )
            .expect("valid unbound dns regex")
        });
        static RE_DNSMASQ_DNS: OnceLock<Regex> = OnceLock::new();
        let re_dm = RE_DNSMASQ_DNS.get_or_init(|| {
            Regex::new(
                r"^(?:query\[(?P<query_type>[A-Z0-9]+)\]|(?P<action>forwarded|reply|cached))\s+(?P<query_name>\S+)\s+(?P<prep>from|to|is)\s+(?P<peer>\S+)",
            )
            .expect("valid dnsmasq dns regex")
        });
        if msg_trim.contains("info: ") {
            if let Some(caps) = re_ub.captures(msg_trim) {
                for k in ["src_ip", "query_name", "query_type", "query_class", "rcode"] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                return obj;
            }
        }
        if msg_trim.starts_with("query[")
            || msg_trim.starts_with("forwarded ")
            || msg_trim.starts_with("reply ")
            || msg_trim.starts_with("cached ")
        {
            if let Some(caps) = re_dm.captures(msg_trim) {
                if let Some(m) = caps.name("query_name") {
                    obj.entry("query_name".to_string())
                        .or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                }
                if let Some(m) = caps.name("query_type") {
                    obj.entry("query_type".to_string())
                        .or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                }
                if let Some(m) = caps.name("action") {
                    obj.entry("action".to_string())
                        .or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                }
                if let (Some(prep), Some(peer)) = (caps.name("prep"), caps.name("peer")) {
                    let pv = peer.as_str().trim();
                    match prep.as_str() {
                        "from" => {
                            obj.entry("src_ip".to_string())
                                .or_insert_with(|| JsonValue::String(pv.to_string()));
                        }
                        "to" => {
                            obj.entry("dst_ip".to_string())
                                .or_insert_with(|| JsonValue::String(pv.to_string()));
                        }
                        "is" => {
                            if pv.eq_ignore_ascii_case("NXDOMAIN")
                                || pv.eq_ignore_ascii_case("NODATA")
                                || pv.eq_ignore_ascii_case("REFUSED")
                            {
                                obj.entry("rcode".to_string())
                                    .or_insert_with(|| JsonValue::String(pv.to_ascii_uppercase()));
                            } else {
                                obj.entry("rdata".to_string())
                                    .or_insert_with(|| JsonValue::String(pv.to_string()));
                                if pv.parse::<IpAddr>().is_ok() {
                                    obj.entry("dst_ip".to_string())
                                        .or_insert_with(|| JsonValue::String(pv.to_string()));
                                }
                            }
                        }
                        _ => {}
                    }
                }
                return obj;
            }
        }
    }

    // 7. Universal ISC `dhcpd` / Infoblox DHCP, FreeRADIUS, and WatchGuard Firebox syslog micro-grammars.
    if !msg_trim.is_empty() {
        if msg_trim.starts_with("DHCP") {
            static RE_ISC_DHCPD: OnceLock<Regex> = OnceLock::new();
            let re_dhcp = RE_ISC_DHCPD.get_or_init(|| {
                Regex::new(
                    r"^(?P<dhcp_type>DHCP(?:DISCOVER|OFFER|REQUEST|ACK|NAK|RELEASE|INFORM))\s+(?:on\s+(?P<assigned_ip>[0-9a-fA-F.:]+)\s+)?(?:from|to)\s+(?P<src_mac>[0-9a-fA-F:]{11,17})(?:\s+\((?P<src_hostname>[^)]+)\))?(?:\s+via\s+(?P<relay_ip>\S+))?",
                )
                .expect("valid isc dhcpd regex")
            });
            if let Some(caps) = re_dhcp.captures(msg_trim) {
                for k in ["dhcp_type", "assigned_ip", "src_mac", "src_hostname", "relay_ip"] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                return obj;
            }
        }
        if msg_trim.contains("Login OK:") || msg_trim.contains("Login incorrect") {
            static RE_FREERADIUS: OnceLock<Regex> = OnceLock::new();
            let re_fr = RE_FREERADIUS.get_or_init(|| {
                Regex::new(
                    r"Login\s+(?P<auth_status>OK|incorrect)(?:\s+\((?P<failure_reason>[^)]+)\))?:\s+\[(?P<user>[^\]]+)\]\s+\(from client\s+(?P<nas_name>\S+)\s+port\s+(?P<nas_port>\d+)(?:\s+cli\s+(?P<calling_station_id>[^\s\)]+))?\)",
                )
                .expect("valid freeradius regex")
            });
            if let Some(caps) = re_fr.captures(msg_trim) {
                for k in [
                    "auth_status",
                    "failure_reason",
                    "user",
                    "nas_name",
                    "nas_port",
                    "calling_station_id",
                ] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                return obj;
            }
        }
        if msg_trim.contains("msg_id=\"") {
            static RE_WATCHGUARD: OnceLock<Regex> = OnceLock::new();
            let re_wg = RE_WATCHGUARD.get_or_init(|| {
                Regex::new(
                    r#"msg_id="(?P<rule_id>[^"]+)"\s+(?P<action>Allow|Deny)\s+(?P<src_zone>\S+)\s+(?P<dst_zone>\S+)\s+(?P<proto>\S+)\s+(?P<src_ip>[0-9a-fA-F.:]+)\s+(?P<dst_ip>[0-9a-fA-F.:]+)\s+(?P<src_port>\d+)\s+(?P<dst_port>\d+)"#,
                )
                .expect("valid watchguard regex")
            });
            if let Some(caps) = re_wg.captures(msg_trim) {
                for k in [
                    "rule_id",
                    "action",
                    "src_zone",
                    "dst_zone",
                    "proto",
                    "src_ip",
                    "dst_ip",
                    "src_port",
                    "dst_port",
                ] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                return obj;
            }
        }
        // 6c. Universal CoreDNS, PowerDNS Recursor, and F5 BIG-IP GTM/BIND-extended DNS syslog.
        if msg_trim.starts_with('[') && msg_trim.contains('"') {
            static RE_COREDNS: OnceLock<Regex> = OnceLock::new();
            let re_cdns = RE_COREDNS.get_or_init(|| {
                Regex::new(
                    r#"^\[(?P<log_level>[A-Z]+)\]\s+(?P<src_ip>[^\s:]+):(?P<src_port>\d+)\s+-\s+(?P<dns_id>\d+)\s+"(?P<query_type>[A-Z0-9]+)\s+(?P<query_class>[A-Z]+)\s+(?P<query_name>[^\s"]+?)\.?\s+(?P<proto>udp|tcp)\s+\d+\s+\S+\s+\d+"\s+(?P<rcode>[A-Z]+)"#,
                )
                .expect("valid coredns regex")
            });
            if let Some(caps) = re_cdns.captures(msg_trim) {
                for k in ["src_ip", "src_port", "query_type", "query_class", "query_name", "proto", "rcode"] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                return obj;
            }
        }
        if msg_trim.contains("question for '") || msg_trim.contains("answer to question '") {
            static RE_PDNS: OnceLock<Regex> = OnceLock::new();
            let re_pdns = RE_PDNS.get_or_init(|| {
                Regex::new(
                    r"(?:question for|answer to question)\s+'(?P<query_name>[^'|]+)\|(?P<query_type>[A-Z0-9]+)'(?:.*?from\s+(?P<src_ip>[^\s:]+):(?P<src_port>\d+))?(?:.*?rcode=(?P<rcode>\d+))?",
                )
                .expect("valid pdns recursor regex")
            });
            if let Some(caps) = re_pdns.captures(msg_trim) {
                for k in ["query_name", "query_type", "src_ip", "src_port", "rcode"] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                return obj;
            }
        }
        if msg_trim.contains(" qid ") && (msg_trim.contains("query:") || msg_trim.contains("response:")) {
            static RE_F5_GTM_DNS: OnceLock<Regex> = OnceLock::new();
            let re_gtm = RE_F5_GTM_DNS.get_or_init(|| {
                Regex::new(
                    r"\bqid\s+\d+\s+(?:from|to)\s+(?P<src_ip>[0-9a-fA-F.:]+)#(?P<src_port>\d+):(?:\s+\[(?P<rcode>[A-Z]+)\s+[^\]]*\])?.*?(?:query|response):\s+(?P<query_name>[^\s]+?)\.?\s+(?:\d+\s+)?(?P<query_class>IN|CH|HS)\s+(?P<query_type>[A-Z0-9]+)",
                )
                .expect("valid f5 gtm dns regex")
            });
            if let Some(caps) = re_gtm.captures(msg_trim) {
                for k in ["src_ip", "src_port", "rcode", "query_name", "query_class", "query_type"] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                return obj;
            }
        }

        // 7b. Universal MIT Kerberos / Heimdal / FreeIPA KDC syslog (`AS_REQ` / `TGS_REQ`).
        if msg_trim.starts_with("AS_REQ ") || msg_trim.starts_with("TGS_REQ ") {
            static RE_KRB5_KDC: OnceLock<Regex> = OnceLock::new();
            let re_krb = RE_KRB5_KDC.get_or_init(|| {
                Regex::new(
                    r"^(?P<auth_protocol>AS_REQ|TGS_REQ)\s+\([^\n]+?\}\)\s+(?P<src_ip>[0-9a-fA-F.:]+):\s+(?P<auth_status>[A-Z0-9_]+):\s+(?:authtime\s+\d+,\s+etypes\s+\{[^}]+\},\s+)?(?P<user>\S+)\s+for\s+(?P<service>[^,\s]+)",
                )
                .expect("valid krb5 kdc regex")
            });
            if let Some(caps) = re_krb.captures(msg_trim) {
                for k in ["auth_protocol", "src_ip", "auth_status", "user", "service"] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                return obj;
            }
        }
        // 7c. Universal OpenVPN server syslog (`[user/]ip:port TLS/VERIFY/MULTI_sva ...`).
        if msg_trim.contains("TLS")
            || msg_trim.contains("VERIFY ")
            || msg_trim.contains("MULTI_sva:")
            || msg_trim.contains("Peer Connection Initiated")
        {
            static RE_OPENVPN: OnceLock<Regex> = OnceLock::new();
            let re_ovpn = RE_OPENVPN.get_or_init(|| {
                Regex::new(
                    r"^(?:(?P<user>[A-Za-z0-9_.@-]+)/)?(?P<src>\d{1,3}(?:\.\d{1,3}){3}:\d+)\s+(?P<event_msg>.+)$",
                )
                .expect("valid openvpn regex")
            });
            if let Some(caps) = re_ovpn.captures(msg_trim) {
                if let Some(m) = caps.name("src") {
                    obj.entry("src".to_string())
                        .or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                }
                if let Some(m) = caps.name("user") {
                    obj.entry("user".to_string())
                        .or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                }
                static RE_OVPN_CN: OnceLock<Regex> = OnceLock::new();
                let re_cn = RE_OVPN_CN.get_or_init(|| {
                    Regex::new(r"(?:CN=(?P<u1>[^,\s]+)|for peer '(?P<u2>[^']+)')")
                        .expect("valid openvpn cn regex")
                });
                if let Some(c) = re_cn.captures(msg_trim) {
                    if let Some(u) = c.name("u1").or_else(|| c.name("u2")) {
                        obj.entry("user".to_string())
                            .or_insert_with(|| JsonValue::String(u.as_str().to_string()));
                    }
                }
                static RE_OVPN_IP: OnceLock<Regex> = OnceLock::new();
                let re_tip = RE_OVPN_IP.get_or_init(|| {
                    Regex::new(r"IPv4=(?P<tip>\d{1,3}(?:\.\d{1,3}){3})")
                        .expect("valid openvpn tunnel ip regex")
                });
                if let Some(c) = re_tip.captures(msg_trim) {
                    if let Some(tip) = c.name("tip") {
                        obj.entry("tunnel_ip".to_string())
                            .or_insert_with(|| JsonValue::String(tip.as_str().to_string()));
                    }
                }
                obj.entry("auth_protocol".to_string())
                    .or_insert_with(|| JsonValue::String("OpenVPN".to_string()));
                if msg_trim.contains("VERIFY OK") || msg_trim.contains("MULTI_sva:") {
                    obj.entry("auth_status".to_string())
                        .or_insert_with(|| JsonValue::String("success".to_string()));
                } else if msg_trim.contains("Error") || msg_trim.contains("ERROR") || msg_trim.contains("failed") {
                    obj.entry("auth_status".to_string())
                        .or_insert_with(|| JsonValue::String("failure".to_string()));
                }
                return obj;
            }
        }
        // 7d. Cisco ESA / IronPort Mail Gateway syslog (`ICID`/`MID` + `From:`/`To:`/`Subject`/`address`).
        if msg_trim.contains("ICID ") || msg_trim.contains("MID ") {
            let mut esa_hit = false;
            static RE_ESA_ID: OnceLock<Regex> = OnceLock::new();
            let re_eid = RE_ESA_ID.get_or_init(|| {
                Regex::new(r"(?:\bICID\s+(?P<icid>\d+)|\bMID\s+(?P<mid>\d+))")
                    .expect("valid esa id regex")
            });
            for c in re_eid.captures_iter(msg_trim) {
                if let Some(m) = c.name("icid") {
                    obj.entry("icid".to_string())
                        .or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                    esa_hit = true;
                }
                if let Some(m) = c.name("mid") {
                    obj.entry("mid".to_string())
                        .or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                    esa_hit = true;
                }
            }
            static RE_ESA_FIELDS: OnceLock<Regex> = OnceLock::new();
            let re_ef = RE_ESA_FIELDS.get_or_init(|| {
                Regex::new(
                    r"(?:From:\s*<(?P<from>[^>]+)>|To:\s*<(?P<to>[^>]+)>|Subject\s+'(?P<subject>[^']+)'|\baddress\s+(?P<src_ip>[0-9a-fA-F.:]+)|\bhost\s+(?P<src_hostname>[A-Za-z0-9.-]+\.[A-Za-z]{2,}))",
                )
                .expect("valid esa fields regex")
            });
            for c in re_ef.captures_iter(msg_trim) {
                for k in ["from", "to", "subject", "src_ip", "src_hostname"] {
                    if let Some(m) = c.name(k) {
                        obj.entry(k.to_string())
                            .or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                        esa_hit = true;
                    }
                }
            }
            if esa_hit {
                let esa_evt = if obj.contains_key("from") || obj.contains_key("to") {
                    "email_activity"
                } else {
                    "smtp_connect"
                };
                obj.entry("event_type".to_string())
                    .or_insert_with(|| JsonValue::String(esa_evt.to_string()));
                return obj;
            }
        }
        // 7e. VMware ESXi / vCenter Hostd / shell / vobd / sshd mixed hypervisor syslog.
        if msg_trim.contains("[Originator@")
            || msg_trim.starts_with("[esx.")
            || (msg_trim.starts_with('[') && msg_trim.contains("]: "))
            || ((msg_trim.starts_with("Accepted ") || msg_trim.starts_with("Failed "))
                && msg_trim.contains(" from "))
        {
            static RE_ESXI_USER_IP: OnceLock<Regex> = OnceLock::new();
            let re_eu = RE_ESXI_USER_IP.get_or_init(|| {
                Regex::new(r"(?:User|login)\s+(?P<user>[A-Za-z0-9_.\\-]+)@(?P<src_ip>[0-9a-fA-F.:]+)")
                    .expect("valid esxi user@ip regex")
            });
            static RE_ESXI_SHELL: OnceLock<Regex> = OnceLock::new();
            let re_es = RE_ESXI_SHELL.get_or_init(|| {
                Regex::new(r"^\[(?P<user>[A-Za-z0-9_.-]+)\]:\s+(?P<command_name>.+)$")
                    .expect("valid esxi shell regex")
            });
            static RE_ESXI_VOB: OnceLock<Regex> = OnceLock::new();
            let re_ev = RE_ESXI_VOB.get_or_init(|| {
                Regex::new(r"^\[(?P<event_name>esx\.[A-Za-z0-9_.-]+)\]\s+(?P<detail>.+)$")
                    .expect("valid esxi vob regex")
            });
            static RE_SSHD_AUTH: OnceLock<Regex> = OnceLock::new();
            let re_sa = RE_SSHD_AUTH.get_or_init(|| {
                Regex::new(r"^(?P<auth_status>Accepted|Failed)\s+(?P<auth_method>\S+)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<src_ip>[0-9a-fA-F.:]+)(?:\s+port\s+(?P<src_port>\d+))?")
                    .expect("valid sshd auth regex")
            });
            let mut esxi_hit = false;
            if let Some(c) = re_eu.captures(msg_trim) {
                for k in ["user", "src_ip"] {
                    if let Some(m) = c.name(k) {
                        obj.entry(k.to_string())
                            .or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                        esxi_hit = true;
                    }
                }
                obj.entry("auth_status".to_string()).or_insert_with(|| {
                    JsonValue::String(
                        if msg_trim.contains("Cannot login") { "failure" } else { "success" }
                            .to_string(),
                    )
                });
            } else if let Some(c) = re_es.captures(msg_trim) {
                for k in ["user", "command_name"] {
                    if let Some(m) = c.name(k) {
                        obj.entry(k.to_string())
                            .or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                        esxi_hit = true;
                    }
                }
            } else if let Some(c) = re_ev.captures(msg_trim) {
                if let Some(m) = c.name("event_name") {
                    obj.entry("audit_event".to_string())
                        .or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                    esxi_hit = true;
                }
            } else if let Some(c) = re_sa.captures(msg_trim) {
                for k in ["auth_status", "auth_method", "user", "src_ip", "src_port"] {
                    if let Some(m) = c.name(k) {
                        obj.entry(k.to_string())
                            .or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                        esxi_hit = true;
                    }
                }
            }
            if esxi_hit {
                obj.entry("event_type".to_string())
                    .or_insert_with(|| JsonValue::String("esxi_audit".to_string()));
                return obj;
            }
        }
        // 7f. Cisco IOS-XE / Catalyst / C9800 WLC `%FACILITY-SEV-MNEMONIC:` syslog messages.
        if msg_trim.starts_with('%') && msg_trim.contains(": ") {
            static RE_CISCO_MNE: OnceLock<Regex> = OnceLock::new();
            let re_cm = RE_CISCO_MNE.get_or_init(|| {
                Regex::new(r"^%(?P<cisco_facility>[A-Z0-9_]+)-(?P<cisco_sev>\d)-(?P<cisco_mnemonic>[A-Z0-9_]+):\s+(?P<cisco_body>.+)$")
                    .expect("valid cisco mnemonic regex")
            });
            if let Some(caps) = re_cm.captures(msg_trim) {
                for k in ["cisco_facility", "cisco_sev", "cisco_mnemonic"] {
                    if let Some(m) = caps.name(k) {
                        obj.entry(k.to_string())
                            .or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                    }
                }
                let body = caps.name("cisco_body").map(|m| m.as_str()).unwrap_or("");
                static RE_CISCO_FIELDS: OnceLock<Regex> = OnceLock::new();
                let re_cf = RE_CISCO_FIELDS.get_or_init(|| {
                    Regex::new(
                        r"(?:Username(?: entry)?\s+\(?(?P<user>[A-Za-z0-9_.@\\-]+)\)?|MAC(?: address)?[:\s]+(?P<mac1>[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}|[0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})|client\s+\(?(?P<mac2>[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}|[0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\)?|IP(?: address)?[:\s]+(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})|\b(?:Interface|port)\s+(?P<src_intf>[A-Za-z][A-Za-z0-9/_.-]+)|\bssid\s+\((?P<ssid>[^)]+)\)|\bvlan\s+(?P<vlan>\d+)|\bchanged state to\s+(?P<status>\w+)|Authorization\s+(?P<auth_status>succeeded|failed))",
                    )
                    .expect("valid cisco body fields regex")
                });
                for c in re_cf.captures_iter(body) {
                    for (cap_k, out_k) in [
                        ("user", "user"),
                        ("mac1", "src_mac"),
                        ("mac2", "src_mac"),
                        ("src_ip", "src_ip"),
                        ("src_intf", "src_intf"),
                        ("ssid", "ssid"),
                        ("vlan", "vlan"),
                        ("status", "status"),
                        ("auth_status", "auth_status"),
                    ] {
                        if let Some(m) = c.name(cap_k) {
                            let v = m.as_str().trim_end_matches([',', '.']);
                            if !v.is_empty() && !obj.contains_key(out_k) {
                                obj.insert(out_k.to_string(), JsonValue::String(v.to_string()));
                            }
                        }
                    }
                }
                return obj;
            }
        }
        // 7g. MikroTik RouterOS topic-tagged syslog (`dhcp,info`, `wireless,info`, `ipsec,info`, `dns,packet`, `firewall,info`).
        let app_lc = obj
            .get("appname")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        if app_lc.starts_with("dhcp,")
            || app_lc.starts_with("wireless,")
            || app_lc.starts_with("ipsec,")
            || app_lc.starts_with("dns,")
            || app_lc.starts_with("firewall,")
        {
            if app_lc.starts_with("dns,") {
                static RE_MT_DNS: OnceLock<Regex> = OnceLock::new();
                let re_mtdns = RE_MT_DNS.get_or_init(|| {
                    Regex::new(
                        r"^(?:query|response)\s+(?:from|to)\s+(?P<src_ip>[0-9a-fA-F.:]+):\s+#\d+\s+(?P<query_name>[^\s]+?)\.?\s+(?P<query_type>[A-Z0-9]+)",
                    )
                    .expect("valid mikrotik dns regex")
                });
                if let Some(caps) = re_mtdns.captures(msg_trim) {
                    for k in ["src_ip", "query_name", "query_type"] {
                        if let Some(m) = caps.name(k) {
                            let v = m.as_str().trim();
                            if !v.is_empty() && !obj.contains_key(k) {
                                obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                            }
                        }
                    }
                    return obj;
                }
                static RE_MT_DNS_DONE: OnceLock<Regex> = OnceLock::new();
                let re_mtdns_done = RE_MT_DNS_DONE.get_or_init(|| {
                    Regex::new(
                        r"^done\s+query:\s+#\d+\s+(?P<query_name>[^\s]+?)\.?\s+(?P<answer>\S+)",
                    )
                    .expect("valid mikrotik dns done regex")
                });
                if let Some(caps) = re_mtdns_done.captures(msg_trim) {
                    if let Some(qn) = caps.name("query_name") {
                        let v = qn.as_str().trim();
                        if !v.is_empty() && !obj.contains_key("query_name") {
                            obj.insert("query_name".to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                    if let Some(ans) = caps.name("answer") {
                        let v = ans.as_str().trim();
                        if !v.is_empty() {
                            if matches!(
                                v.to_ascii_uppercase().as_str(),
                                "NXDOMAIN" | "SERVFAIL" | "REFUSED" | "NOERROR" | "FORMERR"
                            ) {
                                obj.entry("rcode".to_string())
                                    .or_insert_with(|| JsonValue::String(v.to_string()));
                            } else {
                                obj.entry("rdata".to_string())
                                    .or_insert_with(|| JsonValue::String(v.to_string()));
                                obj.entry("rcode".to_string())
                                    .or_insert_with(|| JsonValue::String("NOERROR".to_string()));
                            }
                        }
                    }
                    return obj;
                }
            } else if app_lc.starts_with("firewall,") {
                static RE_MT_FW: OnceLock<Regex> = OnceLock::new();
                let re_mtfw = RE_MT_FW.get_or_init(|| {
                    Regex::new(
                        r"^(?P<rule_name>[A-Za-z0-9_ .-]+?):\s+in:(?P<src_intf>\S+)\s+out:(?P<dst_intf>[^,]+),.*?proto\s+(?P<proto>[A-Za-z0-9]+)(?:\s+\([^)]*\))?,\s+(?P<src_ip>[0-9a-fA-F.:]+)(?::(?P<src_port>\d+))?->(?P<dst_ip>[0-9a-fA-F.:]+)(?::(?P<dst_port>\d+))?(?:.*?,\s*len\s+(?P<bytes>\d+))?",
                    )
                    .expect("valid mikrotik firewall regex")
                });
                if let Some(caps) = re_mtfw.captures(msg_trim) {
                    for k in [
                        "rule_name",
                        "src_intf",
                        "dst_intf",
                        "proto",
                        "src_ip",
                        "src_port",
                        "dst_ip",
                        "dst_port",
                        "bytes",
                    ] {
                        if let Some(m) = caps.name(k) {
                            let v = m.as_str().trim();
                            if !v.is_empty() && !obj.contains_key(k) {
                                obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                            }
                        }
                    }
                    return obj;
                }
            } else if app_lc.starts_with("dhcp,") {
                static RE_MT_DHCP: OnceLock<Regex> = OnceLock::new();
                let re_mtd = RE_MT_DHCP.get_or_init(|| {
                    Regex::new(
                        r"^(?P<dhcp_pool>\S+)\s+(?P<dhcp_action>assigned|deassigned|offering|offered|released|expired|bound|conflict)\s+(?P<lease_ip>\d{1,3}(?:\.\d{1,3}){3})\s+(?:for|to|from)\s+(?P<client_mac>[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})(?:\s+(?P<client_hostname>\S+))?",
                    )
                    .expect("valid mikrotik dhcp regex")
                });
                if let Some(caps) = re_mtd.captures(msg_trim) {
                    for k in ["dhcp_pool", "dhcp_action", "lease_ip", "client_mac", "client_hostname"] {
                        if let Some(m) = caps.name(k) {
                            let v = m.as_str().trim();
                            if !v.is_empty() && !obj.contains_key(k) {
                                obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                            }
                        }
                    }
                    return obj;
                }
            } else if app_lc.starts_with("wireless,") {
                static RE_MT_WIFI: OnceLock<Regex> = OnceLock::new();
                let re_mtw = RE_MT_WIFI.get_or_init(|| {
                    Regex::new(
                        r"^(?P<src_mac>[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})@(?P<src_intf>[^:\s]+):\s+(?P<action>connected|disconnected|reassociated|deauth|roamed)(?:,\s*(?P<reason>.*))?$",
                    )
                    .expect("valid mikrotik wireless regex")
                });
                if let Some(caps) = re_mtw.captures(msg_trim) {
                    for k in ["src_mac", "src_intf", "action", "reason"] {
                        if let Some(m) = caps.name(k) {
                            let v = m.as_str().trim();
                            if !v.is_empty() && !obj.contains_key(k) {
                                obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                            }
                        }
                    }
                    return obj;
                }
            } else if app_lc.starts_with("ipsec,") {
                static RE_MT_IPSEC: OnceLock<Regex> = OnceLock::new();
                let re_mti = RE_MT_IPSEC.get_or_init(|| {
                    Regex::new(
                        r"(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})(?:\[(?P<src_port>\d+)\])?(?:<=>|->|-)(?P<dst_ip>\d{1,3}(?:\.\d{1,3}){3})(?:\[(?P<dst_port>\d+)\])?",
                    )
                    .expect("valid mikrotik ipsec regex")
                });
                if let Some(caps) = re_mti.captures(msg_trim) {
                    for k in ["src_ip", "src_port", "dst_ip", "dst_port"] {
                        if let Some(m) = caps.name(k) {
                            let v = m.as_str().trim();
                            if !v.is_empty() && !obj.contains_key(k) {
                                obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                            }
                        }
                    }
                    obj.entry("tunnel_type".to_string())
                        .or_insert_with(|| JsonValue::String("IPsec".to_string()));
                    return obj;
                }
            }
        }
        // 7h. Universal bracketed KV `[k=v][k2=v2]` (Cisco ACI APIC), spaced-equals KV `Key = Val`
        //     (Apache Kafka Authorizer), and arrow-flow `ip:port->ip:port(PROTO)` (Hillstone NGFW).
        if msg_trim.contains("][") && msg_trim.contains('=') {
            static RE_BRACK_KV: OnceLock<Regex> = OnceLock::new();
            let re_bkv = RE_BRACK_KV.get_or_init(|| {
                Regex::new(r"\[(?P<k>[A-Za-z_][A-Za-z0-9_.-]{0,31})=(?P<v>[^\]]+)\]")
                    .expect("valid bracketed kv regex")
            });
            let mut hit = 0usize;
            for c in re_bkv.captures_iter(msg_trim) {
                if let (Some(k), Some(v)) = (c.name("k"), c.name("v")) {
                    let ks = k.as_str().trim();
                    let vs = v.as_str().trim();
                    if !ks.is_empty() && !vs.is_empty() && !obj.contains_key(ks) {
                        obj.insert(ks.to_string(), JsonValue::String(vs.to_string()));
                        hit += 1;
                    }
                }
            }
            if hit >= 2 {
                return obj;
            }
        }
        if msg_trim.contains(" = ") {
            static RE_SPACED_KV: OnceLock<Regex> = OnceLock::new();
            let re_skv = RE_SPACED_KV.get_or_init(|| {
                Regex::new(r"\b(?P<k>[A-Za-z][A-Za-z0-9_.-]{1,31})\s+=\s+(?P<v>[^\s,;]+)")
                    .expect("valid spaced kv regex")
            });
            let mut hit = 0usize;
            for c in re_skv.captures_iter(msg_trim) {
                if let (Some(k), Some(v)) = (c.name("k"), c.name("v")) {
                    let ks = k.as_str().to_ascii_lowercase();
                    let vs = v.as_str().trim();
                    if !ks.is_empty() && !vs.is_empty() && !obj.contains_key(&ks) {
                        obj.insert(ks, JsonValue::String(vs.to_string()));
                        hit += 1;
                    }
                }
            }
            if hit >= 3 {
                if msg_trim.contains(" is Allowed ") {
                    obj.entry("action".to_string())
                        .or_insert_with(|| JsonValue::String("Allowed".to_string()));
                } else if msg_trim.contains(" is Denied ") {
                    obj.entry("action".to_string())
                        .or_insert_with(|| JsonValue::String("Denied".to_string()));
                }
                return obj;
            }
        }
        if msg_trim.contains("->") && msg_trim.contains(", action ") {
            static RE_ARROW_FLOW: OnceLock<Regex> = OnceLock::new();
            let re_af = RE_ARROW_FLOW.get_or_init(|| {
                Regex::new(
                    r"(?P<src_ip>[0-9a-fA-F.:]+):(?P<src_port>\d+)->(?P<dst_ip>[0-9a-fA-F.:]+):(?P<dst_port>\d+)\((?P<proto>[A-Za-z0-9]+)\)(?:,\s*from\s+(?P<src_zone>\S+)\s+to\s+(?P<dst_zone>\S+))?(?:.*?,\s*policy\s+(?P<rule_id>\S+))?(?:.*?,\s*user\s+(?P<user>[^,]+))?(?:.*?,\s*app\s+(?P<app_name>[^,]+))?(?:.*?,\s*action\s+(?P<action>[A-Za-z0-9_-]+))?(?:.*?,\s*send\s+(?P<bytes_out>\d+)\s+bytes)?(?:.*?,\s*recv\s+(?P<bytes_in>\d+)\s+bytes)?",
                )
                .expect("valid arrow flow regex")
            });
            if let Some(caps) = re_af.captures(msg_trim) {
                for k in [
                    "src_ip",
                    "src_port",
                    "dst_ip",
                    "dst_port",
                    "proto",
                    "src_zone",
                    "dst_zone",
                    "rule_id",
                    "user",
                    "app_name",
                    "action",
                    "bytes_out",
                    "bytes_in",
                ] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                return obj;
            }
        }
        // 7h-2. Space-separated arrow 5-tuple network/ADC/firewall syslog (`TCP src:p -> dst:p [NAT ...] [rule R] [action A]`).
        if msg_trim.contains(" -> ") {
            static RE_SPACE_ARROW_FLOW: OnceLock<Regex> = OnceLock::new();
            let re_saf = RE_SPACE_ARROW_FLOW.get_or_init(|| {
                Regex::new(
                    r"\b(?P<proto>TCP|UDP|ICMP|ICMP6|SCTP|GRE|ESP)\s+(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3}):(?P<src_port>\d+)\s*->\s*(?P<dst_ip>\d{1,3}(?:\.\d{1,3}){3}):(?P<dst_port>\d+)(?:.*?\brule\s+(?P<rule_id>\S+))?(?:.*?\baction\s+(?P<action>[A-Za-z0-9_-]+))?",
                )
                .expect("valid space arrow flow regex")
            });
            if let Some(caps) = re_saf.captures(msg_trim) {
                for k in ["proto", "src_ip", "src_port", "dst_ip", "dst_port", "rule_id", "action"] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                return obj;
            }
        }
        // 7h-3. Extended CLF HTTP access line inside syslog (SAP ICM, Tomcat, Envoy, Nginx/Apache with timing).
        if msg_trim.contains(" HTTP/") && msg_trim.contains('[') && msg_trim.contains('"') {
            static RE_SYSLOG_CLF_HTTP: OnceLock<Regex> = OnceLock::new();
            let re_clf = RE_SYSLOG_CLF_HTTP.get_or_init(|| {
                Regex::new(
                    r#"^(?P<src_ip>[0-9a-fA-F.:]+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<req_ts>[^\]]+)\]\s+"(?P<http_method>GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT)\s+(?P<http_target>\S+)(?:\s+(?P<http_version>HTTP/[\d.]+))?"\s+(?P<http_status>\d{3})\s+(?P<bytes_out>\d+|-)(?:.*?"(?P<user_agent>[^"]+)")?"#,
                )
                .expect("valid syslog clf http regex")
            });
            if let Some(caps) = re_clf.captures(msg_trim) {
                for k in ["src_ip", "user", "http_method", "http_target", "http_version", "http_status", "bytes_out", "user_agent"] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && v != "-" && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                return obj;
            }
        }
        // 7h-4. Bracketed colon-KV + trailing command exec inside syslog (e.g. Snoopy `[uid:1000 username:alice ... filename:/usr/bin/curl]: curl ...`).
        if msg_trim.starts_with('[') && msg_trim.contains("]: ") {
            static RE_BRACKET_COLON_KV: OnceLock<Regex> = OnceLock::new();
            static RE_COLON_PAIR: OnceLock<Regex> = OnceLock::new();
            let re_bckv = RE_BRACKET_COLON_KV.get_or_init(|| {
                Regex::new(r"^\[(?P<kv>[^\]]+)\]:\s+(?P<cmd_line>.+)$")
                    .expect("valid bracket colon kv regex")
            });
            let re_cp = RE_COLON_PAIR.get_or_init(|| {
                Regex::new(r"(?:^|\s)(?P<k>[A-Za-z_][A-Za-z0-9_.-]{1,24}):(?P<v>\S+)")
                    .expect("valid colon kv pair regex")
            });
            if let Some(caps) = re_bckv.captures(msg_trim) {
                let kv_str = caps.name("kv").map(|m| m.as_str()).unwrap_or("");
                let mut pairs: Vec<(String, String)> = Vec::new();
                for c in re_cp.captures_iter(kv_str) {
                    if let (Some(k), Some(v)) = (c.name("k"), c.name("v")) {
                        pairs.push((k.as_str().to_ascii_lowercase(), v.as_str().to_string()));
                    }
                }
                if pairs.len() >= 3 {
                    for (k, v) in pairs {
                        if !obj.contains_key(&k) {
                            obj.insert(k, JsonValue::String(v));
                        }
                    }
                    if let Some(cmd) = caps.name("cmd_line") {
                        let cv = cmd.as_str().trim();
                        if !cv.is_empty() && !obj.contains_key("cmd_line") {
                            obj.insert("cmd_line".to_string(), JsonValue::String(cv.to_string()));
                        }
                    }
                    return obj;
                }
            }
        }
        // 7h-5. Universal FIM / file-integrity syslog prose (AIDE, Tripwire, OSSEC/Samhain FIM).
        let msg_l = msg_trim.to_ascii_lowercase();
        if (msg_l.contains("found differences")
            || msg_l.contains("integrity violation")
            || msg_l.contains("file integrity")
            || msg_l.contains("checksum mismatch"))
            && (msg_trim.contains('/') || msg_trim.contains(":\\"))
        {
            static RE_FIM_ACT_PATH: OnceLock<Regex> = OnceLock::new();
            static RE_FIM_RULE: OnceLock<Regex> = OnceLock::new();
            static RE_FIM_NODE: OnceLock<Regex> = OnceLock::new();
            static RE_FIM_USER: OnceLock<Regex> = OnceLock::new();
            static RE_FIM_SEV: OnceLock<Regex> = OnceLock::new();
            let re_fp = RE_FIM_ACT_PATH.get_or_init(|| {
                Regex::new(r"(?i)\b(?P<action>changed|added|removed|modified|created|deleted)\b(?::\s+|\s+file\s+)(?P<file_path>(?:/|[A-Za-z]:\\)[^\s,;()]+)")
                    .expect("valid fim action path regex")
            });
            if let Some(caps) = re_fp.captures(msg_trim) {
                for k in ["action", "file_path"] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                if let Some(rc) = RE_FIM_RULE
                    .get_or_init(|| Regex::new(r#"(?i)\bRule\s+"(?P<rule_name>[^"]+)""#).expect("valid fim rule regex"))
                    .captures(msg_trim)
                {
                    if let Some(m) = rc.name("rule_name") {
                        obj.entry("rule_name".to_string()).or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                    }
                }
                if let Some(nc) = RE_FIM_NODE
                    .get_or_init(|| Regex::new(r"(?i)\bon\s+node\s+(?P<device_hostname>[A-Za-z0-9_.-]+)(?:\s+\((?P<src_ip>[0-9a-fA-F.:]+)\))?").expect("valid fim node regex"))
                    .captures(msg_trim)
                {
                    if let Some(m) = nc.name("device_hostname") {
                        obj.entry("device_hostname".to_string()).or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                    }
                    if let Some(m) = nc.name("src_ip") {
                        obj.entry("src_ip".to_string()).or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                    }
                }
                if let Some(uc) = RE_FIM_USER
                    .get_or_init(|| Regex::new(r"(?i)\bby\s+user\s+(?P<user>[A-Za-z0-9_.@\\-]+)").expect("valid fim user regex"))
                    .captures(msg_trim)
                {
                    if let Some(m) = uc.name("user") {
                        obj.entry("user".to_string()).or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                    }
                }
                if let Some(sc) = RE_FIM_SEV
                    .get_or_init(|| Regex::new(r"(?i)\bseverity:\s*(?P<severity>[A-Za-z0-9_-]+)").expect("valid fim sev regex"))
                    .captures(msg_trim)
                {
                    if let Some(m) = sc.name("severity") {
                        obj.entry("severity".to_string()).or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                    }
                }
                return obj;
            }
        }
        // 7h-6. Universal `[AUDIT]` / HSM / appliance operation prose (`operation <op> by user <user> from <ip> ... status <st>`).
        if msg_l.contains("operation ") && msg_l.contains(" by user ") {
            static RE_AUDIT_OP: OnceLock<Regex> = OnceLock::new();
            let re_ao = RE_AUDIT_OP.get_or_init(|| {
                Regex::new(r"(?i)\boperation\s+(?P<api_operation>[A-Za-z0-9_.-]+)\s+by\s+user\s+(?P<user>[A-Za-z0-9_.@\\-]+)(?:\s+from\s+(?P<src_ip>[0-9a-fA-F.:]+))?(?:.*?\bon\s+(?:key|object|resource|file|vault)\s+(?P<resource>\S+))?(?:.*?\bstatus\s+(?P<status>[A-Za-z0-9_-]+))?")
                    .expect("valid audit operation prose regex")
            });
            if let Some(caps) = re_ao.captures(msg_trim) {
                for k in ["api_operation", "user", "src_ip", "resource", "status"] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                return obj;
            }
        }
        // 7h-7. Access Manager / SSO syslog (`AuthAccept|AuthReject|AzAccept|AzReject <user> [<ts>] "<ip> <uri>"`).
        if msg_trim.starts_with("AuthAccept ")
            || msg_trim.starts_with("AuthReject ")
            || msg_trim.starts_with("AzAccept ")
            || msg_trim.starts_with("AzReject ")
            || msg_trim.starts_with("ValidateAccept ")
            || msg_trim.starts_with("ValidateReject ")
        {
            static RE_SSO_SYSLOG: OnceLock<Regex> = OnceLock::new();
            let re_sso = RE_SSO_SYSLOG.get_or_init(|| {
                Regex::new(r#"^(?P<event_type>(?:Auth|Az|Validate)(?:Accept|Reject))\s+(?P<user>\S+)\s+\[(?P<req_ts>[^\]]+)\]\s+"(?P<src_ip>[0-9a-fA-F.:]+)\s+(?P<url>\S+)""#)
                    .expect("valid sso syslog regex")
            });
            if let Some(caps) = re_sso.captures(msg_trim) {
                for k in ["event_type", "user", "src_ip", "url"] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                let is_rej = caps
                    .name("event_type")
                    .is_some_and(|m| m.as_str().contains("Reject"));
                obj.entry("auth_status".to_string())
                    .or_insert_with(|| JsonValue::String(if is_rej { "failure" } else { "success" }.to_string()));
                obj.entry("auth_protocol".to_string())
                    .or_insert_with(|| JsonValue::String("SSO".to_string()));
                return obj;
            }
        }
        // 7h-8. Bracketed FTP session syslog (`[FTP Session <id> <ip> <user>] <CMD> ... -> <code> <msg>`).
        if msg_trim.contains("[FTP Session ") && msg_trim.contains(" -> ") {
            static RE_FZ_FTP: OnceLock<Regex> = OnceLock::new();
            let re_fz = RE_FZ_FTP.get_or_init(|| {
                Regex::new(r"\[FTP Session\s+(?P<session_id>\d+)\s+(?P<src_ip>[0-9a-fA-F.:]+)(?:\s+(?P<user>[^\]]+))?\]\s+(?P<ftp_command>[A-Z]+)(?:\s+(?P<ftp_arg>.*?))?\s*->\s*(?P<reply_code>\d{3})(?:\s+(?P<reply_msg>.+))?$")
                    .expect("valid filezilla ftp regex")
            });
            if let Some(caps) = re_fz.captures(msg_trim) {
                for k in ["session_id", "src_ip", "user", "ftp_command", "ftp_arg", "reply_code", "reply_msg"] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                obj.entry("auth_protocol".to_string())
                    .or_insert_with(|| JsonValue::String("FTP".to_string()));
                return obj;
            }
        }
        // 7h-9. Windows Netlogon syslog (`[LOGON] [pid] DOMAIN: SamLogon: ... of user from host ... Returns 0x...`).
        if msg_trim.contains("[LOGON]") && msg_trim.contains("SamLogon:") {
            static RE_NETLOGON: OnceLock<Regex> = OnceLock::new();
            let re_nl = RE_NETLOGON.get_or_init(|| {
                Regex::new(r"\[LOGON\]\s+\[(?P<pid>\d+)\]\s+(?P<domain>[A-Za-z0-9_.-]+):\s+SamLogon:.*?\blogon\s+of\s+(?P<user>\S+)\s+from\s+(?P<workstation>\S+)(?:.*?\bReturns\s+(?P<status_code>0x[0-9a-fA-F]+))?")
                    .expect("valid netlogon syslog regex")
            });
            if let Some(caps) = re_nl.captures(msg_trim) {
                for k in ["pid", "domain", "user", "workstation", "status_code"] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                let is_ok = caps
                    .name("status_code")
                    .is_some_and(|m| m.as_str().eq_ignore_ascii_case("0x0"));
                obj.entry("auth_status".to_string())
                    .or_insert_with(|| JsonValue::String(if is_ok { "success" } else { "failure" }.to_string()));
                obj.entry("auth_protocol".to_string())
                    .or_insert_with(|| JsonValue::String("Netlogon".to_string()));
                return obj;
            }
        }
        // 7h-10. Universal ISC Kea DHCPv4/v6 syslog (`INFO DHCP4_LEASE_ALLOC [hwtype=1 <mac>], ...: lease <ip> ...`).
        if msg_trim.contains("DHCP4_") || msg_trim.contains("DHCP6_") {
            static RE_KEA_DHCP: OnceLock<Regex> = OnceLock::new();
            let re_kea = RE_KEA_DHCP.get_or_init(|| {
                Regex::new(r"(?P<dhcp_action>DHCP[46]_[A-Z0-9_]+)\s+\[hwtype=\d+\s+(?P<src_mac>[0-9a-fA-F:]+)\].*?lease\s+(?P<lease_ip>[0-9a-fA-F.:]+)(?:.*?for\s+(?P<lease_duration>\d+)\s+seconds)?")
                    .expect("valid kea dhcp regex")
            });
            if let Some(caps) = re_kea.captures(msg_trim) {
                for k in ["dhcp_action", "src_mac", "lease_ip", "lease_duration"] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                return obj;
            }
        }
        // 7h-11. Universal firewall `proto:<P> ... ip/port:<src>:<spt> -> <dst>:<dpt>` syslog (Kerio Control, etc.).
        if msg_trim.contains("ip/port:") && msg_trim.contains(" -> ") {
            static RE_IPPORT_ARROW: OnceLock<Regex> = OnceLock::new();
            let re_ipa = RE_IPPORT_ARROW.get_or_init(|| {
                Regex::new(r#"(?P<action>PERMIT|DENY|DROP|ALLOW|BLOCK|REJECT)\s+"(?P<rule_name>[^"]+)".*?proto:(?P<proto>[A-Za-z0-9]+)(?:,\s*len:(?P<bytes_out>\d+))?.*?ip/port:(?P<src_ip>[0-9a-fA-F.:]+):(?P<src_port>\d+)\s*->\s*(?P<dst_ip>[0-9a-fA-F.:]+):(?P<dst_port>\d+)"#)
                    .expect("valid ip/port arrow regex")
            });
            if let Some(caps) = re_ipa.captures(msg_trim) {
                for k in ["action", "rule_name", "proto", "bytes_out", "src_ip", "src_port", "dst_ip", "dst_port"] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                return obj;
            }
        }
        // 7h-12. Timestamp-first CLF HTTP inside syslog (`[<ts>] <ip> - <user> "METHOD /path HTTP/x.y" <status> <bytes>`).
        if msg_trim.starts_with('[') && msg_trim.contains(" HTTP/") && msg_trim.contains('"') {
            static RE_TS_CLF: OnceLock<Regex> = OnceLock::new();
            let re_tclf = RE_TS_CLF.get_or_init(|| {
                Regex::new(r#"^\[(?P<req_ts>[^\]]+)\]\s+(?P<src_ip>[0-9a-fA-F.:]+)\s+\S+\s+(?P<user>\S+)\s+"(?P<http_method>GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT)\s+(?P<url_path>\S+)\s+HTTP/(?P<http_version>[0-9.]+)"\s+(?P<http_status>\d{3})\s+(?P<bytes_out>\d+|-)(?:\s+(?P<duration_us>\d+))?(?:\s+backend=(?P<dst_addr>\S+))?"#)
                    .expect("valid ts-first clf regex")
            });
            if let Some(caps) = re_tclf.captures(msg_trim) {
                for k in ["src_ip", "user", "http_method", "url_path", "http_version", "http_status", "bytes_out", "dst_addr"] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && v != "-" && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                return obj;
            }
        }
        // 7h-13. Universal RFC 8907 TACACS+ (`tac_plus`) authentication & command authorization syslog.
        if msg_trim.contains(" for '")
            && (msg_trim.contains("login query")
                || msg_trim.contains("shell login")
                || msg_trim.contains("authorization query")
                || msg_trim.contains("enable query")
                || msg_trim.contains("pap login"))
        {
            static RE_TACACS: OnceLock<Regex> = OnceLock::new();
            let re_tac = RE_TACACS.get_or_init(|| {
                Regex::new(r"(?P<event_type>login\s+query|shell\s+login|authorization\s+query|enable\s+query|pap\s+login)\s+for\s+'(?P<user>[^']+)'(?:.*?from\s+(?P<src_ip>[0-9a-fA-F.:]+))?(?:.*?on\s+(?P<dst_ip>[0-9a-fA-F.:]+))?(?:.*?cmd='(?P<cmd_line>[^']*)')?.*?\b(?P<action>accepted|denied|failed|succeeded|permitted|rejected)\b")
                    .expect("valid tacacs syslog regex")
            });
            if let Some(caps) = re_tac.captures(msg_trim) {
                for k in ["event_type", "user", "src_ip", "dst_ip", "cmd_line", "action"] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                let ok = caps.name("action").is_some_and(|m| {
                    matches!(m.as_str(), "accepted" | "succeeded" | "permitted")
                });
                obj.entry("auth_status".to_string())
                    .or_insert_with(|| JsonValue::String(if ok { "success" } else { "failure" }.to_string()));
                obj.entry("auth_protocol".to_string())
                    .or_insert_with(|| JsonValue::String("TACACS+".to_string()));
                return obj;
            }
        }
        // 7h-14. Universal proto-num 5-tuple syslog (`tcp(6) - <src> <spt> <dst> <dpt>: ...`, Honeyd).
        if msg_trim.contains("tcp(") || msg_trim.contains("udp(") || msg_trim.contains("icmp(") {
            static RE_PROTONUM_5T: OnceLock<Regex> = OnceLock::new();
            let re_pn = RE_PROTONUM_5T.get_or_init(|| {
                Regex::new(r"(?P<proto>tcp|udp|icmp)\(\d+\)\s+\S+\s+(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})\s+(?P<src_port>\d+)\s+(?P<dst_ip>\d{1,3}(?:\.\d{1,3}){3})\s+(?P<dst_port>\d+):(?:\s+\S+\s+\[(?P<bytes_in>\d+)\s+bytes\])?")
                    .expect("valid proto-num 5-tuple regex")
            });
            if let Some(caps) = re_pn.captures(msg_trim) {
                for k in ["proto", "src_ip", "src_port", "dst_ip", "dst_port", "bytes_in"] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                return obj;
            }
        }
        // 7h-15. Oracle WebLogic angle-bracket delimited syslog (`####<ts> <sev> <subsystem> <host> <server> <thread> <user> ... <BEA-...> <msg>`).
        if msg_trim.starts_with("####<") {
            let mut tokens: Vec<String> = Vec::new();
            let mut rest = &msg_trim[4..];
            while let Some(start) = rest.find('<') {
                let after = &rest[start + 1..];
                if let Some(end) = after.find('>') {
                    tokens.push(after[..end].trim().to_string());
                    rest = &after[end + 1..];
                } else {
                    break;
                }
            }
            if tokens.len() >= 7 {
                let pairs: &[(usize, &str)] = &[
                    (1, "severity"),
                    (2, "api_service"),
                    (3, "device_hostname"),
                    (4, "server_name"),
                    (6, "user"),
                    (10, "event_code"),
                    (11, "detail"),
                ];
                for &(idx, key) in pairs {
                    if let Some(v) = tokens.get(idx) {
                        if !v.is_empty() && !obj.contains_key(key) {
                            obj.insert(key.to_string(), JsonValue::String(v.clone()));
                        }
                    }
                }
                if !obj.contains_key("api_operation") {
                    let op = tokens
                        .get(10)
                        .filter(|s| !s.is_empty())
                        .or_else(|| tokens.get(2).filter(|s| !s.is_empty()))
                        .cloned()
                        .unwrap_or_else(|| "weblogic_event".to_string());
                    obj.insert("api_operation".to_string(), JsonValue::String(op));
                }
                return obj;
            }
        }
        // 7h-16. Serverless FaaS `RequestId:` syslog (AWS Lambda START/END/REPORT/INFO/WARN/ERROR)
        //        & ADC/SLB bracketed-tag syslog (`[SLB]`/`[AppWall]` VIP/Real Server).
        if msg_trim.contains("RequestId:") {
            static RE_FAAS_REQ: OnceLock<Regex> = OnceLock::new();
            let re_faas = RE_FAAS_REQ.get_or_init(|| {
                Regex::new(r"^(?P<api_operation>START|END|REPORT|INFO|WARN|WARNING|ERROR|DEBUG)\s+RequestId:\s+(?P<request_id>[A-Za-z0-9-]+)")
                    .expect("valid faas request_id regex")
            });
            if let Some(caps) = re_faas.captures(msg_trim) {
                for k in ["api_operation", "request_id"] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                static RE_FAAS_KV: OnceLock<Regex> = OnceLock::new();
                let re_fkv = RE_FAAS_KV.get_or_init(|| {
                    Regex::new(r#"(?:^|\s)(?P<k>[A-Za-z_][A-Za-z0-9_.-]{0,31})=(?:"(?P<qv>[^"]*)"|(?P<uv>\S+))"#)
                        .expect("valid faas kv regex")
                });
                for c in re_fkv.captures_iter(msg_trim) {
                    if let Some(km) = c.name("k") {
                        let k = km.as_str();
                        let v = c.name("qv").or_else(|| c.name("uv")).map(|m| m.as_str()).unwrap_or("");
                        if is_valid_kv_identifier(k) && !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                return obj;
            }
        }
        if msg_trim.starts_with('[')
            && (msg_trim.contains("VIP ") || msg_trim.contains("Real Server ") || msg_trim.contains(" from "))
        {
            static RE_ADC_VIP: OnceLock<Regex> = OnceLock::new();
            let re_vip = RE_ADC_VIP.get_or_init(|| {
                Regex::new(r"VIP\s+(?P<dst_ip>\d{1,3}(?:\.\d{1,3}){3})(?::(?P<dst_port>\d+))?")
                    .expect("valid adc vip regex")
            });
            static RE_ADC_REAL: OnceLock<Regex> = OnceLock::new();
            let re_real = RE_ADC_REAL.get_or_init(|| {
                Regex::new(r"Real\s+Server\s+(?P<server_ip>\d{1,3}(?:\.\d{1,3}){3})(?::(?P<server_port>\d+))?")
                    .expect("valid adc real server regex")
            });
            static RE_ADC_FROM: OnceLock<Regex> = OnceLock::new();
            let re_from = RE_ADC_FROM.get_or_init(|| {
                Regex::new(r"\bfrom\s+(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})(?::(?P<src_port>\d+))?")
                    .expect("valid adc from regex")
            });
            let mut adc_hit = false;
            if let Some(c) = re_vip.captures(msg_trim) {
                if let Some(m) = c.name("dst_ip") {
                    obj.entry("dst_ip".to_string()).or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                    adc_hit = true;
                }
                if let Some(m) = c.name("dst_port") {
                    obj.entry("dst_port".to_string()).or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                }
            }
            if let Some(c) = re_real.captures(msg_trim) {
                if let Some(m) = c.name("server_ip") {
                    let key = if obj.contains_key("dst_ip") { "backend_ip" } else { "dst_ip" };
                    obj.entry(key.to_string()).or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                    adc_hit = true;
                }
                if let Some(m) = c.name("server_port") {
                    obj.entry("dst_port".to_string()).or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                }
            }
            if let Some(c) = re_from.captures(msg_trim) {
                if let Some(m) = c.name("src_ip") {
                    obj.entry("src_ip".to_string()).or_insert_with(|| JsonValue::String(m.as_str().to_string()));
                    adc_hit = true;
                }
            }
            if adc_hit {
                static RE_ADC_KV: OnceLock<Regex> = OnceLock::new();
                let re_akv = RE_ADC_KV.get_or_init(|| {
                    Regex::new(r#"(?:^|\s)(?P<k>[A-Za-z_][A-Za-z0-9_.-]{0,31})=(?:"(?P<qv>[^"]*)"|(?P<uv>\S+))"#)
                        .expect("valid adc kv regex")
                });
                for c in re_akv.captures_iter(msg_trim) {
                    if let Some(km) = c.name("k") {
                        let k = km.as_str();
                        let v = c.name("qv").or_else(|| c.name("uv")).map(|m| m.as_str()).unwrap_or("");
                        if is_valid_kv_identifier(k) && !v.is_empty() && !obj.contains_key(k) {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                return obj;
            }
        }
        // 7i. Universal syslog app auth/HTTP security prose (sshd, lfd, LemonLDAP, Open-WebUI, Exim, ProFTPD, Dovecot).
        // Mirrors `vrl_compiler.rs` Step 7i 1:1.
        if let Some(prose) = parse_app_security_prose_line(msg_trim) {
            for (k, v) in prose {
                if k != "message" && k != "timestamp" && k != "log_level" && !obj.contains_key(&k) {
                    obj.insert(k, v);
                }
            }
            return obj;
        }
    }
    obj
}

fn parse_syslog_line(s: &str) -> Option<JsonMap<String, JsonValue>> {
    if s.contains('\n') || s.contains('\r') {
        return None;
    }

    // 1. VMware double-timestamp syslog (`May  9 17:31:14 192.168.8.233 2025-05-09T17:29:25.617Z localhost.lan Hostd[263192]: ...`)
    static RE_VMW_DOUBLE_TS: OnceLock<Regex> = OnceLock::new();
    let re_vmw = RE_VMW_DOUBLE_TS.get_or_init(|| {
        Regex::new(
            r"^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(?P<relay>\S+)\s+(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+(?P<hostname>\S+)\s+(?:(?P<appname>[A-Za-z0-9_.\-/]+)(?:\[(?P<procid>\d+)\])?:\s+)?(?P<message>.+)$",
        )
        .expect("valid vmw double-ts syslog regex")
    });
    if let Some(caps) = re_vmw.captures(s) {
        let mut obj = JsonMap::new();
        if let Some(m) = caps.name("timestamp") {
            obj.insert("timestamp".to_string(), JsonValue::String(m.as_str().to_string()));
        }
        if let Some(m) = caps.name("hostname") {
            obj.insert("hostname".to_string(), JsonValue::String(m.as_str().to_string()));
        }
        if let Some(m) = caps.name("relay") {
            obj.insert("relay".to_string(), JsonValue::String(m.as_str().to_string()));
        }
        if let Some(m) = caps.name("appname") {
            obj.insert("appname".to_string(), JsonValue::String(m.as_str().to_string()));
        }
        if let Some(m) = caps.name("procid") {
            obj.insert("procid".to_string(), JsonValue::String(m.as_str().to_string()));
        }
        if let Some(m) = caps.name("message") {
            obj.insert("message".to_string(), JsonValue::String(m.as_str().to_string()));
        }
        if obj.contains_key("timestamp") && obj.contains_key("message") {
            return Some(enrich_syslog_inline_kv(obj, s));
        }
    }

    // 2. Standard RFC5424 `<PRI>` or RFC3164 BSD syslog via native VRL `parse_syslog`
    if has_syslog_pri_prefix(s) || has_bsd_syslog_prefix(s) {
        let probes = vrl_probes();
        if let Some(obj) = run_vrl_probe_object(probes.syslog(), s) {
            let has_header = obj.contains_key("timestamp")
                || obj.contains_key("facility")
                || obj.contains_key("severity");
            let has_sd = obj.values().any(JsonValue::is_object);
            if has_header && (obj.contains_key("message") || has_sd) {
                return Some(enrich_syslog_inline_kv(flatten_syslog_sd_elements(obj), s));
            }
        }
        // 2b. RFC5424 Structured Data fallback when APP-NAME contains whitespace (e.g. `KES 12.6 - MSGID [event@23668 ...]`).
        if s.starts_with('<') && s.contains('[') && s.contains('@') && s.contains("=\"") {
            static RE_RFC5424_SD_FALLBACK: OnceLock<Regex> = OnceLock::new();
            let re_sd = RE_RFC5424_SD_FALLBACK.get_or_init(|| {
                Regex::new(r"^<\d+>\d+\s+(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+(?P<hostname>\S+)\s+(?P<appname>\S+)(?:\s+\S+){0,6}?\s+(?P<msgid>[A-Za-z0-9_.-]+)\s+\[(?P<sd_id>[^\]\s]+@\d+)\s+(?P<sd_body>[^\]]+)\](?:\s*(?P<message>.*))?$")
                    .expect("valid rfc5424 sd fallback regex")
            });
            if let Some(caps) = re_sd.captures(s) {
                let mut obj = JsonMap::new();
                for k in ["timestamp", "hostname", "appname", "msgid", "message"] {
                    if let Some(m) = caps.name(k) {
                        let v = m.as_str().trim();
                        if !v.is_empty() {
                            obj.insert(k.to_string(), JsonValue::String(v.to_string()));
                        }
                    }
                }
                if let Some(body) = caps.name("sd_body") {
                    static RE_SD_KV: OnceLock<Regex> = OnceLock::new();
                    let re_kv = RE_SD_KV.get_or_init(|| {
                        Regex::new(r#"(?P<k>[A-Za-z_][A-Za-z0-9_.-]{0,47})="(?P<v>(?:\\.|[^"\\])*)""#)
                            .expect("valid sd kv regex")
                    });
                    for c in re_kv.captures_iter(body.as_str()) {
                        if let (Some(km), Some(vm)) = (c.name("k"), c.name("v")) {
                            let k = km.as_str().replace('-', "_");
                            let v = vm.as_str().replace("\\\"", "\"").replace("\\\\", "\\");
                            if !v.is_empty() && !obj.contains_key(&k) {
                                obj.insert(k, JsonValue::String(v));
                            }
                        }
                    }
                }
                if obj.contains_key("timestamp") && obj.len() >= 4 {
                    return Some(obj);
                }
            }
        }
    }

    // 3. Headerless ISO-8601/RFC3339 syslog (`2024-12-31T06:56:17.784598+01:00 mail dovecot: ...`,
    //    MikroTik `2023-03-18T20:35:05+01:00 10.120.127.1 firewall,info ...`, Endlessh `2022-02-13T10:42:17.813Z ACCEPT ...`)
    static RE_ISO_SYSLOG: OnceLock<Regex> = OnceLock::new();
    let re_iso = RE_ISO_SYSLOG.get_or_init(|| {
        Regex::new(
            r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+(?P<hostname>[A-Za-z0-9_.\-:]+)\s+(?:(?P<appname>[A-Za-z0-9_.\-/]+)(?:\[(?P<procid>\d+)\])?:\s+)?(?P<message>.+)$",
        )
        .expect("valid iso syslog regex")
    });
    if let Some(caps) = re_iso.captures(s) {
        let host = caps.name("hostname").map(|m| m.as_str()).unwrap_or("");
        let msg = caps.name("message").map(|m| m.as_str().trim()).unwrap_or("");
        let is_log_level = matches!(
            host.to_ascii_uppercase().as_str(),
            "TRACE"
                | "DEBUG"
                | "INFO"
                | "WARN"
                | "WARNING"
                | "ERROR"
                | "FATAL"
                | "NOTICE"
                | "CRITICAL"
                | "ALERT"
                | "EMERG"
        );
        if !host.is_empty() && !host.contains('=') && !is_log_level && !msg.is_empty() && !msg.starts_with('{') {
            let mut obj = JsonMap::new();
            if let Some(m) = caps.name("timestamp") {
                obj.insert("timestamp".to_string(), JsonValue::String(m.as_str().to_string()));
            }
            obj.insert("hostname".to_string(), JsonValue::String(host.to_string()));
            if let Some(m) = caps.name("appname") {
                obj.insert("appname".to_string(), JsonValue::String(m.as_str().to_string()));
            }
            if let Some(m) = caps.name("procid") {
                obj.insert("procid".to_string(), JsonValue::String(m.as_str().to_string()));
            }
            obj.insert("message".to_string(), JsonValue::String(msg.to_string()));
            return Some(enrich_syslog_inline_kv(obj, s));
        }
    }

    None
}

fn probe_valid_kv_inner(line: &str, allow_short_pure: bool) -> Option<JsonMap<String, JsonValue>> {
    // Fast syntactic rejects: no multiline stacktraces and minimum `=` count.
    if line.contains('\n') || line.contains('\r') {
        return None;
    }

    let is_auditd = line.contains("msg=audit(");
    let min_eq = if allow_short_pure { 2 } else { 3 };
    if !is_auditd && line.bytes().filter(|&b| b == b'=').count() < min_eq {
        return None;
    }

    // Apply any dynamic hot-reloaded profile strip prefix if configured, then run the exact
    // Stage-3 compiled VRL KeyValue framing program (single source of truth!).
    let dynamic_stripped = crate::profiles::global_profile_registry().apply_strip_prefixes(line);
    let eval_line = dynamic_stripped.as_deref().unwrap_or(line);

    let probes = vrl_probes();
    let raw_obj = run_vrl_probe_object(probes.kv_framing(), eval_line)?;

    let mut clean = JsonMap::new();
    let mut invalid_kv = 0usize;
    for (k, v) in raw_obj {
        if matches!(v, JsonValue::Bool(true)) {
            continue;
        }
        if is_valid_kv_identifier(&k) {
            clean.insert(k, v);
        } else {
            invalid_kv += 1;
        }
    }

    if is_auditd {
        return (clean.len() >= 3).then_some(clean);
    }

    // Pipe-delimited KV (`k=v|k2=v2|k3=v3`, e.g. Mimecast MTA KV) may contain unquoted spaces
    // inside values (such as `Subject=Q4 Financial Review`); accept directly when `>= 4` clean pairs.
    let is_pipe_kv = !eval_line.contains(" | ")
        && eval_line.contains('|')
        && clean.len() >= 4
        && invalid_kv == 0
        && eval_line.split('|').filter(|seg| seg.contains('=')).count() >= 4;
    if is_pipe_kv {
        maybe_inject_kv_prefix_timestamp(line, &mut clean);
        return Some(clean);
    }

    // Reject natural-language prose lines carrying incidental `k=v` markers by checking unquoted
    // non-KV word density after the stripped prefix (same preamble boundary as Stage-3 VRL).
    static RE_FIRST_KV_START: OnceLock<Regex> = OnceLock::new();
    let re_first_kv = RE_FIRST_KV_START
        .get_or_init(|| Regex::new(r"(?:^|\s)[A-Za-z_][A-Za-z0-9_.-]*=").expect("valid first kv regex"));
    let body_for_density = if let Some(bpos) = eval_line.find(":[") {
        let inside = eval_line[bpos + 2..].trim_end_matches(']');
        if inside.contains('=') {
            inside
        } else {
            eval_line
        }
    } else {
        match re_first_kv.find(eval_line) {
            Some(m) => {
                let prefix = eval_line[..m.start()].trim();
                if prefix.contains(" - ") {
                    eval_line
                } else {
                    eval_line[m.start()..].trim_start()
                }
            }
            None => eval_line,
        }
    };
    let standalone = count_unquoted_non_kv_tokens(body_for_density);
    let total_tokens = clean.len() + invalid_kv + standalone;
    if clean.len() >= 3 && clean.len() * 2 >= total_tokens {
        maybe_inject_kv_prefix_timestamp(line, &mut clean);
        return Some(clean);
    }
    if allow_short_pure && clean.len() == 2 && invalid_kv == 0 && standalone == 0 {
        maybe_inject_kv_prefix_timestamp(line, &mut clean);
        return Some(clean);
    }
    None
}

fn unflatten_one_map(map: JsonMap<String, JsonValue>, min_dots: usize) -> JsonMap<String, JsonValue> {
    if map.contains_key("id.orig_h") {
        return map;
    }
    let is_unflattenable = |k: &str| {
        k.contains('.')
            && !k.contains(' ')
            && k.split('.').all(|seg| !seg.is_empty())
            // Carbon-09 P0-2: cap dotted nesting depth to `MAX_FLATTEN_DEPTH` so a flat JSON
            // line with a 10,000-dot key cannot construct a 10,000-deep `JsonValue::Object` and
            // stack-overflow `serde_json::Value::drop`.
            && k.bytes().filter(|&b| b == b'.').count() < MAX_FLATTEN_DEPTH
    };
    let dotted_count = map.keys().filter(|k| is_unflattenable(k)).count();
    if dotted_count < min_dots {
        return map;
    }
    let mut out = JsonMap::new();
    for (k, v) in map {
        if is_unflattenable(&k) {
            let segs: Vec<&str> = k.split('.').collect();
            let mut inserted = false;
            let mut cur = &mut out;
            let mut ok = true;
            for seg in &segs[..segs.len() - 1] {
                if cur.get(*seg).is_some_and(|existing| !existing.is_object()) {
                    ok = false;
                    break;
                }
                cur = cur
                    .entry((*seg).to_string())
                    .or_insert_with(|| JsonValue::Object(JsonMap::new()))
                    .as_object_mut()
                    .expect("just ensured object");
            }
            if ok {
                cur.insert(segs[segs.len() - 1].to_string(), v.clone());
                inserted = true;
            }
            if !inserted {
                out.insert(k, v);
            }
        } else if !out.contains_key(&k) {
            out.insert(k, v);
        }
    }
    out
}

/// Expand flat-dotted JSON objects (e.g. SentinelOne Deep Visibility `{"src.process.name":...}`,
/// Falco `output_fields`, Sysdig `content.fields`, ECS-flat) into nested JSON objects when
/// `>= 4` top-level keys (or `>= 3` keys in a 1-level child object) use dot-separated segments
/// (excluding Zeek flat `"id.orig_h"` streams). Mirrors `vrl_compiler.rs` 1:1.
fn maybe_unflatten_dotted_json(mut map: JsonMap<String, JsonValue>) -> JsonMap<String, JsonValue> {
    // Unpack JSON-encoded object strings inside top-level JSON columns (e.g. Sentinel `RowData`,
    // `AdditionalFields`, Proofpoint PoD `connection`/`envelope`/`filter`/`msg`/`pps`).
    // Mirrors `vrl_compiler.rs` 1:1.
    for (k, val) in map.iter_mut() {
        if matches!(
            k.as_str(),
            "RawData" | "raw_data" | "raw" | "original" | "raw_event" | "rawEvent"
        ) || k.eq_ignore_ascii_case("description")
            || k.eq_ignore_ascii_case("description_s")
        {
            continue;
        }
        if let JsonValue::String(s) = val {
            let trimmed = s.trim();
            if trimmed.starts_with('{') && trimmed.ends_with('}') {
                if let Ok(JsonValue::Object(inner)) = serde_json::from_str::<JsonValue>(trimmed) {
                    if !inner.is_empty() {
                        *val = JsonValue::Object(inner);
                    }
                }
            }
        }
    }
    let mut top = unflatten_one_map(map, 4);
    for val in top.values_mut() {
        if let JsonValue::Object(sub) = val {
            let taken = std::mem::take(sub);
            *sub = unflatten_one_map(taken, 3);
            for v2 in sub.values_mut() {
                if let JsonValue::Object(sub2) = v2 {
                    let t2 = std::mem::take(sub2);
                    *sub2 = unflatten_one_map(t2, 3);
                }
            }
        }
    }
    // Unpack standard Azure NSG Flow Log v2 (`properties.flows[0].flows[0].flowTuples[0]`) and
    // Azure VNet Flow Log v4 (`flowRecords.flows[0].flowGroups[0].flowTuples[0]`) CSV tuples.
    // Mirrors `vrl_compiler.rs` 1:1.
    let nsg_tuple = top
        .get("properties")
        .and_then(|v| v.get("flows"))
        .and_then(JsonValue::as_array)
        .and_then(|a| a.first())
        .and_then(|v| v.get("flows"))
        .and_then(JsonValue::as_array)
        .and_then(|a| a.first())
        .and_then(|v| v.get("flowTuples"))
        .and_then(JsonValue::as_array)
        .and_then(|a| a.first())
        .and_then(JsonValue::as_str)
        .map(str::to_string)
        .or_else(|| {
            top.get("flowRecords")
                .and_then(|v| v.get("flows"))
                .and_then(JsonValue::as_array)
                .and_then(|a| a.first())
                .and_then(|v| v.get("flowGroups"))
                .and_then(JsonValue::as_array)
                .and_then(|a| a.first())
                .and_then(|v| v.get("flowTuples"))
                .and_then(JsonValue::as_array)
                .and_then(|a| a.first())
                .and_then(JsonValue::as_str)
                .map(str::to_string)
        });
    if let Some(tuple_s) = nsg_tuple {
        let parts: Vec<&str> = tuple_s.split(',').collect();
        if parts.len() >= 8
            && parts[1].parse::<std::net::IpAddr>().is_ok()
            && parts[2].parse::<std::net::IpAddr>().is_ok()
        {
            top.entry("src_ip".to_string())
                .or_insert_with(|| JsonValue::String(parts[1].to_string()));
            top.entry("dst_ip".to_string())
                .or_insert_with(|| JsonValue::String(parts[2].to_string()));
            if !parts[3].is_empty() {
                top.entry("src_port".to_string())
                    .or_insert_with(|| JsonValue::String(parts[3].to_string()));
            }
            if !parts[4].is_empty() {
                top.entry("dst_port".to_string())
                    .or_insert_with(|| JsonValue::String(parts[4].to_string()));
            }
            let proto = match parts[5] {
                "T" | "6" => "TCP",
                "U" | "17" => "UDP",
                "1" => "ICMP",
                other => other,
            };
            if !proto.is_empty() {
                top.entry("protocol".to_string())
                    .or_insert_with(|| JsonValue::String(proto.to_string()));
            }
            let dir = match parts[6] {
                "I" => "Inbound",
                "O" => "Outbound",
                other => other,
            };
            if !dir.is_empty() {
                top.entry("direction".to_string())
                    .or_insert_with(|| JsonValue::String(dir.to_string()));
            }
            let act = match parts[7] {
                "A" => "Allow",
                "D" => "Deny",
                "B" => "Begin",
                "C" => "Continuing",
                "E" => "End",
                other => other,
            };
            if !act.is_empty() {
                top.entry("action".to_string())
                    .or_insert_with(|| JsonValue::String(act.to_string()));
            }
            if parts.len() >= 13 {
                if !parts[9].is_empty() {
                    top.entry("packets_out".to_string())
                        .or_insert_with(|| JsonValue::String(parts[9].to_string()));
                }
                if !parts[10].is_empty() {
                    top.entry("bytes_out".to_string())
                        .or_insert_with(|| JsonValue::String(parts[10].to_string()));
                }
                if !parts[11].is_empty() {
                    top.entry("packets_in".to_string())
                        .or_insert_with(|| JsonValue::String(parts[11].to_string()));
                }
                if !parts[12].is_empty() {
                    top.entry("bytes_in".to_string())
                        .or_insert_with(|| JsonValue::String(parts[12].to_string()));
                }
            }
        }
    }
    top
}

/// Parse a JSON object line, recovering common vendor dirty-JSON sentinels such as
/// Cisco Firepower eStreamer's bare hyphen `"Impact":-` or bare `NaN`/`Infinity` values.
fn parse_json_object_forgiving(line: &str) -> Option<JsonMap<String, JsonValue>> {
    if !line.starts_with('{') {
        return None;
    }
    if let Ok(JsonValue::Object(m)) = serde_json::from_str::<JsonValue>(line) {
        return (!m.is_empty()).then(|| maybe_unflatten_dotted_json(m));
    }
    if !line.contains(":-")
        && !line.contains(": -")
        && !line.contains("NaN")
        && !line.contains("Infinity")
    {
        return None;
    }
    static RE_DIRTY_JSON: OnceLock<Regex> = OnceLock::new();
    let re = RE_DIRTY_JSON.get_or_init(|| {
        Regex::new(r":\s*(?:-|NaN|-?Infinity)(\s*[,}\]])").expect("valid dirty json regex")
    });
    let sanitized = re.replace_all(line, ":null$1");
    if sanitized.as_ref() == line {
        return None;
    }
    match serde_json::from_str::<JsonValue>(&sanitized).ok()? {
        JsonValue::Object(m) if !m.is_empty() => Some(maybe_unflatten_dotted_json(m)),
        _ => None,
    }
}

/// When a Key-Value log line has a non-KV header prefix before the first `KEY=VAL` token
/// (e.g. Proxmox iptables `0 5 GROUP-IN 20/Jun/2022:15:52:26 +0200 IN=fwbr0 ...` or
/// kernel/UFW logs), extract a standard timestamp from the prefix into `timestamp` if none
/// of the KV pairs already carries a timestamp field.
fn maybe_inject_kv_prefix_timestamp(line: &str, clean: &mut JsonMap<String, JsonValue>) {
    if clean.contains_key("timestamp")
        || clean.contains_key("time")
        || clean.contains_key("t")
        || clean.contains_key("ts")
        || clean.contains_key("@timestamp")
    {
        return;
    }
    static RE_FIRST_KV: OnceLock<Regex> = OnceLock::new();
    let re_kv = RE_FIRST_KV
        .get_or_init(|| Regex::new(r"(?:^|\s)[A-Za-z_][A-Za-z0-9_.-]*=").expect("valid kv regex"));
    let Some(first_kv) = re_kv.find(line) else {
        return;
    };
    let prefix = line[..first_kv.start()].trim();
    if prefix.len() < 12 {
        return;
    }
    static RE_PREFIX_TS: OnceLock<Regex> = OnceLock::new();
    let re_ts = RE_PREFIX_TS.get_or_init(|| {
        Regex::new(
            r"(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?|\d{1,2}/(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)/\d{4}:\d{2}:\d{2}:\d{2}(?:\s+[+-]\d{4})?|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?|\b1[3-9]\d{8}(?:\.\d+)?\b)",
        )
        .expect("valid prefix timestamp regex")
    });
    if let Some(caps) = re_ts.captures(prefix) {
        if let Some(m) = caps.name("ts") {
            clean.insert(
                "timestamp".to_string(),
                JsonValue::String(m.as_str().to_string()),
            );
        }
    }
}

fn try_parse_headered_csv(non_empty: &[(usize, &str)]) -> Option<ParsedCsvBatch> {
    if non_empty.len() < 2 {
        return None;
    }

    let probes = vrl_probes();
    // Skip leading `#`-comment metadata directives (e.g. Microsoft Exchange Message Tracking CSV:
    // `#Software:`, `#Version:`, `#Log-type:`, `#Fields: date-time,client-ip,...`) and adopt
    // `#Fields:` comma headers when present.
    let mut hash_fields_line: Option<&str> = None;
    let mut non_comment: Vec<(usize, &str)> = Vec::with_capacity(non_empty.len());
    for &(orig_idx, line) in non_empty {
        if line.starts_with('#') {
            let lower = line.to_ascii_lowercase();
            if let Some(rest) = lower.strip_prefix("#fields:") {
                let offset = line.len() - rest.len();
                let candidate = line[offset..].trim();
                if candidate.contains(',') {
                    hash_fields_line = Some(candidate);
                }
            }
            continue;
        }
        non_comment.push((orig_idx, line));
    }
    if non_comment.is_empty() {
        return None;
    }

    let (header_src, data_slice) = if let Some(hfl) = hash_fields_line {
        (hfl, non_comment.as_slice())
    } else {
        if non_comment.len() < 2 {
            return None;
        }
        (non_comment[0].1, &non_comment[1..])
    };

    let header_cells = parse_csv_row(probes.csv(), header_src)?;
    if header_cells.len() < 3 || header_cells.len() > 128 {
        return None;
    }

    // Validate header cells: valid distinct non-data column names.
    let mut seen_headers = HashSet::new();
    let mut headers = Vec::with_capacity(header_cells.len());
    for raw in &header_cells {
        let cell = raw.trim();
        if !is_valid_csv_header(cell) {
            return None;
        }
        let lower = cell.to_ascii_lowercase();
        if !seen_headers.insert(lower) {
            return None;
        }
        headers.push(cell.to_string());
    }

    let min_data = required_matches(data_slice.len());
    let expected_cols = headers.len();
    let mut objs = Vec::with_capacity(data_slice.len());
    let mut idxs = Vec::with_capacity(data_slice.len());
    let mut data_like_cells = 0usize;

    for &(orig_idx, line) in data_slice {
        if let Some(cols) = parse_csv_row(probes.csv(), line) {
            if cols.len() >= expected_cols.saturating_sub(2).max(3) && cols.len() <= expected_cols + 2 {
                let mut map = JsonMap::with_capacity(expected_cols);
                for (h, val) in headers.iter().zip(cols) {
                    let trimmed = val.trim();
                    if trimmed.parse::<f64>().is_ok()
                        || trimmed.parse::<IpAddr>().is_ok()
                        || is_rfc3339(trimmed)
                        || is_url(trimmed)
                        || is_utc_space_ts(trimmed)
                    {
                        data_like_cells += 1;
                    }
                    map.insert(h.clone(), JsonValue::String(trimmed.to_string()));
                }
                objs.push(map);
                idxs.push(orig_idx);
            }
        }
    }

    if objs.len() >= min_data && data_like_cells > 0 {
        Some((headers, objs, idxs))
    } else {
        None
    }
}

fn count_csv_data_like_cells(cols: &[String]) -> usize {
    cols.iter()
        .filter(|raw| {
            let trimmed = raw.trim();
            !trimmed.is_empty()
                && (trimmed.parse::<f64>().is_ok()
                    || trimmed.parse::<IpAddr>().is_ok()
                    || is_ip_port_or_iface(trimmed)
                    || is_rfc3339(trimmed)
                    || is_url(trimmed)
                    || is_utc_space_ts(trimmed)
                    || is_network_proto(trimmed)
                    || is_outcome_token(trimmed))
        })
        .count()
}

fn try_parse_headerless_csv(non_empty: &[(usize, &str)]) -> Option<ParsedCsvBatch> {
    if non_empty.is_empty() {
        return None;
    }

    let probes = vrl_probes();
    let min_rows = required_matches(non_empty.len());
    let mut parsed_rows: Vec<(usize, Vec<String>)> = Vec::with_capacity(non_empty.len());
    let mut width_counts: BTreeMap<usize, usize> = BTreeMap::new();
    let mut max_cols = 0usize;

    for &(orig_idx, line) in non_empty {
        if line.starts_with('{') || line.starts_with('<') {
            continue;
        }
        if let Some(cols) = parse_csv_row(probes.csv(), line) {
            if (4..=128).contains(&cols.len()) {
                max_cols = max_cols.max(cols.len());
                *width_counts.entry(cols.len()).or_default() += 1;
                parsed_rows.push((orig_idx, cols));
            }
        }
    }

    let (mode_cols, best_width_count) = width_counts
        .into_iter()
        .max_by(|(w1, c1), (w2, c2)| c1.cmp(c2).then_with(|| w1.cmp(w2)))?;

    // Accept fixed-width CSV when a single mode width hits quorum, OR variable-width CSV
    // (e.g. PAN-OS multiplexing TRAFFIC and THREAT rows) when >= 85% of lines parse cleanly
    // with >= 4 columns and each row contains >= 2 data-like telemetry cells.
    let fixed_width_mode = best_width_count >= min_rows;
    let total_cols = if fixed_width_mode {
        mode_cols
    } else if parsed_rows.len() >= min_rows {
        max_cols
    } else {
        return None;
    };

    let headers: Vec<String> = (0..total_cols).map(|i| format!("col_{i}")).collect();
    let mut objs = Vec::with_capacity(parsed_rows.len());
    let mut idxs = Vec::with_capacity(parsed_rows.len());
    let mut total_data_cells = 0usize;
    let mut total_word_count = 0usize;
    let mut total_non_empty_cells = 0usize;

    for (orig_idx, cols) in parsed_rows {
        if fixed_width_mode && cols.len() != mode_cols {
            continue;
        }
        let row_data_cells = count_csv_data_like_cells(&cols);
        if !fixed_width_mode && row_data_cells < 2 {
            continue;
        }
        total_data_cells += row_data_cells;
        let mut map = JsonMap::with_capacity(cols.len());
        for (h, val) in headers.iter().zip(cols) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                total_non_empty_cells += 1;
                total_word_count += trimmed.split_whitespace().count();
            }
            map.insert(h.clone(), JsonValue::String(trimmed.to_string()));
        }
        objs.push(map);
        idxs.push(orig_idx);
    }

    if objs.len() < min_rows || total_data_cells < objs.len().saturating_mul(2) {
        return None;
    }
    // Reject comma-separated natural prose sentences (average > 5 words per cell).
    if total_non_empty_cells > 0 && total_word_count > total_non_empty_cells.saturating_mul(5) {
        return None;
    }

    Some((headers, objs, idxs))
}

fn parse_csv_row(program: &Program, line: &str) -> Option<Vec<String>> {
    if !line.contains(',') {
        return None;
    }
    let val = run_vrl_probe(program, line)?;
    match vrl_value_to_json(&val) {
        JsonValue::Array(arr) => Some(
            arr.into_iter()
                .map(|v| match v {
                    JsonValue::String(s) => s,
                    other => other.to_string(),
                })
                .collect(),
        ),
        _ => None,
    }
}

fn is_valid_csv_header(cell: &str) -> bool {
    if cell.is_empty() || cell.len() > 64 {
        return false;
    }
    if cell.parse::<f64>().is_ok()
        || cell.parse::<IpAddr>().is_ok()
        || is_rfc3339(cell)
        || is_url(cell)
    {
        return false;
    }
    let bytes = cell.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    bytes.iter().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b' ' | b'/' | b'(' | b')')
    })
}

// ============================================================================
// 3. Pure-Rust Drain-Style Prefix-Tree Template Miner
// ============================================================================

#[derive(Default)]
struct DrainNode {
    children: HashMap<String, DrainNode>,
    cluster_ids: Vec<usize>,
}

struct DrainCluster {
    tokens: Vec<String>,
    sample_count: usize,
    example_lines: Vec<String>,
}

/// Mine structural templates from unstructured raw log lines using a pure-Rust Drain
/// prefix-tree miner (depth 4, token-length buckets, similarity threshold `0.5`, dynamic
/// masking of IPs, ports, timestamps, hex/UUIDs, numbers, and paths).
pub fn mine_drain_templates(lines: &[String]) -> Vec<TextTemplate> {
    let mut roots: HashMap<usize, DrainNode> = HashMap::new();
    let mut clusters: Vec<DrainCluster> = Vec::new();
    let prefix_depth = DRAIN_MAX_DEPTH.saturating_sub(2);

    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let raw_tokens: Vec<&str> = trimmed
            .split_whitespace()
            .take(DRAIN_MAX_TOKENS)
            .collect();
        if raw_tokens.is_empty() {
            continue;
        }
        let masked_tokens: Vec<String> = raw_tokens.iter().map(|t| mask_drain_token(t)).collect();
        let len_bucket = masked_tokens.len();

        let matched_id = find_best_drain_cluster(
            roots.get(&len_bucket),
            &clusters,
            &masked_tokens,
            prefix_depth,
        );

        if let Some(cid) = matched_id {
            let cluster = &mut clusters[cid];
            cluster.sample_count += 1;
            if cluster.example_lines.len() < MAX_SAMPLE_VALUES {
                cluster.example_lines.push(trimmed.to_string());
            }
            for (slot, tok) in cluster.tokens.iter_mut().zip(masked_tokens.iter()) {
                if slot != tok {
                    *slot = "<*>".to_string();
                }
            }
        } else {
            let cid = clusters.len();
            clusters.push(DrainCluster {
                tokens: masked_tokens.clone(),
                sample_count: 1,
                example_lines: vec![trimmed.to_string()],
            });
            let root = roots.entry(len_bucket).or_default();
            insert_drain_cluster(root, &masked_tokens, prefix_depth, cid);
        }
    }

    clusters.sort_by(|a, b| {
        b.sample_count
            .cmp(&a.sample_count)
            .then_with(|| a.tokens.join(" ").cmp(&b.tokens.join(" ")))
    });

    clusters
        .into_iter()
        .enumerate()
        .map(|(i, c)| TextTemplate {
            template_id: i + 1,
            template: c.tokens.join(" "),
            sample_count: c.sample_count,
            example_lines: c.example_lines,
        })
        .collect()
}

fn find_best_drain_cluster(
    root: Option<&DrainNode>,
    clusters: &[DrainCluster],
    tokens: &[String],
    prefix_depth: usize,
) -> Option<usize> {
    let mut node = root?;
    let max_level = prefix_depth.min(tokens.len());
    for tok in &tokens[..max_level] {
        if let Some(child) = node.children.get(tok) {
            node = child;
        } else {
            node = node.children.get("<*>")?;
        }
    }

    let mut best_id = None;
    let mut best_sim = 0.0_f64;
    for &cid in &node.cluster_ids {
        let sim = drain_similarity(&clusters[cid].tokens, tokens);
        if sim >= DRAIN_SIM_THRESHOLD && sim > best_sim {
            best_sim = sim;
            best_id = Some(cid);
        }
    }
    best_id
}

fn insert_drain_cluster(
    root: &mut DrainNode,
    tokens: &[String],
    prefix_depth: usize,
    cluster_id: usize,
) {
    let mut node = root;
    let max_level = prefix_depth.min(tokens.len());
    for tok in &tokens[..max_level] {
        let key = if tok == "<*>" || (node.children.len() >= DRAIN_MAX_CHILDREN && !node.children.contains_key(tok)) {
            "<*>".to_string()
        } else {
            tok.clone()
        };
        node = node.children.entry(key).or_default();
    }
    node.cluster_ids.push(cluster_id);
}

fn drain_similarity(template_tokens: &[String], sample_tokens: &[String]) -> f64 {
    if template_tokens.len() != sample_tokens.len() || template_tokens.is_empty() {
        return 0.0;
    }
    let mut matches = 0usize;
    let mut static_present = 0usize;
    let mut static_matches = 0usize;

    for (t, s) in template_tokens.iter().zip(sample_tokens.iter()) {
        if t != "<*>" {
            static_present += 1;
        }
        if t == s || t == "<*>" {
            matches += 1;
            if t != "<*>" && t == s {
                static_matches += 1;
            }
        }
    }

    if static_present > 0 && static_matches == 0 {
        return 0.0;
    }
    matches as f64 / template_tokens.len() as f64
}

fn mask_drain_token(token: &str) -> String {
    static RE_VENDOR_CODE: OnceLock<Regex> = OnceLock::new();
    let re_vendor = RE_VENDOR_CODE
        .get_or_init(|| Regex::new(r"^%[A-Za-z][A-Za-z0-9_]*-\d+-\d+:?$").expect("vendor regex"));
    if re_vendor.is_match(token) {
        return token.to_string();
    }

    let core = token.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ',' | ';'));
    if core.is_empty() {
        return token.to_string();
    }

    // Embedded IPv4/IP:port/iface:IP/port (e.g. outside:198.51.100.10/443, (10.1.2.3/54321))
    static RE_IPV4_ANY: OnceLock<Regex> = OnceLock::new();
    let re_ipv4 = RE_IPV4_ANY
        .get_or_init(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").expect("ipv4 regex"));
    if re_ipv4.is_match(core) || core.parse::<IpAddr>().is_ok() || core.parse::<SocketAddr>().is_ok()
    {
        return "<*>".to_string();
    }

    // Timestamps / dates / durations (2026-11-26, 23:35:42, 0:01:23, RFC3339)
    static RE_TIME: OnceLock<Regex> = OnceLock::new();
    let re_time = RE_TIME.get_or_init(|| {
        Regex::new(r"^(?:\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}\S*)?|\d{1,2}:\d{2}:\d{2}(?:\.\d+)?)$")
            .expect("time regex")
    });
    if re_time.is_match(core) {
        return "<*>".to_string();
    }

    // UUIDs, MAC addresses, 0x hex, long hex digests (>= 8 hex chars with at least one digit)
    if is_uuid(core) || is_mac_address(core) || is_hex_token(core) {
        return "<*>".to_string();
    }

    // File paths (/var/log/..., C:\Windows\...)
    if is_win_path(core) || (core.starts_with('/') && core.len() > 1) {
        return "<*>".to_string();
    }

    // Pure numbers or numeric quantities (12345, 443, 12.5ms, 1024B)
    static RE_NUM: OnceLock<Regex> = OnceLock::new();
    let re_num = RE_NUM.get_or_init(|| {
        Regex::new(r"^-?\d+(?:\.\d+)?(?:ms|us|ns|s|b|kb|mb|gb|bytes)?$").expect("num regex")
    });
    if re_num.is_match(&core.to_ascii_lowercase()) {
        return "<*>".to_string();
    }

    token.to_string()
}

fn is_mac_address(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn is_hex_token(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_hexdigit());
    }
    s.len() >= 8
        && s.bytes().all(|b| b.is_ascii_hexdigit())
        && s.bytes().any(|b| b.is_ascii_digit())
}

// ============================================================================
// 4. Recursive Field Flattening (Depth <= 6) & Rich Value-Shape Profiling
// ============================================================================

/// Strip trailing timezone annotations (`[UTC]`, `[GMT]`, `(UTC)`, `(GMT)`) and typed-schema
/// column suffixes (`_s`, `_d`, `_t`, `_b`, `_g`, `_cf`, `_str`, `_int`, `_num` — e.g. Azure
/// Log Analytics / Sentinel `_CL` and Solr dynamic fields) when the remaining stem is at least
/// 2 characters ending in an ASCII alphanumeric, while leaving raw `path_segments` untouched.
fn strip_schema_key_annotations(raw: &str) -> &str {
    let mut s = raw.trim().trim_matches('"').trim();
    for tz_suffix in ["[UTC]", "[GMT]", "(UTC)", "(GMT)", "[utc]", "[gmt]", "(utc)", "(gmt)"] {
        if let Some(stem) = s.strip_suffix(tz_suffix) {
            let trimmed = stem.trim_end();
            if trimmed.len() >= 2 {
                s = trimmed;
                break;
            }
        }
    }
    // Carbon-09 P0-1: compare trailing bytes directly before slicing `&s[..]` so multibyte UTF-8
    // keys (e.g. `"ユーザー"`, `"protégé"`, `"a😀a"`) never panic on a non-char-boundary slice.
    let bytes = s.as_bytes();
    for suf in [
        "_str", "_int", "_num", "_cf", "_s", "_d", "_t", "_b", "_g",
    ] {
        let slen = suf.len();
        if bytes.len() >= slen + 2
            && bytes[bytes.len() - slen..].eq_ignore_ascii_case(suf.as_bytes())
        {
            let stem = &s[..bytes.len() - slen];
            if stem.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric) {
                s = stem;
                break;
            }
        }
    }
    s
}

/// Normalize an XML/JSON path segment into a canonical lowercased leaf name by stripping
/// leading `@` XML attribute prefixes, XML namespace prefixes (`^[A-Za-z][A-Za-z0-9_-]*:`),
/// timezone annotations (`[UTC]`), and typed-schema suffixes (`_s`, `_d`, `_t`, `_b`, `_g`, `_cf`),
/// while leaving exact raw `path_segments` untouched for VRL path generation.
pub(crate) fn normalize_field_leaf_name(raw_seg: &str) -> String {
    let no_at = raw_seg.strip_prefix('@').unwrap_or(raw_seg);
    let stripped = if let Some((prefix, rest)) = no_at.split_once(':') {
        let valid_ns = !prefix.is_empty()
            && !rest.is_empty()
            && prefix.as_bytes()[0].is_ascii_alphabetic()
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        if valid_ns && !prefix.eq_ignore_ascii_case("xmlns") {
            rest
        } else {
            no_at
        }
    } else {
        no_at
    };
    let clean = strip_schema_key_annotations(stripped);
    clean.to_ascii_lowercase().replace(' ', "_")
}

/// Canonical `snake_case` identifier normalization splitting camelCase, PascalCase, `ACRONYMWord`
/// (`OrganizationId` -> `organization_id`, `ClientIPAddress` -> `client_ip_address`,
/// `ClientIP_s` -> `client_ip`, `TimeGenerated [UTC]` -> `time_generated`,
/// `message-id` -> `message_id`, `@Name` -> `name`).
pub(crate) fn canonical_snake_ident(raw: &str) -> String {
    let trimmed = raw.trim();
    let no_at = trimmed.strip_prefix('@').unwrap_or(trimmed);
    let stripped = if let Some((prefix, rest)) = no_at.split_once(':') {
        if !prefix.is_empty()
            && !rest.is_empty()
            && prefix.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            rest
        } else {
            no_at
        }
    } else {
        no_at
    };
    let clean = strip_schema_key_annotations(stripped);
    let chars: Vec<char> = clean.chars().collect();
    let mut out = String::with_capacity(chars.len() + 4);
    for (i, &c) in chars.iter().enumerate() {
        if c.is_ascii_alphanumeric() {
            if c.is_ascii_uppercase() && i > 0 {
                let prev = chars[i - 1];
                let next_lower = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
                if (prev.is_ascii_lowercase() || prev.is_ascii_digit() || (prev.is_ascii_uppercase() && next_lower))
                    && !out.ends_with('_')
                {
                    out.push('_');
                }
            }
            out.push(c.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('_') {
            out.push('_');
        }
    }
    out.trim_matches('_').to_string()
}

#[derive(Default)]
struct FieldAccumulator {
    path: String,
    path_segments: Vec<String>,
    leaf_name: String,
    total_seen: usize,
    non_empty_count: usize,
    observed_values: usize,
    distinct_values: HashSet<String>,
    sample_values: Vec<String>,
    ip_hits: usize,
    ip_port_hits: usize,
    port_hits: usize,
    int_hits: usize,
    float_hits: usize,
    bool_hits: usize,
    rfc3339_hits: usize,
    utc_space_ts_hits: usize,
    epoch_ms_hits: usize,
    epoch_ns_hits: usize,
    epoch_sec_hits: usize,
    date_only_hits: usize,
    time_only_hits: usize,
    email_hits: usize,
    domain_user_hits: usize,
    url_hits: usize,
    url_path_hits: usize,
    http_method_hits: usize,
    http_status_hits: usize,
    sha256_hits: usize,
    kv_hash_hits: usize,
    dns_qtype_hits: usize,
    dns_rcode_hits: usize,
    domain_hits: usize,
    public_etld1s: HashSet<String>,
    file_path_hits: usize,
    win_path_hits: usize,
    proto_hits: usize,
    outcome_hits: usize,
    is_array: bool,
}

impl FieldAccumulator {
    fn new(segments: &[String]) -> Self {
        let path = segments.join(".");
        let leaf_name = segments
            .last()
            .map(|s| normalize_field_leaf_name(s))
            .unwrap_or_default();
        Self {
            path,
            path_segments: segments.to_vec(),
            leaf_name,
            ..Self::default()
        }
    }

    fn observe_scalar(&mut self, value: &JsonValue) {
        match value {
            JsonValue::Null => {}
            JsonValue::Bool(b) => {
                let s = if *b { "true" } else { "false" };
                self.record_value_text(s);
                self.bool_hits += 1;
            }
            JsonValue::Number(n) => {
                let s = n.to_string();
                self.record_value_text(&s);
                if let Some(i) = n.as_i64() {
                    self.int_hits += 1;
                    self.classify_integer(i);
                } else if let Some(u) = n.as_u64() {
                    self.int_hits += 1;
                    if let Ok(i) = i64::try_from(u) {
                        self.classify_integer(i);
                    }
                } else if n.as_f64().is_some_and(f64::is_finite) {
                    self.float_hits += 1;
                    if let Some(f) = n.as_f64() {
                        if (1_000_000_000.0..=4_102_444_800.0).contains(&f) {
                            self.epoch_sec_hits += 1;
                        }
                    }
                }
            }
            JsonValue::String(raw) => {
                let s = raw.trim();
                if is_empty_sentinel(s) {
                    return;
                }
                self.record_value_text(s);
                self.classify_string(s);
            }
            JsonValue::Array(_) | JsonValue::Object(_) => {}
        }
    }

    fn record_value_text(&mut self, s: &str) {
        self.observed_values += 1;
        let truncated = truncate_sample(s);
        if self.distinct_values.insert(truncated.clone())
            && self.sample_values.len() < MAX_SAMPLE_VALUES
        {
            self.sample_values.push(truncated);
        }
    }

    fn classify_integer(&mut self, i: i64) {
        if (1..=65535).contains(&i) {
            self.port_hits += 1;
        }
        if (100..=599).contains(&i) {
            self.http_status_hits += 1;
        }
        if (1_000_000_000_000_000_000..=4_102_444_800_000_000_000).contains(&i) {
            self.epoch_ns_hits += 1;
        } else if (1_000_000_000_000_000..=4_102_444_800_000_000).contains(&i)
            || (1_000_000_000_000..=4_102_444_800_000).contains(&i)
        {
            self.epoch_ms_hits += 1;
        } else if (1_000_000_000..=4_102_444_800).contains(&i) {
            self.epoch_sec_hits += 1;
        }
    }

    fn classify_string(&mut self, s: &str) {
        if s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("false") {
            self.bool_hits += 1;
        }

        if let Ok(i) = s.parse::<i64>() {
            self.int_hits += 1;
            self.classify_integer(i);
        } else if (s.contains('.') || s.contains('e') || s.contains('E'))
            && s.parse::<f64>().is_ok_and(f64::is_finite)
        {
            self.float_hits += 1;
            if let Ok(f) = s.parse::<f64>() {
                if (1_000_000_000.0..=4_102_444_800.0).contains(&f) {
                    self.epoch_sec_hits += 1;
                }
            }
        }

        if s.parse::<IpAddr>().is_ok() {
            self.ip_hits += 1;
        } else if is_ip_port_or_iface(s) {
            self.ip_port_hits += 1;
        }

        if is_rfc3339(s) {
            self.rfc3339_hits += 1;
        } else if is_utc_space_ts(s) || is_clf_ts(s) || is_ctime_or_apache_err_ts(s) {
            self.utc_space_ts_hits += 1;
        } else if is_date_only(s) {
            self.date_only_hits += 1;
        } else if is_time_only(s) {
            self.time_only_hits += 1;
        }

        if is_email(s) {
            self.email_hits += 1;
        }
        if is_domain_user(s) {
            self.domain_user_hits += 1;
        }
        if is_url(s) {
            self.url_hits += 1;
        }
        if is_url_path(s) {
            self.url_path_hits += 1;
        }
        if is_http_method(s) {
            self.http_method_hits += 1;
        }
        if is_sha256_hex(s) {
            self.sha256_hits += 1;
        }
        if is_kv_hash_list(s) {
            self.kv_hash_hits += 1;
        }
        if is_dns_qtype(s) {
            self.dns_qtype_hits += 1;
        }
        if is_dns_rcode(s) {
            self.dns_rcode_hits += 1;
        }
        if is_domain_name(s) {
            self.domain_hits += 1;
            if let Some(etld1) = extract_public_etld1(s) {
                self.public_etld1s.insert(etld1);
            }
        }

        let win_path = is_win_path(s);
        if win_path {
            self.win_path_hits += 1;
            self.file_path_hits += 1;
        } else if is_unix_file_path(s) {
            self.file_path_hits += 1;
        }

        if is_network_proto(s) {
            self.proto_hits += 1;
        }
        if is_outcome_token(s) {
            self.outcome_hits += 1;
        }
    }

    /// Merge a per-sample wildcard accumulator into this cluster-wide accumulator, incrementing
    /// `total_seen` and `non_empty_count` at most once per sample so `null_rate` stays exact.
    fn merge_wildcard_sample(&mut self, other: FieldAccumulator) {
        self.total_seen += 1;
        if other.non_empty_count > 0 {
            self.non_empty_count += 1;
        }
        self.observed_values += other.observed_values;
        for v in other.distinct_values {
            self.distinct_values.insert(v);
        }
        for v in other.sample_values {
            if self.sample_values.len() < MAX_SAMPLE_VALUES && !self.sample_values.contains(&v) {
                self.sample_values.push(v);
            }
        }
        self.ip_hits += other.ip_hits;
        self.ip_port_hits += other.ip_port_hits;
        self.port_hits += other.port_hits;
        self.int_hits += other.int_hits;
        self.float_hits += other.float_hits;
        self.bool_hits += other.bool_hits;
        self.rfc3339_hits += other.rfc3339_hits;
        self.utc_space_ts_hits += other.utc_space_ts_hits;
        self.epoch_ms_hits += other.epoch_ms_hits;
        self.epoch_ns_hits += other.epoch_ns_hits;
        self.epoch_sec_hits += other.epoch_sec_hits;
        self.date_only_hits += other.date_only_hits;
        self.time_only_hits += other.time_only_hits;
        self.email_hits += other.email_hits;
        self.domain_user_hits += other.domain_user_hits;
        self.url_hits += other.url_hits;
        self.url_path_hits += other.url_path_hits;
        self.http_method_hits += other.http_method_hits;
        self.http_status_hits += other.http_status_hits;
        self.sha256_hits += other.sha256_hits;
        self.kv_hash_hits += other.kv_hash_hits;
        self.dns_qtype_hits += other.dns_qtype_hits;
        self.dns_rcode_hits += other.dns_rcode_hits;
        self.domain_hits += other.domain_hits;
        for d in other.public_etld1s {
            self.public_etld1s.insert(d);
        }
        self.file_path_hits += other.file_path_hits;
        self.win_path_hits += other.win_path_hits;
        self.proto_hits += other.proto_hits;
        self.outcome_hits += other.outcome_hits;
    }

    fn finalize(self, cluster_sample_count: usize) -> FieldShapeProfile {
        let denom = self.observed_values.max(1) as f64;
        let ratio = |hits: usize| -> f64 {
            if self.observed_values == 0 {
                0.0
            } else {
                hits as f64 / denom
            }
        };
        let null_rate = if cluster_sample_count == 0 {
            1.0
        } else {
            let missing = cluster_sample_count.saturating_sub(self.non_empty_count);
            (missing as f64 / cluster_sample_count as f64).clamp(0.0, 1.0)
        };

        FieldShapeProfile {
            path: self.path,
            path_segments: self.path_segments,
            leaf_name: self.leaf_name,
            total_seen: self.total_seen,
            non_empty_count: self.non_empty_count,
            null_rate,
            distinct_count: self.distinct_values.len(),
            sample_values: self.sample_values,
            ip_ratio: ratio(self.ip_hits),
            ip_port_ratio: ratio(self.ip_port_hits),
            port_ratio: ratio(self.port_hits),
            int_ratio: ratio(self.int_hits),
            float_ratio: ratio(self.float_hits),
            bool_ratio: ratio(self.bool_hits),
            rfc3339_ratio: ratio(self.rfc3339_hits),
            utc_space_ts_ratio: ratio(self.utc_space_ts_hits),
            epoch_ms_ratio: ratio(self.epoch_ms_hits),
            epoch_ns_ratio: ratio(self.epoch_ns_hits),
            epoch_sec_ratio: ratio(self.epoch_sec_hits),
            date_only_ratio: ratio(self.date_only_hits),
            time_only_ratio: ratio(self.time_only_hits),
            email_ratio: ratio(self.email_hits),
            domain_user_ratio: ratio(self.domain_user_hits),
            url_ratio: ratio(self.url_hits),
            url_path_ratio: ratio(self.url_path_hits),
            http_method_ratio: ratio(self.http_method_hits),
            http_status_ratio: ratio(self.http_status_hits),
            sha256_ratio: ratio(self.sha256_hits),
            kv_hash_ratio: ratio(self.kv_hash_hits),
            dns_qtype_ratio: ratio(self.dns_qtype_hits),
            dns_rcode_ratio: ratio(self.dns_rcode_hits),
            domain_ratio: ratio(self.domain_hits),
            public_etld1_count: self.public_etld1s.len(),
            file_path_ratio: ratio(self.file_path_hits),
            win_path_ratio: ratio(self.win_path_hits),
            proto_ratio: ratio(self.proto_hits),
            outcome_ratio: ratio(self.outcome_hits),
            is_array: self.is_array,
        }
    }
}

fn profile_cluster_fields(
    objects: &[&JsonMap<String, JsonValue>],
) -> BTreeMap<String, FieldShapeProfile> {
    let mut accumulators: BTreeMap<String, FieldAccumulator> = BTreeMap::new();
    let mut path_buf: Vec<String> = Vec::with_capacity(MAX_FLATTEN_DEPTH);

    for obj in objects {
        flatten_object_into(obj, &mut path_buf, &mut accumulators);
    }

    // Prune redundant wildcard paths (`a.*.b.*.c`) when every array along the path
    // was strictly single-element across the entire cluster (`a.0.b.0.c` has the
    // exact same observed count and non-empty count), preventing wrapper arrays
    // (e.g. Logflare/Supabase `metadata[0].request[0].headers[0]`) from double-counting
    // entity coverage or inflating LLM prompts.
    let redundant_wildcards: Vec<String> = accumulators
        .iter()
        .filter_map(|(path, acc)| {
            if !acc.path_segments.iter().any(|s| s == "*") {
                return None;
            }
            let zero_path = acc
                .path_segments
                .iter()
                .map(|s| if s == "*" { "0" } else { s.as_str() })
                .collect::<Vec<_>>()
                .join(".");
            let zero_acc = accumulators.get(&zero_path)?;
            if acc.observed_values == zero_acc.observed_values
                && acc.non_empty_count == zero_acc.non_empty_count
            {
                Some(path.clone())
            } else {
                None
            }
        })
        .collect();
    for path in redundant_wildcards {
        accumulators.remove(&path);
    }

    let sample_count = objects.len();
    accumulators
        .into_iter()
        .map(|(k, acc)| (k, acc.finalize(sample_count)))
        .collect()
}

const KV_ARRAY_KEY_CANON: &[&str] = &[
    "name",
    "key",
    "k",
    "field",
    "property",
    "property_name",
    "attribute",
    "attr",
    "param",
    "parameter",
    "header",
    "tag",
    "label",
    "claim",
    "setting",
    "algorithm",
];
const KV_ARRAY_VALUE_CANON: &[&str] = &[
    "#text",
    "text",
    "value",
    "val",
    "v",
    "$t",
    "_text",
    "new_value",
    "after",
    "current_value",
    "data",
    "content",
    "result",
];

pub(crate) struct KvObjectEntry<'a> {
    pub(crate) key_field: &'a str,
    pub(crate) key_value: &'a str,
    pub(crate) value_pair: Option<(&'a str, &'a JsonValue)>,
}

/// Structural KV-array element detector supporting arbitrary vendor naming:
/// - Explicit key-role + value-role names (including `NewValue` for O365 `ModifiedProperties`)
/// - Arbitrary 2-key `{KeyRole, <any scalar value field>}` pairs
/// - XML empty single-attribute `<Data Name="..."/>` (`{"@Name": "..."}`)
pub(crate) fn extract_kv_object_entry(obj: &JsonMap<String, JsonValue>) -> Option<KvObjectEntry<'_>> {
    if obj.is_empty() || obj.len() > 5 {
        return None;
    }
    let (key_field, key_value) = obj.iter().find_map(|(k, v)| {
        let canon = canonical_snake_ident(k);
        if !KV_ARRAY_KEY_CANON.contains(&canon.as_str()) {
            return None;
        }
        let s = v.as_str()?.trim();
        if is_empty_sentinel(s) || s.len() > 96 || s.bytes().filter(|&b| b == b' ').count() > 4 {
            return None;
        }
        Some((k.as_str(), s))
    })?;

    // 1. Prefer canonical value-role field in priority order (`#text`/`value`/`new_value`/etc.)
    let mut value_pair: Option<(&str, &JsonValue)> = None;
    'outer: for &want in KV_ARRAY_VALUE_CANON {
        for (k, v) in obj {
            if k.as_str() == key_field || v.is_object() || v.is_array() {
                continue;
            }
            if k == want || canonical_snake_ident(k) == want {
                value_pair = Some((k.as_str(), v));
                break 'outer;
            }
        }
    }

    // 2. For 2-key `{KeyRole, AnyOtherScalarField}` objects, treat the other scalar field as value.
    if value_pair.is_none() && obj.len() == 2 {
        value_pair = obj.iter().find_map(|(k, v)| {
            if k.as_str() != key_field && !v.is_object() && !v.is_array() {
                Some((k.as_str(), v))
            } else {
                None
            }
        });
    }

    // 3. Only allow `value_pair: None` for XML empty-element `<Data Name="..."/>` (`@Name` only).
    if value_pair.is_none() && !(obj.len() == 1 && key_field.starts_with('@')) {
        return None;
    }

    Some(KvObjectEntry {
        key_field,
        key_value,
        value_pair,
    })
}

pub(crate) fn is_kv_object_array(arr: &[JsonValue]) -> bool {
    let mut kv_with_value = 0usize;
    let mut xml_empty = 0usize;
    let mut obj_count = 0usize;
    for elem in arr.iter().take(KV_ARRAY_MAX_SAMPLE_ELEMENTS) {
        if let JsonValue::Object(obj) = elem {
            obj_count += 1;
            if let Some(entry) = extract_kv_object_entry(obj) {
                if entry.value_pair.is_some() {
                    kv_with_value += 1;
                } else {
                    xml_empty += 1;
                }
            }
        }
    }
    obj_count > 0 && kv_with_value > 0 && (kv_with_value + xml_empty) * 2 >= obj_count
}

fn flatten_object_into(
    obj: &JsonMap<String, JsonValue>,
    segments: &mut Vec<String>,
    accumulators: &mut BTreeMap<String, FieldAccumulator>,
) {
    for (key, value) in obj {
        segments.push(key.clone());
        let path = segments.join(".");

        match value {
            JsonValue::Object(child) => {
                if child.is_empty() {
                    let acc = accumulators
                        .entry(path)
                        .or_insert_with(|| FieldAccumulator::new(segments));
                    acc.total_seen += 1;
                } else if segments.len() < MAX_FLATTEN_DEPTH {
                    // Single-element XML `<Data Name="K">V</Data>` collapse: expose virtual KV entry too.
                    if let Some(KvObjectEntry {
                        key_field: kf,
                        key_value: kv,
                        value_pair: Some((vf, val)),
                    }) = extract_kv_object_entry(child)
                    {
                        let virt_path = format!("{path}[{kf}={kv}].{vf}");
                        let mut virt_segs = segments.clone();
                        virt_segs.push(format!("[{kf}={kv}]"));
                        virt_segs.push(vf.to_string());
                        let kv_acc = accumulators.entry(virt_path.clone()).or_insert_with(|| {
                            let mut a = FieldAccumulator::new(&virt_segs);
                            a.path = virt_path;
                            a.leaf_name = kv.to_ascii_lowercase();
                            a
                        });
                        kv_acc.total_seen += 1;
                        match val {
                            JsonValue::String(s) if !is_empty_sentinel(s.trim()) => {
                                kv_acc.non_empty_count += 1;
                                kv_acc.observe_scalar(val);
                            }
                            JsonValue::Number(_) | JsonValue::Bool(_) => {
                                kv_acc.non_empty_count += 1;
                                kv_acc.observe_scalar(val);
                            }
                            _ => {}
                        }
                    }
                    // XML elements with optional attributes (e.g. `<EventID Qualifiers="0">1001</EventID>`
                    // or Microsoft NPS `<User-Name data_type="1">CORP\alice</User-Name>`) parse as
                    // `{"@attr":"v","#text":"1001"}` or `{"@attr":"v","text":"CORP\\alice"}`.
                    // Observe `#text` directly on parent path AND assign the parent element's semantic
                    // `leaf_name` to the child `text`/`#text` entry (preserving exact VRL `path_segments`).
                    if let Some((tk, text_val)) = child
                        .get_key_value("#text")
                        .or_else(|| child.get_key_value("text"))
                    {
                        let only_text_and_attrs = child
                            .keys()
                            .all(|k| k == "#text" || k == "text" || k.starts_with('@'));
                        let has_xml_attr = child.keys().any(|k| k.starts_with('@'));
                        if !text_val.is_object() && !text_val.is_array() && only_text_and_attrs {
                            if tk == "#text" {
                                let parent_acc = accumulators
                                    .entry(path.clone())
                                    .or_insert_with(|| FieldAccumulator::new(segments));
                                parent_acc.total_seen += 1;
                                match text_val {
                                    JsonValue::String(s) if !is_empty_sentinel(s.trim()) => {
                                        parent_acc.non_empty_count += 1;
                                        parent_acc.observe_scalar(text_val);
                                    }
                                    JsonValue::Number(_) | JsonValue::Bool(_) => {
                                        parent_acc.non_empty_count += 1;
                                        parent_acc.observe_scalar(text_val);
                                    }
                                    _ => {}
                                }
                            }
                            if has_xml_attr {
                                let text_path = format!("{path}.{tk}");
                                let mut text_segs = segments.clone();
                                text_segs.push(tk.clone());
                                let parent_leaf = normalize_field_leaf_name(key).replace('-', "_");
                                let text_acc = accumulators.entry(text_path).or_insert_with(|| {
                                    let mut a = FieldAccumulator::new(&text_segs);
                                    a.leaf_name = parent_leaf.clone();
                                    a
                                });
                                text_acc.leaf_name = parent_leaf;
                            }
                        }
                    }
                    flatten_object_into(child, segments, accumulators);
                } else {
                    let acc = accumulators
                        .entry(path)
                        .or_insert_with(|| FieldAccumulator::new(segments));
                    acc.total_seen += 1;
                    acc.non_empty_count += 1;
                }
            }
            JsonValue::Array(arr) => {
                let acc = accumulators
                    .entry(path.clone())
                    .or_insert_with(|| FieldAccumulator::new(segments));
                acc.is_array = true;
                acc.total_seen += 1;
                if !arr.is_empty() {
                    let mut had_non_empty = false;
                    for elem in arr {
                        match elem {
                            JsonValue::Null => {}
                            JsonValue::String(s) if is_empty_sentinel(s.trim()) => {}
                            JsonValue::String(_) | JsonValue::Number(_) | JsonValue::Bool(_) => {
                                had_non_empty = true;
                                acc.observe_scalar(elem);
                            }
                            JsonValue::Object(_) | JsonValue::Array(_) => {
                                had_non_empty = true;
                            }
                        }
                    }
                    if had_non_empty {
                        acc.non_empty_count += 1;
                    }
                    if is_kv_object_array(arr) {
                        // Inspect up to 32 KV elements in `Data[]`/KV arrays (e.g. Windows Event XML
                        // `<EventData><Data Name="TargetUserName">V</Data>`) so high-signal fields
                        // like `TargetUserName`, `IpAddress`, and `CommandLine` are visible to the
                        // profiler, class ranker, and LLM.
                        for elem in arr.iter().take(KV_ARRAY_MAX_SAMPLE_ELEMENTS) {
                            if let JsonValue::Object(elem_obj) = elem {
                                if let Some(KvObjectEntry {
                                    key_field: kf,
                                    key_value: kv,
                                    value_pair: val_opt,
                                }) = extract_kv_object_entry(elem_obj)
                                {
                                    let vf = val_opt.map(|(f, _)| f).unwrap_or("#text");
                                    let virt_path = format!("{path}[{kf}={kv}].{vf}");
                                    let mut virt_segs = segments.clone();
                                    virt_segs.push(format!("[{kf}={kv}]"));
                                    virt_segs.push(vf.to_string());
                                    let kv_acc = accumulators
                                        .entry(virt_path.clone())
                                        .or_insert_with(|| {
                                            let mut a = FieldAccumulator::new(&virt_segs);
                                            a.path = virt_path;
                                            a.leaf_name = kv.to_ascii_lowercase();
                                            a
                                        });
                                    kv_acc.total_seen += 1;
                                    if let Some((_, val)) = val_opt {
                                        match val {
                                            JsonValue::String(s) if !is_empty_sentinel(s.trim()) => {
                                                kv_acc.non_empty_count += 1;
                                                kv_acc.observe_scalar(val);
                                            }
                                            JsonValue::Number(_) | JsonValue::Bool(_) => {
                                                kv_acc.non_empty_count += 1;
                                                kv_acc.observe_scalar(val);
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                            }
                        }
                    } else if segments.len() + 1 < MAX_FLATTEN_DEPTH {
                        // Keep indexed (`0`/`1`) and wildcard (`*`) array traversals separate so
                        // nested arrays (`metadata[0].request[0].headers[0]`) never produce 2^d
                        // hybrid paths (`metadata.0.request.*.headers.0`).
                        let in_wildcard = segments.iter().any(|s| s == "*");
                        let in_index = segments.iter().any(|s| {
                            !s.is_empty() && s.len() <= 2 && s.bytes().all(|b| b.is_ascii_digit())
                        });
                        let mut has_obj_elem = false;
                        if !in_wildcard {
                            // Flatten index-0 and index-1 object fields (e.g. Okta `target[0]` User
                            // and `target[1]` UserGroup) so models and offline synth can bind both on Round 1.
                            for (arr_idx, elem) in arr.iter().take(2).enumerate() {
                                if let JsonValue::Object(elem_obj) = elem {
                                    if !elem_obj.is_empty() {
                                        has_obj_elem = true;
                                        segments.push(arr_idx.to_string());
                                        flatten_object_into(elem_obj, segments, accumulators);
                                        segments.pop();
                                    }
                                }
                            }
                        }
                        // Also profile element-projected wildcard paths (`arr.*.<subpath>`) across up
                        // to 16 object elements with exact per-sample `total_seen`/`non_empty_count`
                        // so attachments at `msgParts[1+]` or nested `msgParts.*.urls.*.url` are
                        // visible without positional guessing.
                        if !in_index
                            && (has_obj_elem
                                || arr
                                    .iter()
                                    .take(16)
                                    .any(|e| matches!(e, JsonValue::Object(m) if !m.is_empty())))
                        {
                            let mut sample_wild: BTreeMap<String, FieldAccumulator> = BTreeMap::new();
                            segments.push("*".to_string());
                            for elem in arr.iter().take(16) {
                                if let JsonValue::Object(elem_obj) = elem {
                                    if !elem_obj.is_empty() {
                                        flatten_object_into(elem_obj, segments, &mut sample_wild);
                                    }
                                }
                            }
                            segments.pop();
                            for (wpath, wacc) in sample_wild {
                                let target = accumulators.entry(wpath).or_insert_with(|| {
                                    let mut a = FieldAccumulator::new(&wacc.path_segments);
                                    a.path = wacc.path.clone();
                                    a.leaf_name = wacc.leaf_name.clone();
                                    a
                                });
                                target.merge_wildcard_sample(wacc);
                            }
                        }
                    }
                }
            }
            JsonValue::Null => {
                let acc = accumulators
                    .entry(path)
                    .or_insert_with(|| FieldAccumulator::new(segments));
                acc.total_seen += 1;
            }
            JsonValue::String(s) => {
                let acc = accumulators
                    .entry(path)
                    .or_insert_with(|| FieldAccumulator::new(segments));
                acc.total_seen += 1;
                if !is_empty_sentinel(s.trim()) {
                    acc.non_empty_count += 1;
                    acc.observe_scalar(value);
                }
            }
            JsonValue::Number(_) | JsonValue::Bool(_) => {
                let acc = accumulators
                    .entry(path)
                    .or_insert_with(|| FieldAccumulator::new(segments));
                acc.total_seen += 1;
                acc.non_empty_count += 1;
                acc.observe_scalar(value);
            }
        }

        segments.pop();
    }
}

fn is_empty_sentinel(s: &str) -> bool {
    s.is_empty() || s == "-"
}

fn truncate_sample(s: &str) -> String {
    if s.chars().count() <= MAX_SAMPLE_VALUE_CHARS {
        s.to_string()
    } else {
        s.chars().take(MAX_SAMPLE_VALUE_CHARS).collect()
    }
}

// --- Value-shape predicates ---

fn is_rfc3339(s: &str) -> bool {
    s.len() >= 20
        && (DateTime::parse_from_rfc3339(s).is_ok()
            || DateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f%z").is_ok()
            || DateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%z").is_ok())
}

fn is_utc_space_ts(s: &str) -> bool {
    // IBM DB2 / AS/400 ISO-hyphenated timestamps (`2026-11-28-14.22.01.123456`)
    if s.len() >= 19
        && s.as_bytes().get(4) == Some(&b'-')
        && s.as_bytes().get(10) == Some(&b'-')
        && (NaiveDateTime::parse_from_str(s, "%Y-%m-%d-%H.%M.%S%.f").is_ok()
            || NaiveDateTime::parse_from_str(s, "%Y-%m-%d-%H.%M.%S").is_ok())
    {
        return true;
    }
    if s.len() < 17 || !s.contains(' ') {
        return false;
    }
    let clean = s
        .strip_suffix(" UTC")
        .or_else(|| s.strip_suffix(" GMT"))
        .or_else(|| s.strip_suffix('Z'))
        .unwrap_or(s);
    // Strip optional trailing numeric timezone offset (` +0000`, ` -0500`)
    let clean = if clean.len() > 6
        && clean.as_bytes()[clean.len() - 6] == b' '
        && matches!(clean.as_bytes()[clean.len() - 5], b'+' | b'-')
        && clean[clean.len() - 4..].bytes().all(|b| b.is_ascii_digit())
    {
        &clean[..clean.len() - 6]
    } else {
        clean
    };
    let clean_comma = if clean.contains(',') && clean.as_bytes().get(19) == Some(&b',') {
        std::borrow::Cow::Owned(clean.replacen(',', ".", 1))
    } else {
        std::borrow::Cow::Borrowed(clean)
    };
    let clean = clean_comma.as_ref();
    NaiveDateTime::parse_from_str(clean, "%Y-%m-%d %H:%M:%S%.f").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%Y-%m-%d %H:%M:%S").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%m-%d-%Y %H:%M:%S%.f").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%m-%d-%Y %H:%M:%S").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%d-%m-%Y %H:%M:%S%.f").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%d-%m-%Y %H:%M:%S").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%Y%m%d %H:%M:%S%.f").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%Y%m%d %H:%M:%S").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%Y/%m/%d %H:%M:%S%.f").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%Y/%m/%d %H:%M:%S").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%m/%d/%Y %I:%M:%S%.f %p").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%m/%d/%Y %I:%M:%S %p").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%m/%d/%Y %H:%M:%S%.f").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%m/%d/%Y %H:%M:%S").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%m/%d/%Y, %I:%M:%S%.f %p").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%m/%d/%Y, %I:%M:%S %p").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%m/%d/%Y, %H:%M:%S%.f").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%m/%d/%Y, %H:%M:%S").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%d/%m/%Y, %H:%M:%S%.f").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%d/%m/%Y, %H:%M:%S").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%d/%m/%Y, %I:%M:%S%.f %p").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%d/%m/%Y, %I:%M:%S %p").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%d/%m/%Y %H:%M:%S%.f").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%d/%m/%Y %H:%M:%S").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%b %e %Y %H:%M:%S%.f").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%b %e %Y %H:%M:%S").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%e %b %Y %H:%M:%S%.f").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%e %b %Y %H:%M:%S").is_ok()
}

fn is_ctime_or_apache_err_ts(s: &str) -> bool {
    if s.len() < 20 || s.len() > 40 {
        return false;
    }
    let clean = s
        .strip_suffix(" UTC")
        .or_else(|| s.strip_suffix(" GMT"))
        .unwrap_or(s);
    NaiveDateTime::parse_from_str(clean, "%a %b %e %H:%M:%S%.f %Y").is_ok()
        || NaiveDateTime::parse_from_str(clean, "%a %b %e %H:%M:%S %Y").is_ok()
}

fn is_ip_port_or_iface(s: &str) -> bool {
    if s.parse::<SocketAddr>().is_ok() {
        return true;
    }
    // Firewall 3-part `ip:port:iface` endpoints (e.g. SonicWall `10.20.1.15:51422:X0`)
    if let Some((host_port, iface)) = s.rsplit_once(':') {
        if !iface.is_empty()
            && iface.len() <= 32
            && iface
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-'))
            && host_port.parse::<SocketAddr>().is_ok()
        {
            return true;
        }
    }
    false
}

fn is_date_only(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
        && chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").is_ok()
    {
        return true;
    }
    if b.len() == 10
        && b[2] == b'/'
        && b[5] == b'/'
        && b[0..2].iter().all(u8::is_ascii_digit)
        && b[3..5].iter().all(u8::is_ascii_digit)
        && b[6..10].iter().all(u8::is_ascii_digit)
        && (chrono::NaiveDate::parse_from_str(s, "%m/%d/%Y").is_ok()
            || chrono::NaiveDate::parse_from_str(s, "%d/%m/%Y").is_ok())
    {
        return true;
    }
    if b.len() == 8
        && b[2] == b'/'
        && b[5] == b'/'
        && b[0..2].iter().all(u8::is_ascii_digit)
        && b[3..5].iter().all(u8::is_ascii_digit)
        && b[6..8].iter().all(u8::is_ascii_digit)
        && (chrono::NaiveDate::parse_from_str(s, "%m/%d/%y").is_ok()
            || chrono::NaiveDate::parse_from_str(s, "%d/%m/%y").is_ok())
    {
        return true;
    }
    false
}

fn is_time_only(s: &str) -> bool {
    if s.len() < 8 || s.len() > 24 {
        return false;
    }
    let core = s.trim_end_matches('Z');
    let b = core.as_bytes();
    if b.len() < 8 || b[2] != b':' || b[5] != b':' {
        return false;
    }
    chrono::NaiveTime::parse_from_str(core, "%H:%M:%S%.f").is_ok()
        || chrono::NaiveTime::parse_from_str(core, "%H:%M:%S").is_ok()
}

fn is_email_bare(s: &str) -> bool {
    if s.len() < 5 || s.len() > 254 || s.contains(char::is_whitespace) || s.contains('/') || s.contains('\\') {
        return false;
    }
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty() && !domain.contains('@') && is_domain_name(domain)
}

fn is_email(s: &str) -> bool {
    if is_email_bare(s) {
        return true;
    }
    // RFC-5322 `"Display Name <user@domain.com>"`
    if let (Some(open), Some(close)) = (s.rfind('<'), s.rfind('>')) {
        if open < close && is_email_bare(s[open + 1..close].trim()) {
            return true;
        }
    }
    false
}

fn is_domain_user(s: &str) -> bool {
    if s.contains(':') || s.starts_with('\\') {
        return false;
    }
    let Some((domain, user)) = s.split_once('\\') else {
        return false;
    };
    if user.contains('\\') || domain.is_empty() || user.is_empty() {
        return false;
    }
    if domain.len() > 64 || user.len() > 64 {
        return false;
    }
    domain
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ' '))
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '$' | ' '))
        && domain.chars().any(|c| c.is_ascii_alphabetic())
        && user.chars().any(|c| c.is_ascii_alphanumeric())
}

fn is_url(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    (lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ftp://")
        || lower.starts_with("ws://")
        || lower.starts_with("wss://"))
        && !s.contains(char::is_whitespace)
        && s.len() > 8
}

fn is_url_path(s: &str) -> bool {
    s.starts_with('/')
        && !s.starts_with("//")
        && !s.contains('\\')
        && !s.contains(char::is_whitespace)
        && s.is_ascii()
}

fn is_http_method(s: &str) -> bool {
    matches!(
        s,
        "GET" | "POST" | "PUT" | "DELETE" | "HEAD" | "OPTIONS" | "PATCH" | "CONNECT" | "TRACE"
    )
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_kv_hash_list(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:^|[,;\s])(?:SHA256=[0-9a-f]{64}|MD5=[0-9a-f]{32}|SHA1=[0-9a-f]{40}|SHA512=[0-9a-f]{128}|IMPHASH=[0-9a-f]{32})(?:$|[,;\s])",
        )
        .expect("kv hash regex")
    });
    re.is_match(s)
}

fn is_dns_qtype(s: &str) -> bool {
    // `HTTPS` (RFC 9460 Type 65) and `ANY` are common English / HTTP-scheme words
    // in lowercase (`x-forwarded-proto: "https"`), so require uppercase for those.
    if matches!(s, "HTTPS" | "ANY") {
        return true;
    }
    matches!(
        s.to_ascii_uppercase().as_str(),
        "A" | "AAAA"
            | "CNAME"
            | "MX"
            | "NS"
            | "PTR"
            | "SOA"
            | "SRV"
            | "TXT"
            | "CAA"
            | "SVCB"
            | "NAPTR"
            | "SPF"
            | "DS"
            | "DNSKEY"
            | "RRSIG"
            | "NSEC"
            | "TLSA"
    )
}

fn is_dns_rcode(s: &str) -> bool {
    matches!(
        s.to_ascii_uppercase().as_str(),
        "NOERROR"
            | "NXDOMAIN"
            | "SERVFAIL"
            | "FORMERR"
            | "NOTIMP"
            | "REFUSED"
            | "YXDOMAIN"
            | "YXRRSET"
            | "NXRRSET"
            | "NOTAUTH"
            | "NOTZONE"
    )
}

fn is_file_extension_tld(tld: &str) -> bool {
    matches!(
        tld,
        "exe"
            | "dll"
            | "sys"
            | "bat"
            | "cmd"
            | "ps1"
            | "sh"
            | "py"
            | "js"
            | "ts"
            | "json"
            | "xml"
            | "yaml"
            | "yml"
            | "log"
            | "txt"
            | "csv"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "svg"
            | "ico"
            | "css"
            | "html"
            | "htm"
            | "pdf"
            | "zip"
            | "gz"
            | "tar"
            | "rar"
            | "7z"
            | "msi"
            | "cab"
            | "lnk"
            | "vbs"
            | "jar"
            | "war"
            | "conf"
            | "cfg"
            | "ini"
            | "tmp"
            | "bak"
            | "dmp"
            | "pdb"
            | "so"
            | "dylib"
            | "bin"
            | "dat"
            | "db"
            | "sqlite"
            | "evtx"
            | "pcap"
            | "pem"
            | "crt"
            | "key"
            | "doc"
            | "docx"
            | "xls"
            | "xlsx"
            | "ppt"
            | "pptx"
    )
}

fn is_domain_name(s: &str) -> bool {
    let trimmed = s.strip_suffix('.').unwrap_or(s);
    if trimmed.len() < 3
        || trimmed.len() > 253
        || !trimmed.contains('.')
        || trimmed.parse::<IpAddr>().is_ok()
    {
        return false;
    }
    if trimmed.bytes().any(|b| {
        !(b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
    }) {
        return false;
    }

    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return false;
        }
    }

    let tld = labels.last().copied().unwrap_or_default().to_ascii_lowercase();
    if tld.len() < 2 || tld.len() > 24 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    if is_file_extension_tld(&tld) {
        return false;
    }
    true
}

/// Extract the registrable public eTLD+1 domain from a hostname, returning `None` for
/// private/internal domains (`.local`, `.internal`, `.lan`, `.corp`, `.home`, `.arpa`, etc.)
/// or non-domain strings.
pub fn extract_public_etld1(host: &str) -> Option<String> {
    let trimmed = host.trim().strip_suffix('.').unwrap_or(host.trim());
    if !is_domain_name(trimmed) {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    let tld = *labels.last()?;

    // Exclude internal / non-public TLDs (critical for SEM001 accuracy!)
    if matches!(
        tld,
        "local"
            | "internal"
            | "lan"
            | "corp"
            | "home"
            | "arpa"
            | "localhost"
            | "localdomain"
            | "intranet"
            | "private"
            | "invalid"
            | "test"
            | "example"
            | "localnet"
            | "ad"
            | "box"
    ) {
        return None;
    }

    let n = labels.len();
    if n >= 3 {
        let last_two = format!("{}.{}", labels[n - 2], labels[n - 1]);
        let is_multipart_psl = matches!(
            last_two.as_str(),
            "co.uk"
                | "org.uk"
                | "gov.uk"
                | "ac.uk"
                | "com.au"
                | "net.au"
                | "org.au"
                | "co.jp"
                | "ne.jp"
                | "or.jp"
                | "com.br"
                | "com.cn"
                | "co.in"
                | "co.nz"
                | "co.za"
                | "com.sg"
                | "com.mx"
                | "com.tr"
                | "com.tw"
                | "com.hk"
                | "co.kr"
                | "com.ar"
                | "com.pl"
                | "eu.org"
                | "amazonaws.com"
                | "cloudfront.net"
                | "github.io"
                | "azurewebsites.net"
                | "googleapis.com"
                | "appspot.com"
        );
        if is_multipart_psl {
            return Some(format!("{}.{}", labels[n - 3], last_two));
        }
    }

    Some(format!("{}.{}", labels[n - 2], labels[n - 1]))
}

fn is_win_path(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        return true;
    }
    // UNC path \\server\share
    if let Some(rest) = s.strip_prefix("\\\\") {
        return rest.contains('\\') && !rest.starts_with('\\');
    }
    false
}

fn is_unix_file_path(s: &str) -> bool {
    if !s.starts_with('/') || s.len() < 4 || s.contains(char::is_whitespace) || s.contains('?') {
        return false;
    }
    const UNIX_ROOTS: &[&str] = &[
        "/usr/",
        "/bin/",
        "/sbin/",
        "/etc/",
        "/var/",
        "/tmp/",
        "/opt/",
        "/home/",
        "/root/",
        "/lib/",
        "/lib64/",
        "/proc/",
        "/sys/",
        "/dev/",
        "/run/",
        "/srv/",
        "/mnt/",
        "/media/",
        "/boot/",
        "/System/",
        "/Library/",
        "/Applications/",
        "/Users/",
        "/private/",
    ];
    UNIX_ROOTS.iter().any(|prefix| s.starts_with(prefix))
}

fn is_network_proto(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "tcp"
            | "udp"
            | "icmp"
            | "icmpv6"
            | "http"
            | "https"
            | "tls"
            | "ssl"
            | "dns"
            | "ssh"
            | "rdp"
            | "smb"
            | "ftp"
            | "smtp"
            | "imap"
            | "pop3"
            | "ldap"
            | "ldaps"
            | "kerberos"
            | "ntp"
            | "snmp"
            | "gre"
            | "esp"
            | "ah"
            | "sctp"
            | "quic"
            | "ipv4"
            | "ipv6"
    )
}

fn is_outcome_token(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "allow"
            | "allowed"
            | "permit"
            | "permitted"
            | "accept"
            | "accepted"
            | "pass"
            | "passed"
            | "success"
            | "succeeded"
            | "ok"
            | "block"
            | "blocked"
            | "deny"
            | "denied"
            | "drop"
            | "dropped"
            | "reject"
            | "rejected"
            | "fail"
            | "failed"
            | "failure"
            | "error"
            | "audit success"
            | "audit failure"
            | "quarantined"
            | "alert"
    )
}

fn is_uuid(s: &str) -> bool {
    let trimmed = s.trim_matches(|c| c == '{' || c == '}');
    if trimmed.len() != 36 {
        return false;
    }
    let bytes = trimmed.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

// ============================================================================
// 5. Conditional Key Mutual Information Multi-Event Discriminator Discovery
// ============================================================================

/// Detect an O(1) structural normalizer for candidate discriminator values (e.g. GCP Cloud Logging
/// `projects/<id>/logs/<log>`, AWS ARNs, or HTTP URLs) when `>= 80%` of values match a known family.
pub fn detect_discriminator_normalizer(raw_values: &[&str]) -> Option<DiscriminatorNormalize> {
    if raw_values.is_empty() {
        return None;
    }
    static GCP_LOG_NAME_RE: OnceLock<Regex> = OnceLock::new();
    static AWS_ARN_RE: OnceLock<Regex> = OnceLock::new();
    static HTTP_URL_RE: OnceLock<Regex> = OnceLock::new();

    let gcp_re = GCP_LOG_NAME_RE.get_or_init(|| {
        Regex::new(r"^(?:projects|organizations|folders|billingAccounts)/[^/]+/logs/.+")
            .expect("valid static GCP logName regex")
    });
    let arn_re = AWS_ARN_RE.get_or_init(|| {
        Regex::new(r"^arn:aws[a-z-]*:[^:]+:[^:]*:[^:]*:.+$")
            .expect("valid static AWS ARN regex")
    });
    let url_re = HTTP_URL_RE.get_or_init(|| {
        Regex::new(r"(?i)^https?://[^/]+/").expect("valid static URL prefix regex")
    });

    let total = raw_values.len();
    let mut gcp_hits = 0usize;
    let mut arn_hits = 0usize;
    let mut url_hits = 0usize;
    for &v in raw_values {
        if gcp_re.is_match(v) {
            gcp_hits += 1;
        } else if arn_re.is_match(v) {
            arn_hits += 1;
        } else if url_re.is_match(v) {
            url_hits += 1;
        }
    }
    if gcp_hits * 5 >= total * 4 {
        return Some(DiscriminatorNormalize::AfterDelimiter {
            delimiter: "/logs/".to_string(),
        });
    }
    if arn_hits * 5 >= total * 4 {
        return Some(DiscriminatorNormalize::AwsArnResource);
    }
    if url_hits * 5 >= total * 4 {
        return Some(DiscriminatorNormalize::UrlPath);
    }
    None
}

#[allow(clippy::type_complexity)]
fn discover_discriminator_and_split(
    parsed_rows: &[JsonMap<String, JsonValue>],
    data_indices: &[usize],
) -> (
    Option<Vec<String>>,
    Option<DiscriminatorNormalize>,
    f64,
    Vec<(Option<String>, Vec<usize>)>,
) {
    let n = parsed_rows.len();
    if n < 2 {
        return (None, None, 0.0, vec![(None, data_indices.to_vec())]);
    }

    // Collect non-null leaf key presence sets and scalar value maps per sample.
    let mut row_keys: Vec<BTreeSet<String>> = Vec::with_capacity(n);
    let mut row_scalars: Vec<HashMap<String, String>> = Vec::with_capacity(n);
    let mut path_segments_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut key_presence_counts: BTreeMap<String, usize> = BTreeMap::new();

    for row in parsed_rows {
        let mut keys = BTreeSet::new();
        let mut scalars = HashMap::new();
        let mut segs = Vec::with_capacity(MAX_FLATTEN_DEPTH);
        collect_row_keys_and_scalars(
            row,
            &mut segs,
            &mut keys,
            &mut scalars,
            &mut path_segments_map,
        );
        for k in &keys {
            *key_presence_counts.entry(k.clone()).or_default() += 1;
        }
        row_keys.push(keys);
        row_scalars.push(scalars);
    }

    let total_keys = key_presence_counts.len();
    let varying_keys: Vec<String> = key_presence_counts
        .iter()
        .filter(|(_, &cnt)| cnt > 0 && cnt < n)
        .map(|(k, _)| k.clone())
        .collect();

    let presence = KeyPresenceIndex::new(&row_keys, &varying_keys);
    let mut mi_by_partition: HashMap<Vec<u32>, f64> = HashMap::new();
    let folded_paths = FoldedPaths::new(path_segments_map.keys());

    // Profile fields across the whole batch to screen out non-discriminator shapes (timestamps, IPs, etc.).
    let row_refs: Vec<&JsonMap<String, JsonValue>> = parsed_rows.iter().collect();
    let batch_fields = profile_cluster_fields(&row_refs);

    let min_present = ((n as f64) * DISCRIMINATOR_MIN_COVERAGE).ceil() as usize;
    let frac_varying = if total_keys == 0 {
        0.0
    } else {
        varying_keys.len() as f64 / total_keys as f64
    };

    let mut best: Option<(Vec<String>, Option<DiscriminatorNormalize>, f64, f64)> = None; // (path_segments, normalizer, raw_avg_mi, ranked_score)

    if varying_keys.len() >= 3 && total_keys > 0 && frac_varying >= DISCRIMINATOR_MIN_VARYING_FRAC {
        let mi_cells = presence.cells();
        let mut mi_cells_left = DISCRIMINATOR_MAX_MI_CELLS;
        let mut candidates: Vec<(&String, &Vec<String>)> = path_segments_map.iter().collect();
        if candidates.len().saturating_mul(mi_cells) > DISCRIMINATOR_MAX_MI_CELLS {
            prioritize_candidates(&mut candidates, |path| {
                batch_fields.get(path).map_or(0, |shape| shape.non_empty_count)
            });
        }
        for (path, segs) in candidates {
            if segs.len() > 3 {
                continue;
            }
            let leaf = segs
                .last()
                .map(|s| normalize_field_leaf_name(s))
                .unwrap_or_default();

            if is_disallowed_discriminator_name(&leaf) {
                continue;
            }
            // Host/K8s/cloud label & tag maps (`node_labels.beta.kubernetes.io/arch`, `tags.*`,
            // `annotations.*`) are host metadata, never event-type router discriminators.
            if segs.len() >= 2
                && segs[..segs.len() - 1].iter().any(|s| {
                    matches!(
                        s.to_ascii_lowercase().as_str(),
                        "node_labels" | "labels" | "pod_labels" | "tags" | "annotations"
                    )
                })
            {
                continue;
            }

            let Some(shape) = batch_fields.get(path) else {
                continue;
            };
            if shape.is_array || shape.non_empty_count < min_present {
                continue;
            }
            // Reject mixed-case casing-drift siblings (e.g. `eventName` 4/8 + `eventname` 4/8)
            // when a single casing covers < 85% of rows so casing variants do not fracture routing.
            let has_case_sibling = folded_paths.has_case_sibling(path);
            if has_case_sibling && shape.non_empty_count * 100 < n * 85 {
                continue;
            }
            // Gather raw scalar values across rows first so structural normalizers (GCP `logName`,
            // AWS ARNs, URLs) can be detected before length/URL-shape filtering.
            let mut raw_values_opt: Vec<Option<&str>> = Vec::with_capacity(n);
            let mut raw_present: Vec<&str> = Vec::with_capacity(n);
            let mut raw_max_len = 0usize;
            for scalar_map in &row_scalars {
                if let Some(val) = scalar_map.get(path) {
                    raw_max_len = raw_max_len.max(val.len());
                    raw_present.push(val.as_str());
                    raw_values_opt.push(Some(val.as_str()));
                } else {
                    raw_values_opt.push(None);
                }
            }
            let present_cnt = raw_present.len();
            if present_cnt < min_present {
                continue;
            }
            let normalizer = detect_discriminator_normalizer(&raw_present);
            let allow_url_shape = matches!(normalizer, Some(DiscriminatorNormalize::UrlPath));
            if is_disallowed_discriminator_shape_with_url_opt(shape, allow_url_shape) {
                continue;
            }
            // Reject firewall/proxy outcome `action` fields (e.g. accept/deny/close/timeout) while
            // still allowing structured event-type `action` fields like GitHub Audit `repo.create`.
            if leaf == "action" && shape.outcome_ratio >= 0.30 {
                continue;
            }
            // Allow categorical log-stream `source` fields (e.g. Supabase `edge_logs`/`auth_logs`,
            // Splunk, Datadog, EventBridge), but reject network `source`/`destination` pairs.
            if leaf == "source" {
                let parent_prefix = if segs.len() > 1 {
                    format!("{}.", segs[..segs.len() - 1].join("."))
                } else {
                    String::new()
                };
                let has_dest_sibling = ["destination", "dst", "target"]
                    .iter()
                    .any(|leaf| folded_paths.contains(&format!("{parent_prefix}{leaf}")));
                if has_dest_sibling {
                    continue;
                }
            }
            // Reject free-text target/detail fields (`target_details`, `*_details`) and positional
            // epoch-prefixed queue IDs (`1795875721-01a2b3c4-0001[1234]:`) as discriminators.
            if leaf == "target_details"
                || leaf.ends_with("_details")
                || (leaf == "col_0"
                    && shape.sample_values.iter().any(|v| {
                        v.len() >= 11
                            && v.as_bytes()[..10].iter().all(u8::is_ascii_digit)
                            && v.as_bytes()[10] == b'-'
                    }))
            {
                continue;
            }

            if normalizer.is_some() && raw_max_len > 256 {
                continue;
            }

            // Compute normalized values (when a normalizer was detected) and evaluate cardinality,
            // length, and Conditional Key Mutual Information on the normalized keys so multi-tenant
            // prefixes (e.g. GCP projects/<id>/logs/...) collapse cleanly across tenants.
            let norm_owned: Vec<Option<String>> = match &normalizer {
                Some(norm) => raw_values_opt
                    .iter()
                    .map(|opt| opt.map(|v| norm.apply(v)))
                    .collect(),
                None => Vec::new(),
            };
            let values: Vec<Option<&str>> = if normalizer.is_some() {
                norm_owned.iter().map(|opt| opt.as_deref()).collect()
            } else {
                raw_values_opt
            };

            let mut distinct: HashSet<&str> = HashSet::new();
            let mut max_val_len = 0usize;
            let mut total_val_len = 0usize;
            let mut space_hits = 0usize;
            let mut uuid_hits = 0usize;
            let mut hex32_hits = 0usize;
            for val in values.iter().flatten() {
                max_val_len = max_val_len.max(val.len());
                total_val_len += val.len();
                if val.contains(' ') {
                    space_hits += 1;
                }
                if is_uuid(val) {
                    uuid_hits += 1;
                }
                if is_hex_32_id(val) {
                    hex32_hits += 1;
                }
                distinct.insert(*val);
            }

            let max_len_cap = if normalizer.is_some() { 96 } else { 64 };
            if distinct.len() < 2
                || distinct.len() > DISCRIMINATOR_MAX_DISTINCT
                || max_val_len > max_len_cap
                || uuid_hits * 2 >= present_cnt.max(1)
                || hex32_hits * 2 >= present_cnt.max(1)
            {
                continue;
            }

            // Reject high-cardinality / unique-record-ID columns (`distinct / present > 0.85` when
            // `present >= 4`), e.g. CloudTrail `eventID` (`ct-01..ct-09`) and Nginx `ssl_cipher`,
            // while still allowing recognized categorical event discriminators (such as numeric
            // Sysmon `event_id` 1/3/7/10/22 or 30-subtype `event_type`) when schema divergence is high.
            let name_bonus = discriminator_name_bonus(&leaf);
            let card_ratio = distinct.len() as f64 / present_cnt.max(1) as f64;
            let looks_unique_id = looks_like_unique_record_ids(&distinct);
            if looks_unique_id && (name_bonus == 0.0 || (card_ratio > 0.85 && present_cnt >= 4)) {
                continue;
            }
            if present_cnt >= 4 && card_ratio > 0.85 {
                let allow_high_card_event_disc = name_bonus >= 0.14
                    && !looks_unique_id
                    && frac_varying >= 0.45
                    && !matches!(leaf.as_str(), "id" | "uid");
                if !allow_high_card_event_disc {
                    continue;
                }
            }
            if distinct.len() == present_cnt && (name_bonus < 0.14 || frac_varying < 0.35) {
                continue;
            }

            let avg_len = total_val_len as f64 / present_cnt.max(1) as f64;
            if normalizer.is_some() && avg_len > 64.0 {
                continue;
            }
            let space_frac = space_hits as f64 / present_cnt.max(1) as f64;
            let short_multiword_label = name_bonus > 0.0 && avg_len <= 28.0 && max_val_len <= 36;
            // Spaceless structured identifiers (e.g. `pack/incident-response/process_events`,
            // `com.vendor.service.event_type`) are categorical keys, not free-text prose.
            let spaceless_avg_cap = if normalizer.is_some() { 64.0 } else { 56.0 };
            let is_spaceless_ident = space_frac == 0.0 && avg_len <= spaceless_avg_cap;
            let is_prose = (!is_spaceless_ident && avg_len > 36.0)
                || (space_frac > 0.40 && !short_multiword_label);
            if is_prose && name_bonus == 0.0 {
                continue;
            }

            // Compute average Conditional Key Mutual Information I(present(k); X_d) across varying keys k != path.
            // Keys present in the same rows share one computation, and so do candidates that split
            // the rows the same way (NAN-6314).
            let own_pattern = presence.pattern_of(path);
            let mi_count = varying_keys.len() - usize::from(own_pattern.is_some());
            if mi_count == 0 {
                continue;
            }
            let labels = partition_labels(&values);
            let mi_total = match mi_by_partition.get(&labels) {
                Some(total) => *total,
                None => {
                    if mi_cells_left < mi_cells {
                        continue;
                    }
                    mi_cells_left -= mi_cells;
                    let total = presence.mutual_information_total(&labels);
                    mi_by_partition.insert(labels.clone(), total);
                    total
                }
            };
            let mi_own = own_pattern.map_or(0.0, |p| presence.mutual_information(p, &labels));
            let mi_sum = (mi_total - mi_own).max(0.0);

            let avg_mi = mi_sum / mi_count as f64;
            let weighted_mi = mi_sum / total_keys as f64;
            if avg_mi <= DISCRIMINATOR_MIN_MI || weighted_mi < DISCRIMINATOR_MIN_WEIGHTED_MI {
                continue;
            }

            let prose_penalty = if is_prose { -0.25 } else { 0.0 };
            let high_card_penalty = if name_bonus == 0.0
                && present_cnt >= 6
                && (distinct.len() as f64 / present_cnt as f64) > 0.85
            {
                -0.10
            } else {
                0.0
            };
            let depth_bonus = if segs.len() == 1 { 0.02 } else { 0.0 };
            let score = avg_mi + name_bonus + depth_bonus + prose_penalty + high_card_penalty;

            let better = match &best {
                None => true,
                Some((best_segs, _, _, best_score)) => {
                    score > *best_score + 1e-9
                        || ((score - *best_score).abs() <= 1e-9 && segs < best_segs)
                }
            };
            if better {
                best = Some((segs.clone(), normalizer, avg_mi, score));
            }
        }
    }

    // Semantic multi-class fallback for fixed-schema SaaS feeds (e.g. Okta System Log, GitHub Audit)
    // and variable-width headerless CSV feeds (e.g. PAN-OS TRAFFIC/THREAT/url/vulnerability)
    // where a low-cardinality categorical column routes to >= 2 distinct OCSF classes.
    if best.is_none() {
        let is_positional_csv = path_segments_map
            .keys()
            .filter(|k| k.starts_with("col_"))
            .count()
            >= 4;
        let mut best_sem: Option<(Vec<String>, Option<DiscriminatorNormalize>, usize, f64)> = None;
        let mut classes_by_partition: HashMap<Vec<u32>, usize> = HashMap::new();
        let batch_cells = row_keys.iter().map(BTreeSet::len).sum::<usize>();
        let mut semantic_cells_left = DISCRIMINATOR_MAX_SEMANTIC_CELLS;
        for (path, segs) in &path_segments_map {
            if segs.is_empty() || segs.len() > 2 {
                continue;
            }
            let leaf = normalize_field_leaf_name(segs.last().expect("non-empty segs"));
            let canon_leaf = canonical_snake_ident(segs.last().expect("non-empty segs"));
            let is_named_sem = matches!(
                leaf.as_str(),
                "eventtype"
                    | "event_type"
                    | "event_id"
                    | "eventid"
                    | "event_code"
                    | "eventcode"
                    | "event"
                    | "event_kind"
                    | "eventkind"
                    | "eventname"
                    | "event_name"
                    | "operationname"
                    | "operation_name"
                    | "operation"
                    | "event_simplename"
                    | "eventsimplename"
                    | "fdr_event_type"
                    | "_path"
                    | "zeek_path"
                    | "actiontype"
                    | "action_type"
                    | "operation_type"
                    | "record_type"
                    | "recordtype"
                    | "workload"
                    | "service"
                    | "dataset"
                    | "sourcetype"
                    | "stream"
                    | "log_name"
                    | "logname"
                    | "channel"
                    | "category"
                    | "product"
                    | "blade"
                    | "module"
                    | "log_subtype"
                    | "logsubtype"
                    | "event_subtype"
                    | "eventsubtype"
                    | "action"
            ) || matches!(
                canon_leaf.as_str(),
                "event_type"
                    | "event_id"
                    | "event_code"
                    | "event_name"
                    | "operation_name"
                    | "record_type"
                    | "action_type"
                    | "log_name"
            );
            let is_pos_csv_cand = is_positional_csv && leaf.starts_with("col_");
            if !is_named_sem && !is_pos_csv_cand {
                continue;
            }
            let Some(shape) = batch_fields.get(path) else {
                continue;
            };
            if shape.is_array || shape.non_empty_count < min_present {
                continue;
            }
            let has_case_sibling = folded_paths.has_case_sibling(path);
            if has_case_sibling && shape.non_empty_count * 100 < n * 85 {
                continue;
            }
            if is_pos_csv_cand && (shape.int_ratio >= 0.5 || shape.proto_ratio >= 0.5 || shape.distinct_count > 8) {
                continue;
            }
            if leaf == "action" && shape.outcome_ratio >= 0.30 {
                continue;
            }
            // Reject free-text target/detail fields (`target_details`, `*_details`) and positional
            // epoch-prefixed queue IDs (`1795875721-01a2b3c4-0001[1234]:`) as discriminators.
            if leaf == "target_details"
                || leaf.ends_with("_details")
                || (leaf == "col_0"
                    && shape.sample_values.iter().any(|v| {
                        v.len() >= 11
                            && v.as_bytes()[..10].iter().all(u8::is_ascii_digit)
                            && v.as_bytes()[10] == b'-'
                    }))
            {
                continue;
            }

            let mut raw_present: Vec<&str> = Vec::with_capacity(n);
            let mut raw_max_len = 0usize;
            for scalar_map in &row_scalars {
                if let Some(val) = scalar_map.get(path) {
                    raw_max_len = raw_max_len.max(val.len());
                    raw_present.push(val.as_str());
                }
            }
            let present_cnt = raw_present.len();
            if present_cnt < min_present {
                continue;
            }
            let normalizer = detect_discriminator_normalizer(&raw_present);
            let allow_url_shape = matches!(normalizer, Some(DiscriminatorNormalize::UrlPath));
            if is_disallowed_discriminator_shape_with_url_opt(shape, allow_url_shape) {
                continue;
            }
            if normalizer.is_some() && raw_max_len > 256 {
                continue;
            }

            let mut by_val: BTreeMap<String, Vec<&JsonMap<String, JsonValue>>> = BTreeMap::new();
            let mut max_val_len = 0usize;
            let mut total_len = 0usize;
            let mut space_hits = 0usize;
            for (row_idx, scalar_map) in row_scalars.iter().enumerate() {
                if let Some(raw_val) = scalar_map.get(path) {
                    let norm_val = match &normalizer {
                        Some(norm) => norm.apply(raw_val),
                        None => raw_val.clone(),
                    };
                    max_val_len = max_val_len.max(norm_val.len());
                    total_len += norm_val.len();
                    if norm_val.contains(' ') {
                        space_hits += 1;
                    }
                    by_val.entry(norm_val).or_default().push(&parsed_rows[row_idx]);
                }
            }
            if by_val.len() < 2 || by_val.len() > DISCRIMINATOR_MAX_DISTINCT {
                continue;
            }
            let avg_len = total_len as f64 / present_cnt.max(1) as f64;
            let space_frac = space_hits as f64 / present_cnt.max(1) as f64;
            let avg_len_cap = if normalizer.is_some() { 64.0 } else { 48.0 };
            let max_len_cap = if normalizer.is_some() { 96 } else { usize::MAX };
            if max_val_len > max_len_cap || avg_len > avg_len_cap || space_frac > 0.40 {
                continue;
            }

            // Profiling the rows of every value costs one pass over the batch, so do it once per way
            // of splitting the rows, and stop at a ceiling no real batch comes near: a batch can
            // hold thousands of `<parent>.event` fields that each split it differently (NAN-6314).
            let normalized: Vec<Option<String>> = row_scalars
                .iter()
                .map(|scalars| {
                    let raw = scalars.get(path)?;
                    Some(normalizer.as_ref().map_or_else(|| raw.clone(), |norm| norm.apply(raw)))
                })
                .collect();
            let partition = partition_labels(
                &normalized.iter().map(Option::as_deref).collect::<Vec<_>>(),
            );
            let class_count = match classes_by_partition.get(&partition) {
                Some(count) => *count,
                None => {
                    if semantic_cells_left < batch_cells {
                        break;
                    }
                    semantic_cells_left -= batch_cells;
                    let mut distinct_classes: HashSet<u32> = HashSet::new();
                    for rows in by_val.values() {
                        let sub_fields = profile_cluster_fields(rows);
                        let cands =
                            rank_structured_candidates(&DetectedFormat::Json, &sub_fields, &[], &[]);
                        if let Some(top) = cands.first() {
                            if top.class_uid != 0 && top.score >= 3.0 {
                                distinct_classes.insert(top.class_uid);
                            }
                        }
                    }
                    classes_by_partition.insert(partition, distinct_classes.len());
                    distinct_classes.len()
                }
            };
            if class_count >= 2 {
                let bonus = discriminator_name_bonus(&leaf);
                let better = match &best_sem {
                    None => true,
                    Some((prev_segs, _, prev_cnt, prev_bonus)) => {
                        class_count > *prev_cnt
                            || (class_count == *prev_cnt && bonus > *prev_bonus + 1e-9)
                            || (class_count == *prev_cnt
                                && (bonus - *prev_bonus).abs() <= 1e-9
                                && segs < prev_segs)
                    }
                };
                if better {
                    best_sem = Some((segs.clone(), normalizer, class_count, bonus));
                }
            }
        }
        if let Some((segs, norm, _, bonus)) = best_sem {
            best = Some((segs, norm, 0.0, bonus));
        }
    }

    let Some((disc_segs, disc_norm, disc_mi, _)) = best else {
        return (None, None, 0.0, vec![(None, data_indices.to_vec())]);
    };

    let disc_key = disc_segs.join(".");
    let mut grouped: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (row_idx, &orig_idx) in data_indices.iter().enumerate() {
        let val = row_scalars[row_idx]
            .get(&disc_key)
            .map(|raw| match &disc_norm {
                Some(norm) => norm.apply(raw),
                None => raw.clone(),
            })
            .unwrap_or_else(|| "__other__".to_string());
        grouped.entry(val).or_default().push(orig_idx);
    }

    // Sort discriminator branches cleanly (numeric ascending when all keys parse as i64).
    let mut entries: Vec<(String, Vec<usize>)> = grouped.into_iter().collect();
    let all_numeric = entries.iter().all(|(k, _)| k.parse::<i64>().is_ok());
    if all_numeric {
        entries.sort_by_key(|(k, _)| k.parse::<i64>().unwrap_or(i64::MAX));
    }

    let groups = entries
        .into_iter()
        .map(|(val, idxs)| (Some(val), idxs))
        .collect();

    (Some(disc_segs), disc_norm, disc_mi, groups)
}

fn collect_row_keys_and_scalars(
    obj: &JsonMap<String, JsonValue>,
    segments: &mut Vec<String>,
    keys: &mut BTreeSet<String>,
    scalars: &mut HashMap<String, String>,
    path_segments_map: &mut BTreeMap<String, Vec<String>>,
) {
    for (key, value) in obj {
        segments.push(key.clone());
        let path = segments.join(".");

        match value {
            JsonValue::Object(child) => {
                if !child.is_empty() && segments.len() < MAX_FLATTEN_DEPTH {
                    if let Some(text_val) = child.get("#text") {
                        if child.keys().all(|k| k == "#text" || k.starts_with('@')) {
                            let scalar_str = match text_val {
                                JsonValue::String(s) if !is_empty_sentinel(s.trim()) => {
                                    Some(s.trim().to_string())
                                }
                                JsonValue::Number(n) => Some(n.to_string()),
                                JsonValue::Bool(b) => Some(b.to_string()),
                                _ => None,
                            };
                            if let Some(val_s) = scalar_str {
                                keys.insert(path.clone());
                                scalars.insert(path.clone(), val_s);
                                path_segments_map
                                    .entry(path.clone())
                                    .or_insert_with(|| segments.clone());
                            }
                        }
                    }
                    collect_row_keys_and_scalars(child, segments, keys, scalars, path_segments_map);
                }
            }
            JsonValue::Array(arr) => {
                if !arr.is_empty() {
                    keys.insert(path.clone());
                    path_segments_map
                        .entry(path.clone())
                        .or_insert_with(|| segments.clone());
                    if is_kv_object_array(arr) {
                        for elem in arr.iter().take(KV_ARRAY_MAX_SAMPLE_ELEMENTS) {
                            if let JsonValue::Object(elem_obj) = elem {
                                if let Some(KvObjectEntry {
                                    key_field: kf,
                                    key_value: kv,
                                    ..
                                }) = extract_kv_object_entry(elem_obj)
                                {
                                    keys.insert(format!("{path}[{kf}={kv}]"));
                                }
                            }
                        }
                    } else if segments.len() + 1 < MAX_FLATTEN_DEPTH {
                        // Descend into index-0 object elements so MI discriminator discovery
                        // observes schema divergence inside array-wrapped payloads
                        // (e.g. Logflare/Supabase `metadata[0].request` vs `metadata[0].parsed`).
                        if let Some(JsonValue::Object(elem_obj)) = arr.first() {
                            if !elem_obj.is_empty() {
                                segments.push("0".to_string());
                                collect_row_keys_and_scalars(
                                    elem_obj,
                                    segments,
                                    keys,
                                    scalars,
                                    path_segments_map,
                                );
                                segments.pop();
                            }
                        }
                    }
                }
            }
            JsonValue::Null => {}
            JsonValue::String(s) => {
                let trimmed = s.trim();
                if !is_empty_sentinel(trimmed) {
                    keys.insert(path.clone());
                    scalars.insert(path.clone(), trimmed.to_string());
                    path_segments_map
                        .entry(path)
                        .or_insert_with(|| segments.clone());
                }
            }
            JsonValue::Number(n) => {
                keys.insert(path.clone());
                scalars.insert(path.clone(), n.to_string());
                path_segments_map
                    .entry(path)
                    .or_insert_with(|| segments.clone());
            }
            JsonValue::Bool(b) => {
                keys.insert(path.clone());
                scalars.insert(path.clone(), b.to_string());
                path_segments_map
                    .entry(path)
                    .or_insert_with(|| segments.clone());
            }
        }

        segments.pop();
    }
}

/// Every flattened path of a batch, folded to ASCII lowercase, with how many spellings it has.
struct FoldedPaths(HashMap<String, usize>);

impl FoldedPaths {
    fn new<'a>(paths: impl Iterator<Item = &'a String>) -> Self {
        let mut spellings: HashMap<String, usize> = HashMap::new();
        for path in paths {
            *spellings.entry(path.to_ascii_lowercase()).or_default() += 1;
        }
        Self(spellings)
    }

    /// Whether `path` (in any case) is one of the paths.
    fn contains(&self, path: &str) -> bool {
        self.0.contains_key(&path.to_ascii_lowercase())
    }

    /// Whether another path differs from `path`, one of the paths, only in case.
    fn has_case_sibling(&self, path: &str) -> bool {
        self.0.get(&path.to_ascii_lowercase()).is_some_and(|spellings| *spellings > 1)
    }
}

/// Number the distinct values of a discriminator candidate from 1 in order of appearance, one
/// label per row. A row without the field gets 0: missing is a value of its own, and never looks
/// like a present one. Two candidates that split the rows the same way get equal labels.
fn partition_labels(disc_values: &[Option<&str>]) -> Vec<u32> {
    let mut ids: HashMap<&str, u32> = HashMap::new();
    disc_values
        .iter()
        .map(|value| {
            let next = ids.len() as u32 + 1;
            value.map_or(0, |value| *ids.entry(value).or_insert(next))
        })
        .collect()
}

/// When the work ceiling may not allow every candidate, score the likely ones first: a name that
/// event types usually have, then the most rows covered. The order is stable.
fn prioritize_candidates(
    candidates: &mut [(&String, &Vec<String>)],
    coverage: impl Fn(&str) -> usize,
) {
    candidates.sort_by_cached_key(|(path, segs)| {
        let bonus = segs.last().map_or(0.0, |leaf| {
            discriminator_name_bonus(&normalize_field_leaf_name(leaf))
        });
        std::cmp::Reverse(((bonus * 100.0).round() as u32, coverage(path)))
    });
}

/// Which rows hold each varying key, with keys that appear in exactly the same rows merged.
///
/// Scoring one discriminator candidate then costs the number of (row, distinct pattern) pairs,
/// not rows times keys. Before NAN-6314 a 2 MiB batch of two wide rows took minutes: every
/// candidate walked every row for every key.
struct KeyPresenceIndex {
    rows: usize,
    /// The rows that hold the key(s), and how many keys share this pattern.
    patterns: Vec<(Vec<u32>, usize)>,
    pattern_by_key: HashMap<String, usize>,
    /// `log2(i)` for `i` in `0..=rows` (index 0 is never read).
    log2: Vec<f64>,
}

impl KeyPresenceIndex {
    fn new(row_keys: &[BTreeSet<String>], varying_keys: &[String]) -> Self {
        let mut rows_by_key: BTreeMap<&str, Vec<u32>> =
            varying_keys.iter().map(|k| (k.as_str(), Vec::new())).collect();
        for (row, keys) in row_keys.iter().enumerate() {
            for key in keys {
                if let Some(rows) = rows_by_key.get_mut(key.as_str()) {
                    rows.push(row as u32);
                }
            }
        }
        let mut patterns: Vec<(Vec<u32>, usize)> = Vec::new();
        let mut index_by_rows: HashMap<Vec<u32>, usize> = HashMap::new();
        let mut pattern_by_key = HashMap::with_capacity(rows_by_key.len());
        for (key, rows) in rows_by_key {
            let index = match index_by_rows.get(&rows) {
                Some(index) => *index,
                None => {
                    patterns.push((rows.clone(), 0));
                    index_by_rows.insert(rows, patterns.len() - 1);
                    patterns.len() - 1
                }
            };
            patterns[index].1 += 1;
            pattern_by_key.insert(key.to_string(), index);
        }
        Self {
            rows: row_keys.len(),
            patterns,
            pattern_by_key,
            log2: (0..=row_keys.len()).map(|i| (i.max(1) as f64).log2()).collect(),
        }
    }

    fn pattern_of(&self, key: &str) -> Option<usize> {
        self.pattern_by_key.get(key).copied()
    }

    /// The work of one [`Self::mutual_information_total`]: every pattern and every row in it.
    fn cells(&self) -> usize {
        self.patterns.iter().map(|(rows, _)| 1 + rows.len()).sum()
    }

    /// Rows per label.
    fn label_sizes(labels: &[u32]) -> Vec<u32> {
        let mut sizes = vec![0u32; labels.iter().max().map_or(0, |max| *max as usize + 1)];
        for label in labels {
            sizes[*label as usize] += 1;
        }
        sizes
    }

    /// Mutual information `I(K; X_d)` in bits between the presence of a key with this pattern and
    /// the candidate's values.
    fn mutual_information(&self, pattern: usize, labels: &[u32]) -> f64 {
        let sizes = Self::label_sizes(labels);
        let mut present = vec![0u32; sizes.len()];
        self.pattern_information(&self.patterns[pattern].0, labels, &sizes, &mut present, &mut Vec::new())
    }

    /// The sum of [`Self::mutual_information`] over every varying key.
    fn mutual_information_total(&self, labels: &[u32]) -> f64 {
        #[cfg(test)]
        tests::MI_CELLS.with(|cells| {
            cells.set(cells.get() + self.patterns.iter().map(|(rows, _)| 1 + rows.len()).sum::<usize>())
        });
        let sizes = Self::label_sizes(labels);
        let mut present = vec![0u32; sizes.len()];
        let mut touched = Vec::new();
        self.patterns
            .iter()
            .map(|(rows, keys)| {
                *keys as f64
                    * self.pattern_information(rows, labels, &sizes, &mut present, &mut touched)
            })
            .sum()
    }

    /// `present` (all zero, one slot per label) and `touched` are scratch space, returned clean.
    fn pattern_information(
        &self,
        pattern_rows: &[u32],
        labels: &[u32],
        sizes: &[u32],
        present: &mut [u32],
        touched: &mut Vec<u32>,
    ) -> f64 {
        let total_present = pattern_rows.len();
        let total_absent = self.rows - total_present;
        if total_present == 0 || total_absent == 0 {
            return 0.0;
        }
        for row in pattern_rows {
            let label = labels[*row as usize];
            if present[label as usize] == 0 {
                touched.push(label);
            }
            present[label as usize] += 1;
        }
        // p(x,k) * log2(p(x,k) / (p(x) * p(k))) with counts: c/n * log2(c * n / (size * total)).
        let term = |count: usize, size: usize, total: usize| {
            count as f64 * (self.log2[count] + self.log2[self.rows] - self.log2[size] - self.log2[total])
        };
        let mut sum = 0.0_f64;
        let mut rows_in_touched = 0usize;
        for label in touched.drain(..) {
            let size = sizes[label as usize] as usize;
            let with_key = std::mem::take(&mut present[label as usize]) as usize;
            rows_in_touched += size;
            sum += term(with_key, size, total_present);
            if size > with_key {
                sum += term(size - with_key, size, total_absent);
            }
        }
        // Labels no row of the pattern has: count == size, so the terms add up.
        let untouched = self.rows - rows_in_touched;
        sum += untouched as f64 * (self.log2[self.rows] - self.log2[total_absent]);
        (sum / self.rows as f64).max(0.0)
    }
}

/// The definition [`KeyPresenceIndex`] must agree with: mutual information `I(K; X_d)` in bits
/// (`log2`) between binary presence of key `k` and categorical discriminator values `X_d`.
#[cfg(test)]
fn binary_key_mutual_info(
    row_keys: &[BTreeSet<String>],
    key: &str,
    disc_values: &[Option<&str>],
) -> f64 {
    let n = row_keys.len() as f64;
    if n == 0.0 {
        return 0.0;
    }

    let mut total_present = 0usize;
    let mut by_val: HashMap<Option<&str>, (usize, usize)> = HashMap::new(); // (absent, present)

    for (keys, disc) in row_keys.iter().zip(disc_values.iter()) {
        let present = keys.contains(key);
        let entry = by_val.entry(*disc).or_insert((0, 0));
        if present {
            entry.1 += 1;
            total_present += 1;
        } else {
            entry.0 += 1;
        }
    }

    let total_absent = row_keys.len() - total_present;
    if total_present == 0 || total_absent == 0 {
        return 0.0;
    }

    let p_k1 = total_present as f64 / n;
    let p_k0 = total_absent as f64 / n;
    let mut mi = 0.0_f64;

    for (absent, present) in by_val.values() {
        let cnt_x = (*absent + *present) as f64;
        let p_x = cnt_x / n;
        if *absent > 0 {
            let p_x0 = *absent as f64 / n;
            mi += p_x0 * (p_x0 / (p_x * p_k0)).log2();
        }
        if *present > 0 {
            let p_x1 = *present as f64 / n;
            mi += p_x1 * (p_x1 / (p_x * p_k1)).log2();
        }
    }

    mi.max(0.0)
}

fn looks_like_unique_record_ids(distinct: &HashSet<&str>) -> bool {
    if distinct.len() < 4 {
        return false;
    }
    let id_like = distinct
        .iter()
        .filter(|val| {
            let v = val.trim();
            if is_uuid(v) || (v.len() >= 8 && v.bytes().all(|b| b.is_ascii_hexdigit()) && v.bytes().any(|b| b.is_ascii_digit())) {
                return true;
            }
            if let Some((prefix, suffix)) = v.rsplit_once('-') {
                let valid_prefix = !prefix.is_empty()
                    && prefix.len() <= 16
                    && prefix.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
                let valid_suffix = suffix.len() >= 2
                    && suffix.bytes().all(|b| b.is_ascii_hexdigit())
                    && suffix.bytes().any(|b| b.is_ascii_digit());
                if valid_prefix && valid_suffix {
                    return true;
                }
            }
            false
        })
        .count();
    id_like * 5 >= distinct.len() * 4
}

fn is_hex_32_id(s: &str) -> bool {
    let t = s.trim();
    (t.len() == 32 && t.bytes().all(|b| b.is_ascii_hexdigit()))
        || (t.len() >= 12
            && t.bytes().all(|b| b.is_ascii_hexdigit())
            && t.bytes().any(|b| b.is_ascii_digit())
            && t.bytes().any(|b| b.is_ascii_alphabetic()))
}

fn discriminator_name_bonus(leaf: &str) -> f64 {
    match leaf {
        "event_id" | "eventid" | "event_code" | "eventcode" | "event_type" | "eventtype"
        | "event_simplename" | "eventsimplename" | "event_name" | "eventname" | "operationname"
        | "operation_name" | "event_kind" | "eventkind" | "event" | "actiontype"
        | "action_type" | "_path" | "zeek_path" | "fdr_event_type" => 0.18,
        "category" | "event_category" | "eventcategory" | "log_type" | "logtype"
        | "record_type" | "recordtype" | "operation_type" | "operationtype" | "workload"
        | "service" | "dataset" | "sourcetype" | "stream" | "log_name" | "logname"
        | "channel" => 0.13,
        "type" | "subtype" | "sub_type" | "msg_type" | "message_type" | "opcode"
        | "operation" | "product" | "blade" | "module" | "feature" | "log_subtype"
        | "logsubtype" | "event_subtype" | "eventsubtype" => 0.08,
        "action" | "task" | "task_name" | "signature_id" | "deviceeventclassid" => 0.05,
        _ => 0.0,
    }
}

fn is_disallowed_discriminator_name(leaf: &str) -> bool {
    if leaf.ends_with("port")
        || leaf.ends_with("score")
        || leaf.ends_with("size")
        || leaf.ends_with("bytes")
        || leaf.ends_with("count")
        || leaf.ends_with("zone")
        || leaf.contains("principal")
    {
        return true;
    }
    matches!(
        leaf,
        // Firewall zones, interfaces, traffic direction, and rule/policy metadata (never event-type discriminators)
        "zone"
            | "ifname"
            | "ifdir"
            | "in_interface"
            | "out_interface"
            | "src_intf"
            | "dst_intf"
            | "srcintf"
            | "dstintf"
            | "interface"
            | "direction"
            | "direction_id"
            | "rule_name"
            | "rulename"
            | "rule_uid"
            | "rule_action"
            | "policy_name"
            | "layer_name"
            | "layer_uuid"
        // Timestamps & dates
        | "time"
            | "ts"
            | "t"
            | "timestamp"
            | "date"
            | "datetime"
            | "eventtime"
            | "event_time"
            | "created_at"
            | "updated_at"
            | "published"
            | "_write_ts"
            | "received_at"
            | "cwd"
            | "working_dir"
            | "folder"
            | "quarantine_folder"
            | "docker"
            | "container"
            | "container_id"
            | "containerid"
            | "pod"
            | "pod_uid"
            | "identities"
            | "identity"
            // Ports
            | "port"
            | "sport"
            | "dport"
            | "spt"
            | "dpt"
            | "orig_p"
            | "resp_p"
            // URLs / URIs
            | "uri"
            | "url"
            | "request_uri"
            | "requesturi"
            | "http_uri"
            | "httpuri"
            | "request_url"
            | "requesturl"
            | "http_url"
            | "httpurl"
            | "full_url"
            | "referer"
            | "referrer"
            // Scores, severity & log levels
            | "score"
            | "severity"
            | "level"
            | "priority"
            | "log_level"
            | "loglevel"
            | "severity_text"
            | "severity_number"
            // Resource / tenant / sensor / account / identity IDs
            | "record_id"
            | "recordid"
            | "eventrecordid"
            | "recordnumber"
            | "auditid"
            | "insertid"
            | "correlationid"
            | "txid"
            | "rayid"
            | "cid"
            | "customer_id"
            | "customerid"
            | "tenant_id"
            | "tenantid"
            | "org_id"
            | "orgid"
            | "vpc_id"
            | "vpcid"
            | "bucket"
            | "bucket_name"
            | "bucketname"
            | "aid"
            | "agent_id"
            | "agentid"
            | "sensor_id"
            | "sensorid"
            | "system_name"
            | "_system_name"
            | "systemname"
            | "cluster_name"
            | "clustername"
            | "node_name"
            | "nodename"
            | "user_id"
            | "userid"
            | "actor"
            | "actor_id"
            | "actorid"
            | "rcode"
            | "rcode_name"
            | "version"
            | "schema_version"
            | "ttl"
            | "tos"
            | "window"
            | "ssl_cipher"
            | "ssl_protocol"
            | "tls_version"
            | "tls_cipher"
            | "user_agent"
            | "useragent"
            | "collector"
            | "env"
            | "process_id"
            | "processid"
            | "pid"
            | "thread_id"
            | "threadid"
            | "tid"
            | "size"
            | "bytes"
            | "duration"
            | "duration_ms"
            | "latency"
            | "id"
            | "uid"
            | "guid"
            | "uuid"
            | "sid"
            | "arn"
            | "request_id"
            | "requestid"
            | "rule_id"
            | "account"
            | "account_id"
            | "accountid"
            | "account_name"
            | "accountname"
            | "recipientaccountid"
            | "user"
            | "username"
            | "user_name"
            | "src"
            | "dst"
            | "destination"
            | "region"
            | "awsregion"
            | "host"
            | "hostname"
            | "computer"
            | "computername"
            | "ip"
            | "status"
            | "outcome"
            | "message"
            | "msg"
            | "displaymessage"
            | "display_message"
            | "description"
            | "desc"
            | "reason"
            | "logdesc"
            | "cmd_line"
            | "cmdline"
            | "commandline"
            | "command_line"
            | "summary"
            | "detail"
            | "details"
            | "error_message"
            | "errormessage"
            | "failure_reason"
            | "failurereason"
            | "status_detail"
            | "note"
            | "comment"
            | "title"
            | "subject"
            | "raw_data"
    )
}

fn is_disallowed_discriminator_shape_with_url_opt(
    shape: &FieldShapeProfile,
    allow_url_normalizer: bool,
) -> bool {
    let is_named_event_disc = discriminator_name_bonus(&shape.leaf_name) > 0.0;
    let hex32_disallowed = !shape.sample_values.is_empty()
        && shape
            .sample_values
            .iter()
            .filter(|v| is_hex_32_id(v))
            .count()
            * 2
            >= shape.sample_values.len();
    let path_prefixed = !is_named_event_disc
        && !shape.sample_values.is_empty()
        && shape
            .sample_values
            .iter()
            .filter(|v| v.starts_with('/') && v.len() > 1)
            .count()
            * 2
            >= shape.sample_values.len();
    hex32_disallowed
        || path_prefixed
        || (shape.int_ratio >= 0.5 && !is_named_event_disc)
        || shape.rfc3339_ratio >= 0.5
        || shape.utc_space_ts_ratio >= 0.5
        || shape.epoch_ms_ratio >= 0.5
        || shape.epoch_ns_ratio >= 0.5
        || shape.epoch_sec_ratio >= 0.5
        || shape.date_only_ratio >= 0.5
        || shape.time_only_ratio >= 0.5
        || shape.ip_ratio >= 0.5
        || shape.ip_port_ratio >= 0.5
        || (!allow_url_normalizer && shape.url_ratio >= 0.5)
        || shape.email_ratio >= 0.5
        || (shape.domain_ratio >= 0.5 && !is_named_event_disc)
        || shape.domain_user_ratio >= 0.5
        || shape.file_path_ratio >= 0.5
        || shape.win_path_ratio >= 0.5
        || shape.sha256_ratio >= 0.5
        || shape.kv_hash_ratio >= 0.5
        || shape.bool_ratio >= 0.5
        || shape.outcome_ratio >= 0.5
        || shape.float_ratio >= 0.5
}

fn extract_vendor_msg_id_hints(lines: &[String]) -> Vec<String> {
    static RE_MSG_ID: OnceLock<Regex> = OnceLock::new();
    let re = RE_MSG_ID.get_or_init(|| {
        Regex::new(r"(?P<id>%[A-Z][A-Z0-9_]*-\d+-[A-Z0-9_]+)").expect("valid vendor msg id regex")
    });
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut examples: BTreeMap<String, String> = BTreeMap::new();
    for line in lines {
        if let Some(m) = re.captures(line).and_then(|c| c.name("id")) {
            let id = m.as_str().to_string();
            *counts.entry(id.clone()).or_default() += 1;
            examples.entry(id).or_insert_with(|| truncate_sample(line));
        }
    }
    if counts.is_empty() {
        return Vec::new();
    }
    let mut items: Vec<(String, usize)> = counts.into_iter().collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut hints = Vec::new();
    for (id, cnt) in items.into_iter().take(10) {
        let mut parts = id.splitn(3, '-');
        let regex_hint = match (parts.next(), parts.next(), parts.next()) {
            (Some(vendor), Some(_sev), Some(code)) => {
                format!(r"{vendor}-\d-{code}")
            }
            _ => regex::escape(&id),
        };
        let class_hint = if id.starts_with("%ASA-")
            || id.starts_with("%PIX-")
            || id.starts_with("%FWSM-")
            || id.starts_with("%FTD-")
        {
            let code = id.rsplit('-').next().unwrap_or("");
            if code.starts_with("1130") || code.starts_with("6050") || code.starts_with("6111") {
                " -> 3002 Authentication"
            } else if code.starts_with("3020")
                || code.starts_with("1060")
                || code.starts_with("1061")
                || code.starts_with("3050")
                || code.starts_with("3130")
                || code.starts_with("4000")
            {
                " -> 4001 Network Activity"
            } else if code.starts_with("1110") {
                " -> 6003 API Activity (admin CLI command)"
            } else if code.starts_with("1050") {
                " -> 0 Base Event (failover/health status, no endpoints)"
            } else {
                ""
            }
        } else {
            ""
        };
        let ex = examples
            .get(&id)
            .map(|s| {
                let preview: String = s.chars().take(90).collect();
                format!(" | ex: {preview}")
            })
            .unwrap_or_default();
        hints.push(format!(
            "vendor_msg_id: {id} (n={cnt}) regex=`{regex_hint}`{class_hint}{ex}"
        ));
    }
    hints
}

fn detect_split_date_time_hint(fields: &BTreeMap<String, FieldShapeProfile>) -> Option<String> {
    let date_field = fields
        .values()
        .find(|f| f.date_only_ratio >= 0.5 && f.non_empty_count > 0)?;
    let time_field = fields
        .values()
        .find(|f| f.time_only_ratio >= 0.5 && f.non_empty_count > 0 && f.path != date_field.path)?;
    Some(format!(
        "split_date_time: combine `{}` + `{}` via ParseTimestamp(Concat([Path({:?}), Path({:?})], \"T\"))",
        date_field.path, time_field.path, date_field.path_segments, time_field.path_segments
    ))
}

fn detect_kv_array_hints(fields: &BTreeMap<String, FieldShapeProfile>) -> Vec<String> {
    let mut grouped: BTreeMap<(Vec<String>, String, String), Vec<String>> = BTreeMap::new();
    for field in fields.values() {
        if field.path_segments.len() >= 3 {
            let n = field.path_segments.len();
            let bracket = &field.path_segments[n - 2];
            if let Some(inner) = bracket.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                if let Some((kf, kv)) = inner.split_once('=') {
                    let array_path = field.path_segments[..n - 2].to_vec();
                    let val_field = field.path_segments[n - 1].clone();
                    let entry = grouped
                        .entry((array_path, kf.to_string(), val_field))
                        .or_default();
                    if !entry.iter().any(|k| k == kv) && entry.len() < KV_ARRAY_MAX_SAMPLE_ELEMENTS {
                        entry.push(kv.to_string());
                    }
                }
            }
        }
    }
    grouped
        .into_iter()
        .map(|((array_path, kf, vf), keys)| {
            format!(
                "kv_array: extract keys [{}] from {:?} via {{\"op\":\"kv_array_lookup\",\"array_path\":{:?},\"key_field\":{:?},\"key_value\":\"<KEY>\",\"value_field\":{:?}}}",
                keys.join(", "),
                array_path,
                array_path,
                kf,
                vf
            )
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn build_sub_clusters(
    raw_samples: &[String],
    unwrapped_samples: &[String],
    format: &DetectedFormat,
    parsed_rows: &[JsonMap<String, JsonValue>],
    data_indices: &[usize],
    disc_path: Option<&[String]>,
    groups: Vec<(Option<String>, Vec<usize>)>,
) -> Vec<SubClusterProfile> {
    let orig_to_parsed: HashMap<usize, usize> = data_indices
        .iter()
        .enumerate()
        .map(|(parsed_i, &orig_i)| (orig_i, parsed_i))
        .collect();

    let disc_leaf = disc_path
        .and_then(|p| p.last())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "cluster".to_string());

    let mut out = Vec::with_capacity(groups.len());
    for (disc_val, idxs) in groups {
        let cluster_objs: Vec<&JsonMap<String, JsonValue>> = idxs
            .iter()
            .filter_map(|orig_i| orig_to_parsed.get(orig_i).map(|&pi| &parsed_rows[pi]))
            .collect();

        let fields = profile_cluster_fields(&cluster_objs);
        let cluster_unwrapped: Vec<String> = idxs
            .iter()
            .filter_map(|&orig_i| unwrapped_samples.get(orig_i).cloned())
            .collect();

        let mut profile_hints = Vec::new();
        if let Some(dt_hint) = detect_split_date_time_hint(&fields) {
            profile_hints.push(dt_hint);
        }
        profile_hints.extend(detect_kv_array_hints(&fields));

        let templates = if matches!(format, DetectedFormat::Syslog) {
            let vendor_hints = extract_vendor_msg_id_hints(&cluster_unwrapped);
            profile_hints.extend(vendor_hints);
            mine_drain_templates(&cluster_unwrapped)
        } else {
            Vec::new()
        };

        let candidate_classes =
            rank_structured_candidates(format, &fields, &cluster_unwrapped, &templates);
        let representative_samples = collect_representative_samples(raw_samples, &idxs);

        let cluster_id = match &disc_val {
            Some(v) => format!("{}_{}", disc_leaf, sanitize_cluster_token(v)),
            None => "default".to_string(),
        };

        out.push(SubClusterProfile {
            cluster_id,
            discriminator_value: disc_val,
            sample_count: idxs.len(),
            sample_indices: idxs,
            fields,
            candidate_classes,
            representative_samples,
            templates,
            profile_hints,
        });
    }

    out
}

fn sanitize_cluster_token(v: &str) -> String {
    let s: String = v
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() {
        "unknown".to_string()
    } else {
        s
    }
}

fn collect_representative_samples(raw_samples: &[String], indices: &[usize]) -> Vec<String> {
    indices
        .iter()
        .take(MAX_REPRESENTATIVE_SAMPLES)
        .filter_map(|&idx| raw_samples.get(idx).cloned())
        .collect()
}

// ============================================================================
// 6. Smart Context-Aware Candidate OCSF 1.9 Class Ranking
// ============================================================================

struct ClassScore {
    class_uid: u32,
    class_name: &'static str,
    score: f64,
    reasons: Vec<String>,
}

impl ClassScore {
    fn new(class_uid: u32, class_name: &'static str) -> Self {
        Self {
            class_uid,
            class_name,
            score: 0.0,
            reasons: Vec::new(),
        }
    }

    fn add(&mut self, pts: f64, reason: impl Into<String>) {
        if pts > 0.0 {
            self.score += pts;
            self.reasons.push(reason.into());
        }
    }

    fn into_candidate(self) -> ClassCandidate {
        let rationale = if self.reasons.is_empty() {
            "No domain-specific schema signals detected".to_string()
        } else {
            self.reasons.into_iter().take(6).collect::<Vec<_>>().join("; ")
        };
        ClassCandidate {
            class_uid: self.class_uid,
            class_name: self.class_name.to_string(),
            score: (self.score * 100.0).round() / 100.0,
            rationale,
        }
    }
}

fn rank_structured_candidates(
    format: &DetectedFormat,
    fields: &BTreeMap<String, FieldShapeProfile>,
    unwrapped_lines: &[String],
    templates: &[TextTemplate],
) -> Vec<ClassCandidate> {
    let active: Vec<&FieldShapeProfile> = fields
        .values()
        .filter(|f| f.non_empty_count > 0)
        .collect();

    let mut c1001 = ClassScore::new(1001, "File System Activity");
    let mut c1005 = ClassScore::new(1005, "Module Activity");
    let mut c1006 = ClassScore::new(1006, "Scheduled Job Activity");
    let mut c1007 = ClassScore::new(1007, "Process Activity");
    let mut c1008 = ClassScore::new(1008, "Event Log Activity");
    let mut c1009 = ClassScore::new(1009, "Script Activity");
    let mut c2002 = ClassScore::new(2002, "Vulnerability Finding");
    let mut c2004 = ClassScore::new(2004, "Detection Finding");
    let mut c3001 = ClassScore::new(3001, "Account Change");
    let mut c3002 = ClassScore::new(3002, "Authentication");
    let mut c3003 = ClassScore::new(3003, "Authorize Session");
    let mut c3006 = ClassScore::new(3006, "Group Management");
    let mut c4001 = ClassScore::new(4001, "Network Activity");
    let mut c4002 = ClassScore::new(4002, "HTTP Activity");
    let mut c4003 = ClassScore::new(4003, "DNS Activity");
    let mut c4004 = ClassScore::new(4004, "DHCP Activity");
    let mut c4005 = ClassScore::new(4005, "RDP Activity");
    let mut c4006 = ClassScore::new(4006, "SMB Activity");
    let mut c4007 = ClassScore::new(4007, "SSH Activity");
    let mut c4008 = ClassScore::new(4008, "FTP Activity");
    let mut c4009 = ClassScore::new(4009, "Email Activity");
    let mut c4010 = ClassScore::new(4010, "Network File Activity");
    let mut c4011 = ClassScore::new(4011, "Email File Activity");
    let mut c4012 = ClassScore::new(4012, "Email URL Activity");
    let mut c4013 = ClassScore::new(4013, "NTP Activity");
    let mut c4014 = ClassScore::new(4014, "Tunnel Activity");
    let mut c4015 = ClassScore::new(4015, "DNS Zone Transfer Activity");
    let mut c5001 = ClassScore::new(5001, "Device Inventory Info");
    let mut c5003 = ClassScore::new(5003, "User Inventory Info");
    let mut c5021 = ClassScore::new(5021, "OSINT Inventory Info");
    let mut c5023 = ClassScore::new(5023, "Cloud Resources Inventory Info");
    let mut c6002 = ClassScore::new(6002, "Application Lifecycle");
    let mut c6003 = ClassScore::new(6003, "API Activity");
    let mut c6005 = ClassScore::new(6005, "Datastore Activity");
    let mut c6006 = ClassScore::new(6006, "File Hosting Activity");
    let mut c6007 = ClassScore::new(6007, "Scan Activity");
    let mut c6008 = ClassScore::new(6008, "Application Error");
    let mut c201001 = ClassScore::new(201001, "Registry Key Activity");
    let mut c201002 = ClassScore::new(201002, "Registry Value Activity");
    let mut c201003 = ClassScore::new(201003, "Windows Resource Activity");
    let mut c201004 = ClassScore::new(201004, "Windows Service Activity");

    // Pre-scan structural context flags across active fields.
    let has_k8s_audit = active.iter().any(|f| f.leaf_name == "apiversion")
        && active.iter().any(|f| {
            matches!(
                f.leaf_name.as_str(),
                "verb" | "auditid" | "requestreceivedtimestamp"
            ) || f
                .path_segments
                .iter()
                .any(|s| s.eq_ignore_ascii_case("objectRef"))
        });

    let has_guardduty = active.iter().any(|f| {
        f.leaf_name == "detectorid"
            || (f.leaf_name == "arn"
                && f.sample_values
                    .iter()
                    .any(|v| v.to_ascii_lowercase().contains(":guardduty:")))
            // Carbon-09 P1-8: restrict GuardDuty `type` heuristic to shallow paths and genuine
            // `ThreatPurpose:Resource/ThreatFamily` shapes, excluding URLs (`https://...`),
            // URNs (`urn:...`), and ARNs (`arn:...`).
            || (f.leaf_name == "type"
                && f.path_segments.len() <= 2
                && f.sample_values.iter().any(|v| {
                    !v.contains("://")
                        && !v.starts_with("urn:")
                        && !v.starts_with("arn:")
                        && v.split_once(':').is_some_and(|(a, b)| {
                            !a.is_empty()
                                && a.bytes().all(|c| c.is_ascii_alphabetic())
                                && b.contains('/')
                        })
                }))
    });

    let has_securityhub = active.iter().any(|f| {
        (f.leaf_name == "productarn"
            && f.sample_values
                .iter()
                .any(|v| v.to_ascii_lowercase().contains(":securityhub:")))
            || f.path_segments
                .iter()
                .any(|s| s.eq_ignore_ascii_case("FindingProviderFields"))
    }) || (active.iter().any(|f| f.leaf_name == "generatorid")
        && active.iter().any(|f| {
            matches!(f.leaf_name.as_str(), "workflowstate" | "recordstate")
        }));

    let has_console_signin = active.iter().any(|f| {
        !f.sample_values.is_empty()
            && ((f.leaf_name == "eventtype"
                && f.sample_values
                    .iter()
                    .all(|v| v.eq_ignore_ascii_case("AwsConsoleSignIn")))
                || (f.leaf_name == "eventname"
                    && f.sample_values
                        .iter()
                        .all(|v| v.eq_ignore_ascii_case("ConsoleLogin")))
                || (f.leaf_name == "eventsource"
                    && f.sample_values
                        .iter()
                        .all(|v| v.eq_ignore_ascii_case("signin.amazonaws.com"))))
    });

    let has_alert_core = active.iter().any(|f| {
        matches!(
            f.leaf_name.as_str(),
            "alertweburl"
                | "alert_web_url"
                | "detectionsource"
                | "detection_source"
                | "servicesource"
                | "service_source"
                | "mitretechniques"
                | "mitre_techniques"
                | "mitre_tactics"
                | "mitretactics"
                | "recommendedactions"
                | "incidentweburl"
                | "incident_report_id"
                | "alert_source"
                | "alert_summary"
                | "event_model"
                | "event_severity"
                | "exploitability"
                | "cvss3_base_score"
                | "cvssscore"
                | "cvss_score"
                | "cves"
                | "detectorid"
                | "detector_id"
                | "detectorname"
                | "detector_name"
                | "malopguid"
                | "malopdetectiontype"
                | "rootcauseelementname"
                | "criticalitylabel"
                | "spycloud_publish_date"
                | "threateventid"
                | "threatactiontaken"
                | "threatseverity"
                | "notificationconfigname"
                | "findingclass"
                | "finding_class"
                | "violation_type"
                | "alert_type"
                | "detection_type"
                | "detection_category"
                | "urgency_score"
                | "risk_name"
                | "threatstatus"
                | "severity_rating"
                | "issuetype"
        ) || (f.leaf_name == "threatcategory"
            && !active.iter().any(|x| {
                matches!(
                    x.leaf_name.as_str(),
                    "requestmethod" | "http_method" | "httpmethod" | "request_method"
                ) && x.http_method_ratio >= 0.5
            }))
            || (f.null_rate < 0.5
            && matches!(
                f.leaf_name.as_str(),
                "protection_name"
                    | "protectionname"
                    | "protection_id"
                    | "protectionid"
                    | "malware_family"
                    | "malwarefamily"
                    | "ips_id"
                    | "signature_name"
                    | "signaturename"
            ))
            || f.path_segments.iter().any(|s| {
                s.eq_ignore_ascii_case("mitre")
                    || s.eq_ignore_ascii_case("sourcerule")
                    || s.eq_ignore_ascii_case("footholds")
                    || s.eq_ignore_ascii_case("shield_alert")
                    || s.eq_ignore_ascii_case("forensics")
            })
    }) || (active.iter().any(|f| f.path_segments.first().is_some_and(|r| r.eq_ignore_ascii_case("finding")))
        && active.iter().any(|f| matches!(f.leaf_name.as_str(), "category" | "severity" | "resourcename" | "canonicalname")))
        || (active.iter().any(|f| f.leaf_name == "incident_id")
            && active.iter().any(|f| f.path_segments.first().is_some_and(|r| r.eq_ignore_ascii_case("incident"))))
        || (active.iter().any(|f| f.leaf_name == "caseid")
            && active.iter().any(|f| f.leaf_name == "casetype"))
        || (active.iter().any(|f| f.leaf_name == "situation")
            && active.iter().any(|f| f.leaf_name == "alert_group"))
        || (active.iter().any(|f| f.leaf_name == "verdict")
            && active.iter().any(|f| f.leaf_name == "score"))
        || (active.iter().any(|f| f.leaf_name == "caption")
            && active.iter().any(|f| f.leaf_name == "alertid"))
        || (active.iter().any(|f| matches!(f.leaf_name.as_str(), "rulename" | "rule_name"))
        && active.iter().any(|f| matches!(f.leaf_name.as_str(), "policyname" | "policy_name")))
        || (active.iter().any(|f| f.leaf_name == "policy")
            && active.iter().any(|f| f.leaf_name == "rule")
            && active
                .iter()
                .any(|f| matches!(f.leaf_name.as_str(), "container" | "image" | "severity")))
        || (active.iter().any(|f| f.leaf_name == "threat_id" || f.leaf_name == "threatid")
            && active.iter().any(|f| {
                matches!(f.leaf_name.as_str(), "alert_time" | "severity" | "logname")
            }))
        || (active.iter().any(|f| {
            matches!(f.leaf_name.as_str(), "title" | "description")
                && f.path_segments
                    .first()
                    .is_some_and(|r| r.eq_ignore_ascii_case("rule"))
        }) && active.iter().any(|f| {
            f.leaf_name == "level"
                && f.path_segments
                    .first()
                    .is_some_and(|r| r.eq_ignore_ascii_case("rule"))
        }))
        || (active.iter().any(|f| f.leaf_name == "title")
            && active
                .iter()
                .any(|f| matches!(f.leaf_name.as_str(), "severity" | "priority"))
            && active.iter().any(|f| {
                matches!(
                    f.leaf_name.as_str(),
                    "description"
                        | "category"
                        | "classification"
                        | "firstactivitydatetime"
                        | "lastactivitydatetime"
                        | "indicators"
                        | "status"
                )
            }));

    let has_entra_signin = !has_alert_core
        && active.iter().any(|f| {
            let nested_evidence_or_alert = f.path_segments.iter().any(|s| {
                matches!(
                    s.to_ascii_lowercase().as_str(),
                    "evidence" | "entities" | "alert" | "alerts" | "finding" | "findings"
                )
            });
            (f.leaf_name == "userprincipalname" && !f.path.contains('[') && !nested_evidence_or_alert)
                || (f.leaf_name == "category"
                    && f.sample_values
                        .iter()
                        .any(|v| v.eq_ignore_ascii_case("SignInLogs")))
                || (f.leaf_name == "operationname"
                    && f.sample_values
                        .iter()
                        .any(|v| v.to_ascii_lowercase().contains("sign-in")))
        });

    let has_gcp_audit = active.iter().any(|f| {
        f.path_segments
            .iter()
            .any(|s| s.eq_ignore_ascii_case("protoPayload"))
            || matches!(f.leaf_name.as_str(), "principalemail" | "methodname")
    });

    let has_otel_audit = active.iter().any(|f| {
        f.path.eq_ignore_ascii_case("resource.attributes.service.name")
            || (f.leaf_name == "name"
                && f.path_segments
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case("resource"))
                && f.path_segments
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case("service")))
    }) && active.iter().any(|f| {
        f.path.eq_ignore_ascii_case("scope.name")
            || f.path.eq_ignore_ascii_case("instrumentation_scope.name")
            || f.path_segments
                .first()
                .is_some_and(|s| s.eq_ignore_ascii_case("scope"))
    });

    let has_waf_bracket_msg = active.iter().any(|f| {
        matches!(f.leaf_name.as_str(), "msg" | "message")
            && f.sample_values
                .iter()
                .any(|v| v.contains("[client \"") && (v.contains("[uri \"") || v.contains("Coraza:") || v.contains("ModSecurity:")))
    });

    let is_metadata_url_field = |f: &FieldShapeProfile| -> bool {
        let l = f.leaf_name.as_str();
        let parent_meta = f
            .path_segments
            .len()
            .checked_sub(2)
            .and_then(|i| f.path_segments.get(i))
            .is_some_and(|p| {
                matches!(
                    p.to_ascii_lowercase().as_str(),
                    "links" | "incident" | "finding" | "asset" | "resource" | "case" | "report" | "reports" | "profile"
                )
            });
        parent_meta
            || matches!(
                l,
                "externaluri"
                    | "external_uri"
                    | "discoverydocumenturi"
                    | "discovery_document_uri"
                    | "selflink"
                    | "self_link"
                    | "self"
                    | "console_url"
                    | "consoleurl"
                    | "weblink"
                    | "web_link"
                    | "html_url"
                    | "permalink"
                    | "reference_url"
                    | "help_url"
                    | "doc_url"
                    | "avatar_url"
                    | "icon_url"
                    | "callback_url"
                    | "redirect_uri"
                    | "nextlink"
            )
    };
    let has_http_format = matches!(
        format,
        DetectedFormat::ApacheCombined
            | DetectedFormat::ApacheCommon
            | DetectedFormat::ApacheError
            | DetectedFormat::NginxCombined
    );
    let has_http_core = !has_k8s_audit
        && !has_otel_audit
        && !has_alert_core
        && (has_http_format
            || has_waf_bracket_msg
            || active.iter().any(|f| {
                matches!(
                    f.leaf_name.as_str(),
                    "http_method"
                        | "httpmethod"
                        | "request_method"
                        | "requestmethod"
                        | "reqmethod"
                        | "ibm_requestmethod"
                        | "ibm_uripath"
                        | "clientrequestmethod"
                        | "cs_method"
                        | "csmethod"
                        | "full_url"
                        | "request_url"
                        | "http_url"
                        | "clientrequesturi"
                        | "clientrequesthost"
                        | "requestpath"
                        | "requesthost"
                        | "cs_uri_stem"
                        | "edgeresponsestatus"
                        | "downstreamstatus"
                        | "originstatus"
                        | "sc_status"
                        | "httpstatus"
                        | "respcode"
                        | "webaclid"
                        | "httpsourcename"
                ) || (f.http_method_ratio >= 0.5 && f.null_rate < 0.5)
                    || (!is_metadata_url_field(f)
                        && matches!(
                            f.leaf_name.as_str(),
                            "url" | "request" | "resource" | "target_url" | "dst_url" | "destination_url"
                        )
                        && (f.url_ratio >= 0.5
                            || (f.leaf_name == "url" && f.url_path_ratio >= 0.5 && f.file_path_ratio < 0.5)))
                    || (f.leaf_name == "path" && f.url_path_ratio >= 0.5 && f.file_path_ratio < 0.5)
                    || (matches!(f.leaf_name.as_str(), "request" | "requesturi")
                        && f.sample_values.iter().any(|v| v.contains("HTTP/")))
            }));

    let has_module_core = active.iter().any(|f| {
        matches!(
            f.leaf_name.as_str(),
            "imageloaded"
                | "image_loaded"
                | "loaded_image"
                | "module_path"
                | "module_name"
                | "dll_path"
                | "library_path"
                | "signaturestatus"
                | "signature_status"
                | "signed"
        )
    });

    let has_process_core = active.iter().any(|f| {
        matches!(
            f.leaf_name.as_str(),
            "commandline"
                | "command_line"
                | "cmd_line"
                | "cmdline"
                | "processcommandline"
                | "process_command_line"
                | "processcmdline"
                | "process_cmdline"
                | "processpath"
                | "process_path"
                | "scriptblocktext"
                | "parentimage"
                | "parent_image"
                | "parentpid"
                | "parentbasefilename"
                | "parent_exe"
                | "parent_command_line"
                | "imagefilename"
                | "targetimage"
                | "sourceimage"
                | "newprocessname"
                | "new_process_name"
                | "proctitle"
                | "exec_id"
                | "parent_exec_id"
        ) || f.path_segments.first().is_some_and(|root| {
            matches!(
                root.to_ascii_lowercase().as_str(),
                "process_exec" | "execve" | "anom_abend"
            )
        }) || (f.leaf_name == "binary" && f.file_path_ratio >= 0.5)
    }) || (active.iter().any(|f| f.leaf_name == "syscall")
        && active.iter().any(|f| {
            matches!(f.leaf_name.as_str(), "exe" | "comm" | "pid" | "ppid" | "arch")
        }));

    let has_auth_core = has_console_signin
        || has_entra_signin
        || active.iter().any(|f| {
            let parent_is_auth = f.path_segments.len() >= 2
                && normalize_field_leaf_name(&f.path_segments[f.path_segments.len() - 2]) == "auth";
            matches!(
                f.leaf_name.as_str(),
                "logontype"
                    | "logon_type"
                    | "logon_type_id"
                    | "authenticationpackagename"
                    | "authentication_package_name"
                    | "authentication_package"
                    | "authenticationprovider"
                    | "authentication_factor_description"
                    | "otp_device_name"
                    | "mfa_device_type"
                    | "mfa_device_name"
                    | "mfa_verified"
                    | "is_mfa"
                    | "login_type"
                    | "credentialtype"
                    | "credentialprovider"
                    | "externalsessionid"
                    | "logonprocessname"
                    | "logon_process_name"
                    | "logon_process"
                    | "auth_protocol"
                    | "auth_method"
                    | "authenticationmethod"
                    | "authentication_method"
                    | "auth_type"
                    | "authtype"
                    | "authentication_type"
                    | "authenticationtype"
                    | "auth_provider"
                    | "auth_result"
                    | "login_result"
                    | "signin_status"
                    | "mfa_method"
                    | "framed_ip_address"
                    | "framedipaddress"
                    | "nas_ip_address"
                    | "nasipaddress"
                    | "nas_port_type"
                    | "nasporttype"
                    | "calling_station_id"
                    | "callingstationid"
                    | "cmdset"
                    | "privilege_level"
                    | "acctstatustype"
                    | "adapterid"
                    | "userhost"
                    | "failurereason"
                    | "failure_reason"
                    | "tunneltype"
                    | "xauthuser"
                    | "factor"
            ) || (parent_is_auth
                && matches!(
                    f.leaf_name.as_str(),
                    "protocol" | "method" | "provider" | "type" | "factor" | "mfa_verified" | "target_app" | "result"
                ))
                || (f.leaf_name == "dn"
                    && active
                        .iter()
                        .any(|x| matches!(x.leaf_name.as_str(), "conn" | "base" | "filter" | "method")))
                || (f.leaf_name == "cl"
                    && active
                        .iter()
                        .any(|x| matches!(x.leaf_name.as_str(), "user" | "group" | "vol")))
        })
        || (active.iter().any(|f| f.leaf_name == "actor_user_name")
            && active.iter().any(|f| f.leaf_name == "event_type_id"))
        || active.iter().any(|f| {
            matches!(f.leaf_name.as_str(), "message" | "msg" | "error")
                && f.sample_values.iter().any(|v| {
                    let vl = v.to_ascii_lowercase();
                    vl.contains("invalid username or password")
                        || vl.contains("successful login")
                        || vl.contains("invalid credentials")
                        || vl.contains("login failure")
                })
        });

    let has_exchange_email = active.iter().any(|f| {
        (f.leaf_name == "workload"
            && f.sample_values
                .iter()
                .any(|v| v.eq_ignore_ascii_case("Exchange")))
            || (f.leaf_name == "operation"
                && f.sample_values.iter().any(|v| {
                    let l = v.to_ascii_lowercase();
                    l.contains("mailbox") || l.contains("transportrule") || l.contains("inboxrule")
                }))
    });

    let has_email_core = has_exchange_email
        || active.iter().any(|f| {
            matches!(
                f.leaf_name.as_str(),
                "mailfrom"
                    | "mail_from"
                    | "rcptto"
                    | "rcpt_to"
                    | "smtp_from"
                    | "smtp_to"
                    | "envelope_from"
                    | "envelope_to"
                    | "helo"
                    | "ehlo"
                    | "fromaddress"
                    | "senderaddress"
                    | "toaddresses"
                    | "recipientaddress"
                    | "headerfrom"
                    | "senderip"
                    | "phishscore"
                    | "spamscore"
                    | "spaminfo"
                    | "malwarescore"
                    | "impostorscore"
                    | "quarantinerule"
                    | "quarantinefolder"
                    | "rcpt"
                    | "rcpts"
                    | "env_from"
                    | "env_rcpt"
                    | "hdr_from"
                    | "spam_score"
                    | "sendermailfromaddress"
                    | "senderfromaddress"
                    | "recipientemailaddress"
                    | "internetmessageid"
                    | "emaildirection"
                    | "deliveryaction"
                    | "sender-address"
                    | "recipient-address"
                    | "return-path"
                    | "message-subject"
                    | "internal-message-id"
                    | "nrcpt"
                    | "nrcpts"
                    | "mailer"
                    | "xdelay"
                    | "recipient_address"
                    | "sender_address"
                    | "internal_message_id"
                    | "network_message_id"
                    | "recipient_status"
                    | "return_path"
                    | "message_subject"
                    | "filterdresult"
                    | "labeledmime"
                    | "sizedecodedbytes"
            ) || f
                .path_segments
                .iter()
                .any(|s| s.eq_ignore_ascii_case("canonical_message"))
                || (f.leaf_name == "email"
                    && f.path_segments.len() >= 2
                    && f.path_segments[f.path_segments.len() - 2].eq_ignore_ascii_case("sender"))
                || matches!(
                    f.leaf_name.as_str(),
                    "mail_event_type" | "rfc2822_message_id" | "smtp_code"
                )
        })
        || (active
            .iter()
            .any(|f| matches!(f.leaf_name.as_str(), "from" | "sender" | "owner") && f.email_ratio >= 0.5)
            && active
                .iter()
                .any(|f| matches!(f.leaf_name.as_str(), "to" | "rcpt" | "recipients" | "recipient") && f.email_ratio >= 0.5));

    let has_auth_event_type = active.iter().any(|f| {
        matches!(
            f.leaf_name.as_str(),
            "eventtype" | "event_type" | "audit_event_type" | "action" | "event" | "operation" | "operationname"
        ) && f.sample_values.iter().any(|v| {
            let vl = v.to_ascii_lowercase();
            vl.contains("authentication")
                || vl.contains(".sso")
                || vl.contains("session.start")
                || vl.contains("session.end")
                || vl.contains("jump_session")
                || vl.contains("credential_inject")
                || vl.contains("user.mfa")
                || vl.contains("user.login")
                || vl.contains("login_success")
                || vl.contains("login_failed")
                || vl == "login"
                || vl == "logout"
                || vl.contains("userloggedin")
                || vl.contains("userloginfailed")
                || vl.contains("stslogon")
                || vl.contains("signin")
                || vl.contains("sign_in")
                || vl.contains("signed_in")
                || vl.contains("sign_out")
                || vl.contains("signed_out")
                || vl.contains("authn_attempt")
                || vl == "sso"
                || vl.contains("globalprotect")
        })
    });

    let has_saas_actor_obj = !has_auth_event_type
        && (active.iter().any(|f| {
            f.path_segments
                .first()
                .is_some_and(|r| r.eq_ignore_ascii_case("actor"))
                && matches!(
                    f.leaf_name.as_str(),
                    "email" | "email_address" | "gid" | "user_id" | "name" | "alternateid" | "displayname"
                )
        }) || (active.iter().any(|f| f.leaf_name == "actor_id")
            && active.iter().any(|f| {
                matches!(
                    f.leaf_name.as_str(),
                    "actor_name"
                        | "actor_display_name"
                        | "actor_type"
                        | "action"
                        | "audit_action"
                        | "change_description"
                        | "action_description"
                )
            })));

    let has_saas_audit_core = !has_console_signin
        && !has_entra_signin
        && !has_auth_event_type
        && !has_guardduty
        && !has_securityhub
        && !has_email_core
        && !has_process_core
        && (has_otel_audit
            || has_saas_actor_obj
            || active.iter().any(|f| {
                matches!(
                    f.leaf_name.as_str(),
                    "audit_log_event"
                        | "eventtypename"
                        | "operation_detail"
                        | "operator"
                        | "organization_id"
                        | "organizationid"
                        | "orgid"
                        | "modelid"
                        | "serviceaccount"
                ) || (f.leaf_name == "applicationname"
                    && !active.iter().any(|x| {
                        matches!(
                            x.leaf_name.as_str(),
                            "clientpublicip"
                                | "clientprivateip"
                                | "clientport"
                                | "serverport"
                                | "totalbytesrxclient"
                        )
                    }))
                    || (f.leaf_name == "workload"
                    && active.iter().any(|x| x.leaf_name == "operation"))
                    || f.path.eq_ignore_ascii_case("event_type._tag")
                    || f.path_segments
                        .first()
                        .is_some_and(|r| r.eq_ignore_ascii_case("actionparameters"))
                    || (f.leaf_name == "client_token"
                        && f.path_segments
                            .first()
                            .is_some_and(|r| r.eq_ignore_ascii_case("auth")))
                    || (f.leaf_name == "operation"
                        && f.path_segments
                            .first()
                            .is_some_and(|r| r.eq_ignore_ascii_case("request")))
                    || (f.leaf_name == "object"
                        && f.sample_values
                            .iter()
                            .any(|v| v.to_ascii_lowercase().contains("audit_log")))
            })
            || (active.iter().any(|f| matches!(f.leaf_name.as_str(), "requestid" | "request_id"))
                && active.iter().any(|f| f.leaf_name == "action")
                && active.iter().any(|f| {
                    f.path_segments
                        .first()
                        .is_some_and(|r| r.eq_ignore_ascii_case("user") || r.eq_ignore_ascii_case("serviceaccount"))
                }))
            || (active.iter().any(|f| f.leaf_name == "apiversion")
                && active.iter().any(|f| {
                    matches!(f.leaf_name.as_str(), "event" | "accountid" | "operation")
                }))
            || (!has_alert_core
                && active.iter().any(|f| {
                    f.path_segments
                        .first()
                        .is_some_and(|r| r.eq_ignore_ascii_case("created_by"))
                })
                && active
                    .iter()
                    .any(|f| matches!(f.leaf_name.as_str(), "event_type" | "eventtype"))));

    let has_api_core = !has_console_signin
        && !has_entra_signin
        && !has_guardduty
        && !has_securityhub
        && !has_email_core
        && (has_k8s_audit
            || has_gcp_audit
            || has_saas_audit_core
            || active.iter().any(|f| {
                matches!(
                    f.leaf_name.as_str(),
                    "eventsource"
                        | "event_source"
                        | "awsregion"
                        | "aws_region"
                        | "recipientaccountid"
                        | "recipient_account_id"
                        | "api_operation"
                        | "api_service"
                        | "accesskeyid"
                        | "principalid"
                        | "repo"
                        | "repository"
                        | "org"
                        | "actor_ip"
                        | "operation_type"
                        | "oauth_application"
                        | "caller"
                        | "actionname"
                        | "action_name"
                        | "audit_action"
                        | "auditaction"
                        | "auditlevel"
                        | "audit_level"
                        | "workspaceid"
                        | "workspace_id"
                        | "author_name"
                        | "entity_path"
                        | "entity_type"
                        | "jobname"
                        | "jobresult"
                        | "subcommand"
                        | "calleripaddress"
                        | "taskdisplayname"
                        | "activityaction"
                        | "systemaccount"
                        | "sys_created_by"
                        | "documentkey"
                        | "admin_name"
                        | "search_id"
                        | "affected"
                ) || f.path_segments.first().is_some_and(|root| {
                    matches!(
                        root.to_ascii_lowercase().as_str(),
                        "useridentity" | "requestparameters" | "requestparams" | "responseelements"
                    )
                })
            }));

    if has_k8s_audit {
        c6003.add(16.0, "Kubernetes API audit structure (apiVersion + verb/objectRef)");
    }
    if has_otel_audit {
        c6003.add(14.0, "OpenTelemetry service/tool API telemetry");
    }
    let has_ai_api_core = !has_http_core
        && !has_auth_core
        && !has_process_core
        && active.iter().any(|f| {
            matches!(
                f.leaf_name.as_str(),
                "ai_model"
                    | "ai_provider"
                    | "ai_agent"
                    | "ai_capability"
                    | "ai_status"
                    | "custom_llm_provider"
                    | "llm_provider"
                    | "llm_model"
                    | "prompt_tokens"
                    | "completion_tokens"
                    | "inputtokencount"
                    | "outputtokencount"
                    | "finish_reason"
                    | "stop_reason"
                    | "permission_result"
                    | "call_type"
            ) || f.path_segments.first().is_some_and(|r| {
                matches!(
                    r.to_ascii_lowercase().as_str(),
                    "ai_model" | "ai_agent" | "ai_capability" | "ai_status" | "gen_ai" | "mcp"
                )
            })
        });
    if has_ai_api_core {
        c6003.add(12.0, "AI / LLM / MCP API operation telemetry");
    }
    if has_saas_audit_core && !has_otel_audit {
        c6003.add(11.0, "Structured SaaS/Cloud audit activity");
    }
    if has_guardduty {
        c2004.add(18.0, "AWS GuardDuty security detection finding");
    }
    if has_alert_core {
        c2004.add(18.0, "Structured security alert / detection finding");
    }
    if has_securityhub {
        c2004.add(18.0, "AWS SecurityHub ASFF detection finding");
    }
    if has_waf_bracket_msg {
        c4002.add(10.0, "Bracketed WAF HTTP inspection message ([client]/[uri])");
    }
    let has_strong_http_proxy = has_http_core
        && !has_guardduty
        && !has_alert_core
        && !has_securityhub
        && active
            .iter()
            .any(|f| f.http_method_ratio >= 0.5 && f.null_rate < 0.5)
        && active.iter().any(|f| {
            (f.url_ratio >= 0.5 || (f.url_path_ratio >= 0.5 && f.file_path_ratio < 0.5))
                && f.null_rate < 0.5
        })
        && active
            .iter()
            .any(|f| f.http_status_ratio >= 0.5 && f.null_rate < 0.5);
    if has_strong_http_proxy {
        c4002.add(8.0, "Complete HTTP web proxy telemetry (method + URL + status)");
    }
    if has_exchange_email {
        c4009.add(14.0, "Exchange / email service audit activity");
    } else if has_email_core {
        c4009.add(14.0, "Structured email security / MTA message telemetry");
    }
    if has_console_signin {
        c3002.add(26.0, "Cloud console sign-in authentication event");
    }
    if has_entra_signin {
        c3002.add(18.0, "Azure Entra / IdP SignInLogs authentication event");
    }
    if has_auth_event_type {
        c3002.add(14.0, "Structured authentication/logon event type");
    }
    if has_gcp_audit {
        c6003.add(12.0, "GCP Cloud Audit protoPayload API activity");
    }
    if active.iter().any(|f| {
        f.path_segments
            .iter()
            .any(|s| s.eq_ignore_ascii_case("LogFileCleared"))
    }) {
        c6003.add(12.0, "Windows EventLog UserData LogFileCleared audit event");
        c1008.add(9.0, "Windows EventLog UserData LogFileCleared event log activity");
    }
    let has_registry_value_signal = active.iter().any(|f| {
        matches!(
            f.leaf_name.as_str(),
            "details"
                | "registry_value"
                | "reg_value"
                | "registry_value_name"
                | "registry_value_data"
                | "reg_data"
                | "value_data"
                | "value_name"
        )
    });
    let has_win_service_core = active.iter().any(|f| {
        matches!(
            f.leaf_name.as_str(),
            "servicefilename"
                | "service_file_name"
                | "servicetype"
                | "service_type"
                | "servicestarttype"
                | "service_start_type"
                | "serviceaccount"
        )
    });
    let has_win_resource_core = active.iter().any(|f| {
        matches!(
            f.leaf_name.as_str(),
            "objectserver" | "objecttype" | "accessmask"
        )
    });
    let has_app_error_core = active.iter().any(|f| {
        matches!(
            f.leaf_name.as_str(),
            "exception_type"
                | "exception_class"
                | "stack_trace"
                | "stacktrace"
                | "backtrace"
                | "fault_module"
                | "crash_reason"
                | "panic_message"
        )
    });
    if active.iter().any(|f| {
        f.leaf_name == "channel"
            && f.sample_values
                .iter()
                .any(|v| v.to_ascii_lowercase().contains("terminalservices"))
    }) || (active.iter().any(|f| f.leaf_name == "param1")
        && active
            .iter()
            .any(|f| f.leaf_name == "param3" && f.ip_ratio >= 0.5))
    {
        c3002.add(12.0, "Windows TerminalServices/RDP UserData authentication event");
    }
    if active.iter().any(|f| {
        f.path_segments
            .iter()
            .any(|s| normalize_field_leaf_name(s) == "auditrecord")
    }) {
        c6003.add(12.0, "Structured SOAP/XML AuditRecord API activity");
    }

    let has_distinctive_dns_qtype = |f: &FieldShapeProfile| -> bool {
        f.dns_qtype_ratio >= 0.5
            && !f.sample_values.is_empty()
            && !f.sample_values.iter().all(|v| v.eq_ignore_ascii_case("any"))
    };

    let has_dns_core = active.iter().any(|f| {
        matches!(
            f.leaf_name.as_str(),
            "queryname"
                | "query_name"
                | "qname"
                | "rrname"
                | "dns_query"
                | "dns_qname"
                | "queryresults"
                | "query_results"
                | "qtype"
                | "qtype_name"
                | "query_type"
                | "dns_qtype"
                | "rrtype"
                | "rcode"
                | "rcode_name"
                | "dns_rcode"
                | "ip4records"
        ) || (f.leaf_name == "query" && f.domain_ratio >= 0.5)
            || has_distinctive_dns_qtype(f)
            || f.dns_rcode_ratio >= 0.5
    });

    // 2-Layer OCSF Overlay Gate: when a feed already carries an unambiguous primary protocol or
    // control-plane transaction spine (HTTP proxy, DNS, Email, Auth, K8s/GCP/AI API) without
    // dedicated alert/finding signals (GuardDuty, SecurityHub, alert core), security-control
    // inspection overlays (`threatname`, `riskscore`, `disposition`, `matchedrule`) enrich the
    // primary class instead of hijacking classification into `2004 Detection Finding`.
    let has_primary_transaction_spine = !has_guardduty
        && !has_alert_core
        && !has_securityhub
        && (has_strong_http_proxy
            || has_dns_core
            || has_email_core
            || has_auth_core
            || has_k8s_audit
            || has_gcp_audit
            || has_ai_api_core);

    if has_http_format {
        c4002.add(12.0, format!("native HTTP format ({format:?})"));
    }

    // Syslog text patterns (e.g., Cisco ASA, strongSwan/charon IPsec, VMware ESXi, Endlessh, MikroTik)
    if matches!(format, DetectedFormat::Syslog) {
        let corpus: String = templates
            .iter()
            .map(|t| t.template.as_str())
            .chain(unwrapped_lines.iter().take(12).map(String::as_str))
            .collect::<Vec<_>>()
            .join("\n")
            .to_ascii_lowercase();
        if corpus.contains("%asa-")
            || corpus.contains("%pix-")
            || corpus.contains("%fwsm-")
            || corpus.contains("%ftd-")
        {
            if corpus.contains("-3020")
                || corpus.contains("-1060")
                || corpus.contains("-1061")
                || corpus.contains("built outbound")
                || corpus.contains("built inbound")
                || corpus.contains("teardown")
                || corpus.contains("deny tcp")
                || corpus.contains("deny udp")
            {
                c4001.add(8.5, "Cisco ASA network/ACL syslog pattern");
            }
            if corpus.contains("-1130")
                || corpus.contains("aaa user authentication")
                || corpus.contains("authentication rejected")
                || corpus.contains("authentication successful")
            {
                c3002.add(8.0, "Cisco ASA AAA authentication syslog pattern");
            }
            if corpus.contains("-1110") || corpus.contains("executed cmd:") {
                c6003.add(9.0, "Cisco ASA CLI command audit syslog pattern");
            }
        }
        if corpus.contains("ike_auth")
            || corpus.contains("ike_sa_init")
            || corpus.contains("peer configs matching")
            || corpus.contains("selected proposal: ike:")
            || (corpus.contains("proto tcp") && corpus.contains("src-mac"))
            || (corpus.contains("proto udp") && corpus.contains("src-mac"))
        {
            c4001.add(8.5, "IPsec/VPN/firewall network syslog pattern");
        }
        if corpus.contains("esxcli ") || corpus.contains("vimsvc.") {
            c6003.add(9.0, "Hypervisor/CLI management syslog pattern");
        }
        if corpus.contains("accept host=")
            || corpus.contains("close host=")
            || corpus.contains("login failure for user")
            || corpus.contains("logged in as ")
        {
            c3002.add(8.0, "Syslog authentication/honeypot session pattern");
        }
    }

    // Caps to prevent secondary fields from piling up and overriding primary class signals.
    let mut net_has_src_ip = false;
    let mut net_has_dst_ip = false;
    let mut net_port_pts = 0.0_f64;
    let mut net_aux_pts = 0.0_f64;
    let mut proc_parent_pts = 0.0_f64;
    let mut auth_aux_pts = 0.0_f64;
    let mut api_cloud_pts = 0.0_f64;
    let mut api_nested_pts = 0.0_f64;
    let mut http_aux_pts = 0.0_f64;

    let mut ip_shape_count = 0usize;
    let mut has_proto_shape = false;
    let mut has_threat_csv_signal = false;

    for f in &active {
        let leaf_owned = f.leaf_name.replace('-', "_");
        let leaf = leaf_owned.as_str();
        let parent_norm = f
            .path_segments
            .len()
            .checked_sub(2)
            .and_then(|i| f.path_segments.get(i))
            .map(|s| normalize_field_leaf_name(s))
            .unwrap_or_default();
        let in_event_data = f.path_segments.len() >= 2
            && f.path_segments[0].eq_ignore_ascii_case("event_data");
        if f.ip_ratio >= 0.5 {
            ip_shape_count += 1;
        }
        if f.proto_ratio >= 0.5 {
            has_proto_shape = true;
        }
        if leaf.starts_with("col_")
            && f.sample_values.iter().any(|v| {
                matches!(
                    v.to_ascii_lowercase().as_str(),
                    "vulnerability" | "spyware" | "virus" | "wildfire" | "exploit" | "intrusion"
                )
            })
        {
            has_threat_csv_signal = true;
        }

        // --- 4003 DNS Activity ---
        match leaf {
            "queryname" | "query_name" | "qname" | "rrname" | "dns_query" | "dns_qname"
            | "query_hostname" | "question_name" | "dns_req" => {
                let pts = if f.domain_ratio >= 0.5 { 6.0 } else { 5.0 };
                c4003.add(pts, format!("{} (DNS query name)", f.path));
            }
            "fqdn" if has_dns_core && f.domain_ratio >= 0.5 => {
                c4003.add(6.5, format!("{} (DNS fqdn query)", f.path));
            }
            "request" if parent_norm == "dns" => {
                c4003.add(6.5, format!("{} (dns.request)", f.path));
            }
            "response" | "responsecode" if parent_norm == "dns" => {
                c4003.add(4.5, format!("{} (dns.{leaf})", f.path));
            }
            "query" if f.domain_ratio >= 0.5 => {
                c4003.add(6.0, format!("{} (DNS query domain)", f.path));
            }
            "domainname" | "domain" if has_dns_core || (leaf == "domainname" && f.domain_ratio >= 0.5) => {
                c4003.add(4.5, format!("{} (DNS domain name)", f.path));
            }
            "queryresults" | "query_results" | "dns_answers" | "answers" | "rdata"
            | "ip4records" | "dns_resp" => {
                c4003.add(4.5, format!("{} (DNS answers)", f.path));
            }
            "querystatus" | "query_status" if has_dns_core => {
                c4003.add(3.5, format!("{} (DNS query status)", f.path));
            }
            "qtype" | "qtype_name" | "query_type" | "querytype" | "dns_qtype" | "rrtype"
            | "requesttype" | "dns_reqtype" | "dns_resptype" => {
                let pts = if f.dns_qtype_ratio >= 0.5 { 4.5 } else { 3.5 };
                c4003.add(pts, format!("{} (DNS qtype)", f.path));
            }
            "record_type" | "recordtype" if f.dns_qtype_ratio >= 0.5 => {
                c4003.add(5.0, format!("{} (DNS record_type)", f.path));
            }
            "rcode" | "rcode_name" | "dns_rcode" | "responsecode"
                if !has_email_core && (leaf != "responsecode" || f.dns_rcode_ratio >= 0.5) =>
            {
                let pts = if f.dns_rcode_ratio >= 0.5 { 4.5 } else { 3.5 };
                c4003.add(pts, format!("{} (DNS rcode)", f.path));
            }
            _ => {
                if !has_email_core && has_distinctive_dns_qtype(f) {
                    c4003.add(3.5, format!("{} (dns_qtype shape)", f.path));
                }
                if !has_email_core && f.dns_rcode_ratio >= 0.5 {
                    c4003.add(3.5, format!("{} (dns_rcode shape)", f.path));
                }
            }
        }

        // --- 4002 HTTP Activity ---
        if !has_k8s_audit && !has_otel_audit {
            let http_presence_weight = if f.null_rate > 0.5 {
                (1.0 - f.null_rate).max(0.15)
            } else {
                1.0
            };
            match leaf {
                "http_method" | "httpmethod" | "request_method" | "requestmethod" | "reqmethod"
                | "ibm_requestmethod" | "clientrequestmethod" | "cs_method" | "csmethod" | "method"
                    if f.http_method_ratio >= 0.5 =>
                {
                    c4002.add(5.5 * http_presence_weight, format!("{} (http_method)", f.path));
                }
                "full_url" | "url" | "request_url" | "http_url" | "uri" | "request_uri"
                | "clientrequesturi" | "requesturi" | "request" | "resource" | "target_url"
                | "dst_url" | "destination_url"
                    if !is_metadata_url_field(f)
                        && (f.url_ratio >= 0.5
                            || (!matches!(
                                leaf,
                                "request" | "resource" | "target_url" | "dst_url" | "destination_url"
                            )
                                && ((f.url_path_ratio >= 0.5 && f.file_path_ratio < 0.5)
                                    || (leaf == "requesturi"
                                        && f.sample_values.iter().any(|v| v.contains("HTTP/")))))) =>
                {
                    let pts = if has_saas_audit_core { 2.0 } else { 4.5 };
                    c4002.add(pts * http_presence_weight, format!("{} (URL)", f.path));
                }
                "url_path" | "uri_path" | "http_path" | "path" | "clientrequestpath"
                | "requestpath" | "ibm_uripath" | "cs_uri_stem"
                    if f.url_path_ratio >= 0.5 && f.file_path_ratio < 0.5 =>
                {
                    c4002.add(3.5 * http_presence_weight, format!("{} (URL path)", f.path));
                }
                "status_code" | "http_status" | "http_status_code" | "httpstatus" | "status"
                | "edgeresponsestatus" | "downstreamstatus" | "originstatus" | "sc_status"
                | "respcode" | "outcome"
                    if has_http_core && f.http_status_ratio >= 0.5 =>
                {
                    c4002.add(4.0 * http_presence_weight, format!("{} (HTTP status)", f.path));
                }
                "user_agent" | "useragent" | "user-agent" | "http_user_agent"
                | "clientrequestuseragent" | "requestclientapplication" | "agent" => {
                    if has_http_core {
                        c4002.add(2.5 * http_presence_weight, format!("{} (User-Agent)", f.path));
                    } else if !has_api_core && !has_auth_core && !has_email_core {
                        c4002.add(0.8 * http_presence_weight, format!("{} (User-Agent)", f.path));
                    }
                }
                "referrer" | "referer" | "http_referer" | "http_referrer" | "clientrequestreferer" => {
                    c4002.add(2.5 * http_presence_weight, format!("{} (HTTP referrer)", f.path));
                }
                "content_type" | "cache_status" | "tls_intercepted" | "upstream_addr" | "scheme"
                | "clientrequestscheme" | "clientrequesthost" | "clientrequestprotocol"
                | "requestscheme" | "requesthost" | "requestprotocol" | "downstreamcontentsize"
                | "origincontentsize" | "requestcontentsize"
                | "httpversion" | "request_bytes" | "response_bytes" | "clientrequestbytes"
                | "edgeresponsebytes" | "size" | "request" | "webaclid" | "httpsourcename"
                | "hostheader" | "bytessent" | "dhost" | "urlcategory" | "urlsupercategory"
                | "requestsize" | "responsesize" | "srcbytes" | "dstbytes"
                    if has_http_core && http_aux_pts < 6.0 =>
                {
                    let add = (1.5 * http_presence_weight).min(6.0 - http_aux_pts);
                    http_aux_pts += add;
                    c4002.add(add, format!("{} (HTTP telemetry)", f.path));
                }
                _ => {
                    if f.http_method_ratio >= 0.5 && f.null_rate < 0.5 {
                        c4002.add(6.0, format!("{} (HTTP method shape)", f.path));
                    } else if !is_metadata_url_field(f) && f.url_ratio >= 0.5 && f.null_rate < 0.5 {
                        c4002.add(4.5, format!("{} (positional URL shape)", f.path));
                    } else if !is_metadata_url_field(f)
                        && f.url_path_ratio >= 0.5
                        && f.file_path_ratio < 0.5
                        && f.null_rate < 0.5
                    {
                        c4002.add(3.5, format!("{} (positional URL path)", f.path));
                    } else if has_http_core && f.http_status_ratio >= 0.5 && f.null_rate < 0.5 {
                        c4002.add(4.0, format!("{} (positional HTTP status)", f.path));
                    }
                }
            }
        }

        // --- 4001 Network Activity ---
        match leaf {
            "sourceip" | "source_ip" | "source_address" | "src_ip" | "srcip" | "src"
            | "srcaddr" | "src_addr" | "src_host" | "client_ip" | "clientip" | "localip" | "locip"
            | "csip" | "clientpublicip" | "clientprivateip" | "sourceipv4address" | "source"
            | "localaddressip4" | "localaddressip6" | "id.orig_h" | "id_orig_h" | "orig_h"
            | "initiatorip"
                if f.ip_ratio >= 0.5 || f.ip_port_ratio >= 0.5 =>
            {
                net_has_src_ip = true;
                c4001.add(3.5, format!("{} (src IP)", f.path));
            }
            "ip" | "address"
                if (matches!(parent_norm.as_str(), "source" | "src")
                    || (parent_norm == "ip"
                        && f.path_segments
                            .first()
                            .is_some_and(|r| r.eq_ignore_ascii_case("src") || r.eq_ignore_ascii_case("source"))))
                    && f.ip_ratio >= 0.5 =>
            {
                net_has_src_ip = true;
                c4001.add(3.5, format!("{} (source.ip)", f.path));
            }
            "destinationip" | "destination_ip" | "destination_address" | "dst_ip" | "dstip"
            | "dest_ip" | "destip" | "dst" | "dstaddr" | "dst_addr" | "dst_host" | "remote_ip" | "remoteip"
            | "remip" | "cdip" | "destinationipv4address" | "target"
            | "server_ip" | "remoteaddressip4" | "remoteaddressip6"
            | "id.resp_h" | "id_resp_h" | "resp_h" | "responderip"
                if f.ip_ratio >= 0.5 || f.ip_port_ratio >= 0.5 =>
            {
                net_has_dst_ip = true;
                c4001.add(3.5, format!("{} (dst IP)", f.path));
            }
            "ip" | "address"
                if (matches!(parent_norm.as_str(), "destination" | "dst")
                    || (parent_norm == "ip"
                        && f.path_segments
                            .first()
                            .is_some_and(|r| r.eq_ignore_ascii_case("dst") || r.eq_ignore_ascii_case("destination"))))
                    && f.ip_ratio >= 0.5 =>
            {
                net_has_dst_ip = true;
                c4001.add(3.5, format!("{} (destination.ip)", f.path));
            }
            "upstream_addr" | "dst_addr" | "remote_addr" if f.ip_port_ratio >= 0.5 => {
                c4001.add(2.0, format!("{} (ip:port)", f.path));
            }
            "sourceport" | "source_port" | "src_port" | "srcport" | "spt" | "localport"
            | "locport" | "csport" | "clientport"
            | "id.orig_p" | "id_orig_p" | "orig_p" | "initiatorport" | "destinationport"
            | "destination_port" | "dst_port" | "dest_port" | "dstport" | "dpt" | "remoteport"
            | "remport" | "cdport" | "serverport"
            | "id.resp_p" | "id_resp_p" | "resp_p" | "responderport"
                if f.port_ratio >= 0.5 && net_port_pts < 4.0 =>
            {
                let add = 2.0_f64.min(4.0 - net_port_pts);
                net_port_pts += add;
                c4001.add(add, format!("{} (port)", f.path));
            }
            "port"
                if matches!(parent_norm.as_str(), "source" | "destination" | "src" | "dst")
                    && f.port_ratio >= 0.5
                    && net_port_pts < 4.0 =>
            {
                let add = 2.0_f64.min(4.0 - net_port_pts);
                net_port_pts += add;
                c4001.add(add, format!("{} (endpoint port)", f.path));
            }
            "protocol" | "proto" | "ip_proto" | "protocol_id" | "transport"
                if parent_norm != "receiver" && (f.proto_ratio >= 0.5 || f.int_ratio >= 0.5) =>
            {
                c4001.add(2.5, format!("{} (network protocol)", f.path));
            }
            "initiated"
            | "direction"
            | "flowdirection"
            | "bytes_in"
            | "bytes_out"
            | "bytesin"
            | "bytesout"
            | "bytes_sent"
            | "bytes_received"
            | "bytes_recv"
            | "bytes_from_client"
            | "bytes_from_server"
            | "sentbyte"
            | "rcvdbyte"
            | "bytes_toserver"
            | "bytes_toclient"
            | "totalbytesrxclient"
            | "totalbytestxclient"
            | "inbytes"
            | "outbytes"
            | "orig_bytes"
            | "resp_bytes"
            | "orig_ip_bytes"
            | "resp_ip_bytes"
            | "orig_pkts"
            | "resp_pkts"
            | "community_id"
            | "conn_state"
            | "ingressinterface"
            | "egressinterface"
            | "packets_in"
            | "packets_out"
            | "packets_from_client"
            | "packets_from_server"
            | "sentpkt"
            | "rcvdpkt"
            | "policyid"
            | "policy_name"
            | "connection_id"
            | "sourceisipv6"
            | "destinationisipv6"
            | "sourcehostname"
            | "destinationhostname"
                if net_aux_pts < 3.0 =>
            {
                let add = 1.5_f64.min(3.0 - net_aux_pts);
                net_aux_pts += add;
                c4001.add(add, format!("{} (network flow)", f.path));
            }
            _ => {}
        }

        // --- 2004 Detection Finding (IDS/alert/EDR/cloud detections) ---
        if (f.path_segments
            .first()
            .is_some_and(|s| s.eq_ignore_ascii_case("alert"))
            && matches!(leaf, "signature" | "signature_id"))
            || matches!(
                leaf,
                "alertid"
                    | "alert_id"
                    | "alert_title"
                    | "alert_name"
                    | "alert_severity"
                    | "alert_type"
                    | "alertweburl"
                    | "alert_web_url"
                    | "detectionsource"
                    | "detection_source"
                    | "servicesource"
                    | "service_source"
                    | "recommendedactions"
                    | "incidentweburl"
                    | "mitretechniques"
                    | "mitre_techniques"
                    | "finding_uid"
                    | "finding_id"
                    | "finding_title"
                    | "finding_type"
                    | "detection_id"
                    | "detection_uid"
                    | "detection_name"
                    | "detectorid"
                    | "detector_id"
                    | "detectorname"
                    | "detector_name"
                    | "detectortype"
                    | "detector_type"
                    | "matchedrule"
                    | "matched_rule"
                    | "source_rule"
                    | "enforcementaction"
                    | "enforcement_action"
                    | "threatname"
                    | "threat_name"
                    | "threat"
                    | "threatid"
                    | "threat_id"
                    | "threat_ids"
                    | "threatclassification"
                    | "threat_score"
                    | "threatscore"
                    | "risk_score"
                    | "riskscore"
                    | "case_id"
                    | "caseid"
                    | "incident_id"
                    | "incidentid"
                    | "incident_name"
                    | "incidentname"
                    | "attack_name"
                    | "attackname"
                    | "attack_type"
                    | "attacktype"
                    | "attack_vector"
                    | "attack_strategy"
                    | "anomaly_type"
                    | "anomalytype"
                    | "item_score"
                    | "entity_snapshot"
                    | "suspicious_level"
                    | "indicator"
                    | "ioc"
                    | "vulnerability_id"
                    | "cve"
                    | "cve_id"
                    | "signature_name"
                    | "confidencelevel"
                    | "malware_family"
                    | "malware_name"
                    | "remediationaction"
                    | "remediation_action"
                    | "disposition"
                    | "attacktechniques"
                    | "attack_techniques"
                    | "mitre_technique"
                    | "mitre_tactic"
                    | "osint_ioc"
            )
            && !(has_primary_transaction_spine
                && matches!(
                    leaf,
                    "threatname"
                        | "threat_name"
                        | "threat"
                        | "threatclassification"
                        | "threat_score"
                        | "threatscore"
                        | "risk_score"
                        | "riskscore"
                        | "disposition"
                        | "matchedrule"
                        | "matched_rule"
                ))
        {
            c2004.add(5.0, format!("{} (security detection finding)", f.path));
        }

        // --- 1005 Module Activity ---
        match leaf {
            "imageloaded" | "image_loaded" | "loaded_image" | "module_path" | "module_name"
            | "dll_path" | "library_path" => {
                c1005.add(9.0, format!("{} (loaded module)", f.path));
            }
            "signaturestatus" | "signature_status" | "signed" | "signature"
                if has_module_core =>
            {
                c1005.add(3.0, format!("{} (module signature)", f.path));
            }
            "originalfilename" | "original_file_name" if has_module_core => {
                c1005.add(1.5, format!("{} (module filename)", f.path));
            }
            _ => {}
        }

        // --- 1001 File System Activity ---
        match leaf {
            "targetfilename" | "target_filename" | "target_file_name" => {
                c1001.add(8.5, format!("{} (target file)", f.path));
            }
            "target_path" | "targetpath"
                if !has_process_core && !has_module_core && f.file_path_ratio >= 0.5 =>
            {
                c1001.add(8.5, format!("{} (target file path)", f.path));
            }
            "creationutctime" | "previouscreationutctime" | "isexecutable" | "archived" => {
                c1001.add(3.0, format!("{} (file event metadata)", f.path));
            }
            "file_path" | "filepath" | "folderpath" | "file_name" | "filename"
                if !has_process_core && !has_module_core =>
            {
                let pts = if f.file_path_ratio >= 0.5 { 6.0 } else { 4.5 };
                c1001.add(pts, format!("{} (file path)", f.path));
            }
            "name"
                if !has_process_core
                    && f.file_path_ratio >= 0.5
                    && active
                        .iter()
                        .any(|x| matches!(x.leaf_name.as_str(), "inode" | "nametype")) =>
            {
                c1001.add(7.0, format!("{} (auditd file path)", f.path));
            }
            _ => {}
        }

        // --- 1007 Process Activity ---
        match leaf {
            "commandline"
            | "command_line"
            | "cmd_line"
            | "cmdline"
            | "processcommandline"
            | "process_command_line"
            | "processcmdline"
            | "process_cmdline"
            | "srcproccmdline"
            | "tgtproccmdline"
            | "processcmd"
            | "proctitle" => {
                c1007.add(6.5, format!("{} (command line)", f.path));
            }
            "scriptblocktext" | "scriptblockid" => {
                c1007.add(6.0, format!("{} (PowerShell script block)", f.path));
                c1009.add(5.5, format!("{} (PowerShell script activity)", f.path));
            }
            "parentimage"
            | "parent_image"
            | "parentbasefilename"
            | "parent_exe"
            | "parentcommandline"
            | "parent_command_line"
            | "parentprocessname"
            | "parent_process_name"
            | "parentprocessguid"
            | "parentprocessid"
            | "parentpid"
            | "parent_pid"
            | "parent_exec_id"
            | "creator_process_name"
            | "creatorprocessname"
            | "creator_process_id"
            | "creatorprocessid"
            | "initiatingprocessfilename"
            | "initiatingprocesscommandline"
            | "initiatingprocessid" => {
                if proc_parent_pts < 7.0 {
                    let add = 3.5_f64.min(7.0 - proc_parent_pts);
                    proc_parent_pts += add;
                    c1007.add(add, format!("{} (parent process)", f.path));
                }
            }
            "targetimage" | "sourceimage" => {
                c1007.add(4.5, format!("{} (process access image)", f.path));
            }
            "targetprocessguid" | "sourceprocessguid" => {
                c1007.add(2.0, format!("{} (process access guid)", f.path));
            }
            "grantedaccess" => {
                c1007.add(3.5, format!("{} (process access mask)", f.path));
            }
            "calltrace" => {
                c1007.add(2.5, format!("{} (call trace)", f.path));
            }
            "newprocessname" | "new_process_name" | "process_name" | "processname"
            | "imagefilename" | "srcprocname" | "tgtprocname" | "srcprocimagepath" => {
                c1007.add(4.5, format!("{} (process name)", f.path));
            }
            "binary" | "exe" if f.file_path_ratio >= 0.5 => {
                c1007.add(5.5, format!("{} (process binary path)", f.path));
            }
            "syscall" | "comm" if has_process_core => {
                c1007.add(3.0, format!("{} (linux process syscall)", f.path));
            }
            "exec_id" => {
                c1007.add(4.0, format!("{} (eBPF process exec_id)", f.path));
            }
            "hostidentifier"
                if active.iter().any(|x| {
                    x.path_segments
                        .first()
                        .is_some_and(|r| r.eq_ignore_ascii_case("columns"))
                }) =>
            {
                c1007.add(6.5, format!("{} (osquery host differential)", f.path));
            }
            "image" => {
                let pts = if f.win_path_ratio >= 0.5 || f.file_path_ratio >= 0.5 {
                    2.5
                } else {
                    1.5
                };
                c1007.add(pts, format!("{} (process image)", f.path));
            }
            "processguid" | "process_guid" | "rawprocessid" | "targetprocessid_decimal" => {
                c1007.add(2.0, format!("{} (process id/guid)", f.path));
            }
            "integritylevel" | "currentdirectory" | "cwd" => {
                c1007.add(1.5, format!("{} (process context)", f.path));
            }
            "hashes" | "sha256hashdata"
                if (f.kv_hash_ratio >= 0.5 || f.sha256_ratio >= 0.5) && has_process_core =>
            {
                c1007.add(1.0, format!("{} (process hashes)", f.path));
            }
            "processid" if in_event_data && !f.sample_values.iter().all(|v| v == "0x0") => {
                c1007.add(1.0, format!("{} (event_data pid)", f.path));
            }
            _ => {}
        }

        // --- 3002 Authentication (STRICT: NEVER score LogonId / LogonGuid!) ---
        match leaf {
            "logontype" | "logon_type" | "logon_type_id" | "login_type" => {
                c3002.add(5.5, format!("{} (logon type)", f.path));
            }
            "authenticationpackagename"
            | "authentication_package_name"
            | "authentication_package"
            | "authenticationprovider"
            | "authentication_factor_description"
            | "otp_device_name"
            | "mfa_device_type"
            | "mfa_device_name"
            | "is_second_factor"
            | "login_challenge_method"
            | "second_factor_type"
            | "security_event"
            | "login_ip"
            | "auth_status"
            | "authentication_status"
            | "authentication_result"
            | "signin_error_code"
            | "logon_status"
            | "mfa_status"
            | "credentialtype"
            | "credentialprovider"
            | "auth_protocol"
            | "auth_method"
            | "authenticationmethod"
            | "authentication_method"
            | "auth_type"
            | "authtype"
            | "auth_provider"
            | "framed_ip_address"
            | "framedipaddress"
            | "nas_ip_address"
            | "nasipaddress"
            | "nas_port_type"
            | "nasporttype"
            | "calling_station_id"
            | "callingstationid"
            | "cmdset"
            | "privilege_level"
            | "acctstatustype"
            | "adapterid"
            | "userhost"
            | "factor" => {
                c3002.add(5.0, format!("{} (auth protocol)", f.path));
            }
            "dn" if active
                .iter()
                .any(|x| matches!(x.leaf_name.as_str(), "conn" | "base" | "filter" | "method")) =>
            {
                c3002.add(6.5, format!("{} (LDAP directory bind/query)", f.path));
            }
            "cl" if active
                .iter()
                .any(|x| matches!(x.leaf_name.as_str(), "user" | "group" | "vol")) =>
            {
                c3002.add(7.0, format!("{} (Mainframe RACF auth/access)", f.path));
            }
            "session_uuid"
                if active.iter().any(|x| {
                    matches!(
                        x.leaf_name.as_str(),
                        "target_user" | "targetusername" | "user" | "username" | "email"
                    )
                }) =>
            {
                c3002.add(6.0, format!("{} (auth session_uuid + user)", f.path));
            }
            "rip"
                if f.ip_ratio >= 0.5
                    && active.iter().any(|x| x.leaf_name == "lip" && x.ip_ratio >= 0.5) =>
            {
                c3002.add(7.0, format!("{} (mail/IMAP auth rip + lip)", f.path));
            }
            "actor_user_name" if active.iter().any(|x| x.leaf_name == "event_type_id") => {
                c3002.add(5.0, format!("{} (IdP auth event)", f.path));
            }
            "method"
            | "protocol"
            | "provider"
            | "type"
            | "mfa_verified"
            | "target_app"
                if parent_norm == "auth" =>
            {
                c3002.add(5.0, format!("{} (auth.{leaf})", f.path));
            }
            "mfa_verified" => {
                c3002.add(4.0, format!("{} (MFA verified)", f.path));
            }
            "logonprocessname" | "logon_process_name" | "logon_process" | "tunneltype" | "xauthuser" => {
                c3002.add(4.5, format!("{} (logon/vpn auth)", f.path));
            }
            "targetusername" | "target_user_name" if has_auth_core => {
                c3002.add(3.5, format!("{} (target auth user)", f.path));
            }
            "workstationname"
            | "workstation_name"
            | "impersonationlevel"
            | "elevatedtoken"
            | "lmpackagename"
            | "failurereason"
            | "failure_reason"
            | "substatus"
            | "mfa_method"
            | "mfa_result"
            | "is_mfa"
            | "auth_result"
            | "login_result"
            | "signin_status"
            | "conditionalaccessstatus"
            | "externalsessionid"
            | "remip"
                if auth_aux_pts < 6.0 =>
            {
                let add = 2.0_f64.min(6.0 - auth_aux_pts);
                auth_aux_pts += add;
                c3002.add(add, format!("{} (auth detail)", f.path));
            }
            _ => {}
        }

        // --- 6003 API Activity ---
        match leaf {
            "eventname" | "event_name" if has_api_core => {
                c6003.add(4.5, format!("{} (API operation)", f.path));
            }
            "eventsource" | "event_source" if has_api_core => {
                c6003.add(4.5, format!("{} (API service)", f.path));
            }
            "api_operation"
            | "operation_name"
            | "operationname"
            | "api_service"
            | "operation_type"
            | "methodname"
            | "auditid"
            | "audit_name"
            | "auditname"
            | "audit_code"
            | "auditcode"
            | "audit_type"
            | "audittype"
            | "triggered_by"
            | "originator_ip"
            | "action_by_login"
            | "action_by_name"
            | "item_uuid"
            | "vault_uuid"
            | "changed_values"
            | "affected_object"
            | "command_name"
            | "commandname"
            | "actionname"
            | "action_name"
            | "auditlevel"
            | "audit_level"
            | "workspaceid"
            | "workspace_id"
            | "author_name"
            | "entity_path"
            | "entity_type"
            | "jobname"
            | "jobresult"
            | "subcommand"
            | "calleripaddress"
            | "taskdisplayname"
            | "activityaction"
            | "systemaccount"
            | "sys_created_by"
            | "documentkey"
            | "tablename"
            | "admin_name"
            | "search_id"
            | "affected"
            | "principal"
            | "joentt"
            | "jopgm"
            | "monitoringplan"
                if !has_entra_signin && !has_auth_core =>
            {
                c6003.add(5.0, format!("{} (API/audit field)", f.path));
            }
            "who"
                if active.iter().any(|x| matches!(x.leaf_name.as_str(), "what" | "monitoringplan" | "objecttype")) =>
            {
                c6003.add(9.0, format!("{} (4W structured audit record)", f.path));
            }
            "who_ip"
                if active.iter().any(|x| matches!(x.leaf_name.as_str(), "who" | "event" | "session_id")) =>
            {
                c3002.add(9.0, format!("{} (privileged remote access session)", f.path));
            }
            "audit_id"
                if !has_entra_signin
                    && !has_auth_core
                    && (ip_shape_count >= 1
                        || has_api_core
                        || active.iter().any(|x| {
                            matches!(
                                x.leaf_name.as_str(),
                                "user" | "username" | "actor" | "principal" | "email" | "caller"
                            )
                        })) =>
            {
                c6003.add(5.0, format!("{} (API/audit ID)", f.path));
            }
            "repo" | "repository" | "org" | "oauth_application" if has_api_core => {
                if api_nested_pts < 6.0 {
                    let add = 3.0_f64.min(6.0 - api_nested_pts);
                    api_nested_pts += add;
                    c6003.add(add, format!("{} (SaaS API resource)", f.path));
                }
            }
            "actor_ip" if has_api_core => {
                if api_nested_pts < 6.0 {
                    let add = 2.0_f64.min(6.0 - api_nested_pts);
                    api_nested_pts += add;
                    c6003.add(add, format!("{} (SaaS API actor IP)", f.path));
                }
            }
            "awsregion"
            | "aws_region"
            | "recipientaccountid"
            | "recipient_account_id"
            | "accountid"
            | "account_id"
            | "cloud_account"
            | "cloudservice"
            | "cloud_service"
                if !has_guardduty && api_cloud_pts < 7.5 =>
            {
                let add = 3.0_f64.min(7.5 - api_cloud_pts);
                api_cloud_pts += add;
                c6003.add(add, format!("{} (cloud account/region)", f.path));
            }
            "principalid" | "accesskeyid" | "requestid" | "eventversion" | "managementevent"
                if has_api_core && api_nested_pts < 6.0 =>
            {
                let add = 2.0_f64.min(6.0 - api_nested_pts);
                api_nested_pts += add;
                c6003.add(add, format!("{} (API audit metadata)", f.path));
            }
            "eventtype" | "event_type" | "action"
                if f.sample_values.iter().any(|v| {
                    let l = v.to_ascii_lowercase();
                    l.contains("apicall")
                        || l.contains("consoleaction")
                        || l.contains("api_")
                        || l.starts_with("system.api_token.")
                        || l.starts_with("application.lifecycle.")
                        || l.starts_with("group.user_membership.")
                        || l.starts_with("repo.")
                        || l.starts_with("org.")
                        || l.starts_with("team.")
                        || l.starts_with("hook.")
                        || l.starts_with("oauth_authorization.")
                        || l.starts_with("protected_branch.")
                }) =>
            {
                // Uniform-schema SaaS feeds (e.g. Okta) include `authenticationContext.*` boilerplate
                // even on admin API events (`system.api_token.create`, `group.user_membership.add`),
                // so give admin/API event prefixes enough weight to outscore auth boilerplate.
                let is_saas_admin = f.sample_values.iter().all(|v| {
                    let l = v.to_ascii_lowercase();
                    l.starts_with("system.api_token.")
                        || l.starts_with("group.user_membership.")
                        || l.starts_with("application.lifecycle.")
                });
                let pts = if is_saas_admin { 16.0 } else { 5.0 };
                c6003.add(pts, format!("{} (API/SaaS audit event type)", f.path));
            }
            _ => {}
        }

        // --- Specialized Network Classes (4004-4015) ---
        match leaf {
            "lease_time" | "lease_duration" | "dhcp_type" | "dhcp_msg_type" | "assigned_addr"
            | "assigned_ip" | "yiaddr" | "ciaddr" | "giaddr" | "relay_ip" | "requested_addr"
            | "dhcid" | "relayagentinformation" | "relay_agent_information" | "probationtime" => {
                c4004.add(6.5, format!("{} (DHCP telemetry)", f.path));
            }
            "keyboard_layout" | "desktop_width" | "desktop_height" | "color_depth"
            | "rdp_cookie" | "rdp_client" | "client_build" | "client_dig_product_id" => {
                c4005.add(6.5, format!("{} (RDP telemetry)", f.path));
            }
            "security_protocol"
                if f.sample_values.iter().any(|v| {
                    let u = v.to_ascii_uppercase();
                    u.contains("RDP") || u.contains("HYBRID") || u.contains("NLA")
                }) =>
            {
                c4005.add(6.0, format!("{} (RDP security protocol)", f.path));
            }
            "smb_version" | "smb_command" | "smb_dialect" | "dialect" | "tree" | "tree_type"
            | "share_name" | "sharename" | "native_file_system" | "smb_status" | "nt_status" => {
                c4006.add(6.5, format!("{} (SMB telemetry)", f.path));
            }
            "hassh" | "hassh_server" | "hassh_algorithms" | "kex_alg" | "cipher_alg"
            | "mac_alg" | "compression_alg" | "host_key" | "host_key_alg" | "ssh_version"
            | "auth_attempts" => {
                c4007.add(6.5, format!("{} (SSH telemetry)", f.path));
            }
            "client" | "server" | "client_version" | "server_version"
                if f.sample_values
                    .iter()
                    .any(|v| v.starts_with("SSH-")) =>
            {
                c4007.add(7.0, format!("{} (SSH banner)", f.path));
            }
            "ftp_command" | "ftp_arg" | "reply_code" | "reply_msg" | "data_channel"
            | "passive_mode" | "ftp_user" | "ftp_reply" => {
                c4008.add(6.5, format!("{} (FTP telemetry)", f.path));
            }
            "mailfrom" | "mail_from" | "rcptto" | "rcpt_to" | "rcpt" | "rcpts" | "nrcpt"
            | "nrcpts" | "mailer" | "xdelay" | "recipient_address" | "sender_address"
            | "internal_message_id" | "network_message_id" | "recipient_status" | "return_path"
            | "message_subject" | "smtp_from" | "smtp_to" | "envelope_from" | "envelope_to"
            | "env_from" | "env_rcpt" | "hdr_from" | "spam_score"
            | "sendermailfromaddress" | "senderfromaddress" | "senderfromdomain"
            | "recipientemailaddress" | "internetmessageid" | "emaildirection"
            | "deliveryaction" | "deliverylocation" | "senderipv4"
            | "helo" | "ehlo"
            | "x_originating_ip" | "dkim" | "dkimv" | "dmarc" | "filterdresult"
            | "spf_result" | "dmarc_result" | "fromaddress" | "senderaddress" | "toaddresses"
            | "recipientaddress" | "headerfrom" | "senderip" | "phishscore" | "spamscore"
            | "spaminfo" | "malwarescore" | "impostorscore" | "quarantinerule"
            | "quarantinefolder" => {
                c4009.add(6.5, format!("{} (Email/SMTP telemetry)", f.path));
            }
            "message_id" | "messageid" | "msgid" | "subject" if has_email_core => {
                c4009.add(3.5, format!("{} (Email header)", f.path));
            }
            "nfs_op" | "mount_path" | "export_path" | "remote_share" => {
                c4010.add(6.5, format!("{} (Network File telemetry)", f.path));
            }
            "attachment_name" | "attachment_hash" | "attachment_sha256" | "attachment_size"
            | "attachment_type" => {
                c4011.add(7.0, format!("{} (Email attachment)", f.path));
            }
            "email_url" | "clicked_url" | "rewritten_url" | "safelink_url" => {
                c4012.add(7.0, format!("{} (Email URL)", f.path));
            }
            "stratum" | "poll_interval" | "root_delay" | "root_disp" | "ref_id"
            | "ntp_version" => {
                c4013.add(6.5, format!("{} (NTP telemetry)", f.path));
            }
            "tunnel_interface" | "tunnel_id" | "vpn_profile" | "vpn_gateway"
            | "assigned_virtual_ip" | "ike_version" | "esp_spi" | "wireguard_peer" => {
                c4014.add(6.5, format!("{} (Tunnel/VPN telemetry)", f.path));
            }
            "tunnel_type" if !has_auth_core => {
                c4014.add(6.5, format!("{} (Tunnel type)", f.path));
            }
            "soa_serial" | "axfr" | "ixfr" | "transfer_type" => {
                c4015.add(9.0, format!("{} (DNS zone transfer)", f.path));
            }
            "qtype" | "query_type" | "querytype" | "dns_qtype" | "rrtype"
                if !f.sample_values.is_empty()
                    && f.sample_values
                        .iter()
                        .filter(|v| {
                            v.eq_ignore_ascii_case("AXFR") || v.eq_ignore_ascii_case("IXFR")
                        })
                        .count()
                        * 2
                        >= f.sample_values.len() =>
            {
                c4015.add(12.0, format!("{} (AXFR/IXFR DNS zone transfer)", f.path));
            }
            // --- Windows Extension Classes (201001-201004) ---
            "targetobject" | "registry_path" | "reg_key" | "registry_key" | "key_path" | "hive" => {
                if has_registry_value_signal {
                    c201002.add(7.5, format!("{} (Windows registry value target)", f.path));
                    c201001.add(5.0, format!("{} (Windows registry key target)", f.path));
                } else {
                    c201001.add(8.0, format!("{} (Windows registry key)", f.path));
                }
            }
            "registry_value" | "reg_value" | "registry_value_name" | "registry_value_data"
            | "reg_data" => {
                c201002.add(8.0, format!("{} (Windows registry value)", f.path));
            }
            "objectserver" | "objecttype" | "objectname" | "handleid" if has_win_resource_core => {
                c201003.add(6.5, format!("{} (Windows resource object)", f.path));
            }
            "servicefilename" | "service_file_name" | "servicestarttype" | "service_start_type"
            | "serviceaccount" => {
                c201004.add(6.5, format!("{} (Windows service)", f.path));
            }
            "servicetype" | "service_type" if !has_api_core => {
                c201004.add(6.5, format!("{} (Windows service type)", f.path));
            }
            "servicename" | "service_name"
                if !has_auth_core && !has_api_core && !has_http_core =>
            {
                let pts = if has_win_service_core { 6.5 } else { 4.5 };
                c201004.add(pts, format!("{} (Windows service name)", f.path));
            }
            // --- System Activity Classes (1006/1008/1009) ---
            "taskname" | "taskcontent" | "task_content" | "cron_expr" | "cron_expression"
            | "schedule_expression" | "job_name" | "job_command" | "scheduled_task" => {
                c1006.add(6.5, format!("{} (scheduled job)", f.path));
            }
            "event_log_name" | "eventlog_name" | "log_cleared" | "cleared_log"
            | "audit_policy" | "eventlog_service" => {
                c1008.add(8.0, format!("{} (event log activity)", f.path));
            }
            "script_content" | "script_type" | "script_language" | "script_hash"
            | "script_name" | "script_path" => {
                c1009.add(8.0, format!("{} (script activity)", f.path));
            }
            // --- Application Activity Classes (6005-6008) ---
            "db_name" | "database_name" | "database" | "databases" | "sql_query" | "sql_command"
            | "db_statement" | "query_text" | "sqltext" | "statement" | "command_class"
            | "table_name" | "schema_name" | "warehouse_name" | "bytes_scanned" | "rows_produced"
            | "rows_affected" | "db_user" | "db_instance" | "connection_id" | "connectionid"
            | "query_kind" | "query_id" | "queryid" | "initial_user" | "read_rows" | "result_rows"
            | "server_principal_name" | "database_principal_name" | "action_id"
                if !has_api_core =>
            {
                c6005.add(6.0, format!("{} (datastore query/activity)", f.path));
            }
            "processimagepath" | "senderimagepath" => {
                c1007.add(6.5, format!("{} (OS process image path)", f.path));
            }
            "sender" | "recipient" | "sender_domain" | "sender_ip"
                if f.email_ratio >= 0.5
                    || active.iter().any(|x| {
                        matches!(x.leaf_name.as_str(), "sender" | "recipient") && x.email_ratio >= 0.5
                    }) =>
            {
                c4009.add(5.5, format!("{} (Email sender/recipient)", f.path));
            }
            "rule"
                if active.iter().any(|x| x.leaf_name == "priority")
                    && active.iter().any(|x| x.leaf_name == "output") =>
            {
                c2004.add(14.0, format!("{} (Falco/runtime detection rule)", f.path));
            }
            "db" | "query" | "table"
                if matches!(
                    parent_norm.as_str(),
                    "connection_data" | "general_data" | "table_access_data"
                ) =>
            {
                c6005.add(6.5, format!("{} (MySQL/DB audit telemetry)", f.path));
            }
            "dhcp_pool" | "dhcp_action" | "lease_ip" => {
                c4004.add(7.0, format!("{} (DHCP lease telemetry)", f.path));
            }
            "cisco_mnemonic" => {
                let joined = f.sample_values.join(" ").to_ascii_lowercase();
                if joined.contains("session") || joined.contains("client_added") || joined.contains("dot1x") || joined.contains("auth") {
                    c3002.add(12.0, format!("{} (Cisco wireless/auth mnemonic)", f.path));
                } else {
                    c4001.add(10.0, format!("{} (Cisco switch/network mnemonic)", f.path));
                }
            }
            "path" | "sha256" if parent_norm == "file" => {
                c1001.add(6.0, format!("{} (file.{leaf})", f.path));
            }
            "cmdline" | "name" | "pid" if parent_norm == "process" => {
                c1007.add(4.5, format!("{} (process.{leaf})", f.path));
            }
            "site_url" | "siteurl" | "drive_id" | "driveid" | "item_id" | "sharing_link"
            | "share_link" | "shared_with" | "collaboration_id" | "doc_id" => {
                c6006.add(6.5, format!("{} (file hosting activity)", f.path));
            }
            "scan_id" | "scan_uid" | "scan_name" | "scan_type" | "num_files_scanned"
            | "num_detections" | "scanner_name" | "scan_duration" => {
                c6007.add(6.5, format!("{} (scan activity)", f.path));
            }
            "exception_type" | "exception_class" | "stack_trace" | "stacktrace" | "backtrace"
            | "fault_module" | "crash_reason" | "panic_message"
                if !has_auth_core && !has_http_core && !has_api_core =>
            {
                c6008.add(6.5, format!("{} (application error)", f.path));
            }
            "error_code"
                if has_app_error_core && !has_auth_core && !has_http_core && !has_api_core =>
            {
                c6008.add(4.0, format!("{} (application error code)", f.path));
            }
            _ => {}
        }

        // Context hints from event discriminator / description values
        if !(leaf == "name" && f.path_segments.len() > 1)
            && matches!(
                leaf,
                "task_name"
                    | "taskcategory"
                    | "task_category"
                    | "rulename"
                    | "rule_name"
                    | "event_type"
                    | "eventtype"
                    | "audit_event_type"
                    | "event_id"
                    | "eventid"
                    | "event_code"
                    | "eventcode"
                    | "event"
                    | "event_kind"
                    | "eventkind"
                    | "eventname"
                    | "event_name"
                    | "event_simplename"
                    | "eventsimplename"
                    | "fdr_event_type"
                    | "_path"
                    | "zeek_path"
                    | "log_type"
                    | "actiontype"
                    | "operationname"
                    | "operation"
                    | "workload"
                    | "category"
                    | "cat"
                    | "deviceeventclassid"
                    | "device_event_class_id"
                    | "deviceaction"
                    | "device_action"
                    | "name"
                    | "activity"
                    | "type"
                    | "audit_name"
                    | "command_name"
                    | "security_event"
                    | "event_category"
                    | "eventcategory"
                    | "subtype"
                    | "product"
                    | "blade"
                    | "module"
                    | "action"
            )
        {
            let joined = f.sample_values.join(" ").to_ascii_lowercase();
            if (leaf == "workload" && joined.contains("azureactivedirectory") && !has_auth_event_type)
                || (leaf == "operation"
                    && (joined.contains("update user")
                        || joined.contains("add member")
                        || joined.contains("set-")
                        || joined.contains("new-")))
            {
                c6003.add(9.0, format!("{} (cloud/SaaS admin audit operation)", f.path));
            }
            if joined.contains("filedownloaded")
                || joined.contains("fileaccessed")
                || joined.contains("file_download")
                || joined.contains("file_upload")
                || joined.contains("file_share")
            {
                c6006.add(10.0, format!("{} mentions SaaS file hosting operation", f.path));
            }
            if matches!(leaf, "eventcode" | "event_code" | "eventid" | "event_id")
                && !f.sample_values.is_empty()
            {
                if f.sample_values.iter().all(|v| {
                    matches!(
                        v.trim(),
                        "4624" | "4625" | "4634" | "4647" | "4648" | "4771" | "4776"
                            | "1200" | "1201" | "1202" | "1203" | "411"
                    )
                }) {
                    c3002.add(10.0, format!("{} (Windows/ADFS authentication EventID)", f.path));
                } else if f.sample_values.iter().all(|v| v.trim() == "4688") {
                    c1007.add(10.0, format!("{} (Windows Security process creation EventCode)", f.path));
                } else if !f.sample_values.is_empty()
                    && f.sample_values.iter().all(|v| {
                        matches!(
                            v.trim(),
                            "1006" | "1007" | "1015" | "1116" | "1117" | "1118" | "1119"
                        )
                    })
                {
                    c2004.add(24.0, format!("{} (Windows Antivirus/Malware detection EventID)", f.path));
                }
            }
            if joined.contains("zone_transfer") || joined.contains("axfr") || joined.contains("ixfr") {
                c4015.add(13.0, format!("{} mentions DNS zone transfer", f.path));
            }
            if joined.contains("dhcp") {
                c4004.add(11.0, format!("{} mentions DHCP", f.path));
            }
            if joined == "rdp" || joined.contains("rdp_") || joined.contains("_rdp") {
                c4005.add(11.0, format!("{} mentions RDP", f.path));
            }
            if joined == "smb"
                || joined.contains("smb_")
                || joined.contains("_smb")
                || joined.contains("smb_files")
                || joined.contains("smb_mapping")
            {
                c4006.add(11.0, format!("{} mentions SMB", f.path));
            }
            if joined == "ssh"
                || joined.contains("ssh_activity")
                || joined.contains("ssh_conn")
                || joined.contains("zeek_ssh")
            {
                c4007.add(11.0, format!("{} mentions SSH", f.path));
            }
            if joined == "ftp" || joined.contains("ftp_") || joined.contains("_ftp") {
                c4008.add(11.0, format!("{} mentions FTP", f.path));
            }
            if joined == "smtp"
                || joined.contains("smtp_")
                || joined.contains("email_activity")
                || joined.contains("email_delivery")
            {
                c4009.add(11.0, format!("{} mentions SMTP/Email", f.path));
            }
            if joined.contains("email_file") || joined.contains("email_attachment") {
                c4011.add(11.0, format!("{} mentions Email File", f.path));
            }
            if joined.contains("email_url") || joined.contains("safelinks") {
                c4012.add(11.0, format!("{} mentions Email URL", f.path));
            }
            if joined == "ntp" || joined.contains("ntp_") {
                c4013.add(11.0, format!("{} mentions NTP", f.path));
            }
            if joined == "tunnel"
                || joined.contains("tunnel_")
                || joined.contains("vpn_tunnel")
                || joined.contains("wireguard")
                || joined.contains("ipsec")
            {
                c4014.add(11.0, format!("{} mentions Tunnel/VPN", f.path));
            }
            if !has_alert_core
                && (joined.contains("registry")
                    || joined.contains("regkey")
                    || joined.contains("regvalue"))
            {
                if joined.contains("value") || joined.contains("setvalue") {
                    c201002.add(11.0, format!("{} mentions Registry Value", f.path));
                } else {
                    c201001.add(10.5, format!("{} mentions Registry Key", f.path));
                }
            }
            if joined.contains("service_install")
                || joined.contains("service_create")
                || joined.contains("service_start")
                || joined.contains("windows_service")
            {
                c201004.add(11.0, format!("{} mentions Windows Service", f.path));
            }
            if joined.contains("scheduled_task")
                || joined.contains("scheduled_job")
                || joined.contains("schtask")
                || joined.contains("cron")
            {
                c1006.add(11.0, format!("{} mentions Scheduled Job", f.path));
            }
            if joined.contains("event_log")
                || joined.contains("eventlog")
                || joined.contains("audit_log_clear")
            {
                c1008.add(9.0, format!("{} mentions Event Log", f.path));
            }
            if joined.contains("script_activity")
                || joined.contains("script_exec")
                || joined.contains("powershell_script")
            {
                c1009.add(9.5, format!("{} mentions Script Activity", f.path));
            }
            if !has_api_core
                && (joined.contains("datastore")
                    || joined.contains("sql_query")
                    || joined.contains("db_query"))
            {
                c6005.add(10.5, format!("{} mentions Datastore", f.path));
            }
            if joined.contains("file_hosting")
                || joined.contains("sharepoint")
                || joined.contains("onedrive")
                || joined.contains("gdrive")
                || joined.contains("dropbox")
            {
                c6006.add(10.5, format!("{} mentions File Hosting", f.path));
            }
            if joined.contains("scan_activity")
                || joined.contains("vuln_scan")
                || joined.contains("av_scan")
            {
                c6007.add(10.5, format!("{} mentions Scan Activity", f.path));
            }
            if !has_auth_core
                && !has_http_core
                && !has_api_core
                && (joined.contains("app_error")
                    || joined.contains("application_error")
                    || joined.contains("unhandled_exception"))
            {
                c6008.add(10.5, format!("{} mentions Application Error", f.path));
            }
            if joined.contains("dns") {
                c4003.add(3.5, format!("{} mentions DNS", f.path));
            }
            let is_nac_switch_feed = !has_http_core
                && active
                    .iter()
                    .any(|x| matches!(x.leaf_name.as_str(), "switch_ip" | "switch_port" | "switchip"));
            if joined.contains("http") && !is_nac_switch_feed {
                c4002.add(4.0, format!("{} mentions HTTP", f.path));
            }
            if has_http_core
                && (joined.contains("url filtering")
                    || joined.contains("url_filter")
                    || joined.contains("webfilter")
                    || joined.contains("web filtering")
                    || joined.contains("web proxy")
                    || joined.contains("application control"))
            {
                c4002.add(10.0, format!("{} mentions URL/web proxy control", f.path));
            }
            if joined.contains("network")
                || joined.contains("firewallmatch")
                || joined.contains("traffic_flow")
                || joined.contains("netflow")
                || (joined.contains("packet_filter") && ip_shape_count >= 1)
            {
                c4001.add(3.0, format!("{} mentions network", f.path));
            }
            if joined.contains("smtp_connect") {
                c4001.add(10.0, format!("{} mentions SMTP network connection", f.path));
            }
            if joined.contains("image load") || joined.contains("module") {
                c1005.add(3.0, format!("{} mentions image/module load", f.path));
            }
            if joined.contains("file create")
                || joined.contains("file delete")
                || joined.contains("filecreated")
                || joined.contains("filedeleted")
                || joined.contains("filemodified")
                || joined.contains("file_events")
                || joined.contains("file_event")
                || joined.contains("file_integrity")
            {
                c1001.add(7.0, format!("{} mentions file activity", f.path));
            }
            if joined.contains("process") {
                c1007.add(3.5, format!("{} mentions process", f.path));
            }
            if !has_primary_transaction_spine
                && (joined.contains("antivirus")
                    || joined.contains("anti-virus")
                    || joined.contains("anti-bot")
                    || joined.contains("antibot")
                    || joined == "ips"
                    || joined.contains("ips_")
                    || joined.contains("_ips")
                    || joined.contains("detection")
                    || joined.contains("malware")
                    || joined.contains("spyware")
                    || joined.contains("adware")
                    || joined.contains("ransomware")
                    || joined.contains("trojan")
                    || joined.contains("cryptominer")
                    || joined.contains("threat"))
            {
                c2004.add(12.0, format!("{} mentions security detection/threat", f.path));
            } else if !has_http_core
                && !has_dns_core
                && (joined.contains("alert")
                    || joined.contains("incident")
                    || joined.contains("suspicious")
                    || joined.contains("exploit")
                    || joined.contains("phish")
                    || joined.contains("breach")
                    || joined.contains("ioc")
                    || joined.contains("intrusion")
                    || joined.contains("attack")
                    || joined.contains("anomaly"))
            {
                c2004.add(8.0, format!("{} mentions security alert/attack", f.path));
            }
            if joined.contains("logon")
                || joined.contains("login")
                || joined.contains("loggedin")
                || joined.contains("logged_in")
                || joined.contains("logout")
                || joined.contains("authsuccess")
                || joined.contains("authfail")
                || joined.contains("user_auth")
                || joined.contains("authentication")
                || joined.contains("authenticate")
                || joined.contains("twofactor")
                || joined.contains("two_factor")
                || joined.contains("passkey")
                || joined.contains("radius")
                || joined.contains("kerberos")
                || joined.contains("failedacl")
                || joined.contains("invalidpassword")
                || joined.contains("challengeresponsefailed")
                || joined.contains("user.session.")
                || joined.contains("policy.evaluate_sign_on")
                || joined.contains("sign-in")
                || joined.contains("signin")
                || joined.contains("sign_in")
                || joined.contains("signed_in")
                || joined.contains("sign-out")
                || joined.contains("signout")
                || joined.contains("sign_out")
                || joined.contains("signed_out")
                || joined.contains("mfa")
                || joined.contains("sso")
            {
                c3002.add(9.0, format!("{} mentions logon/auth", f.path));
            }
            if joined.contains("auditevent")
                || joined.contains("audit_event")
                || joined.contains("createapi")
                || joined.contains("updatepolicy")
                || joined.contains("deletepolicy")
                || joined.contains("admin_audit")
                || ((ip_shape_count >= 1 || has_api_core)
                    && (joined.contains("config_change") || joined.contains("configuration change")))
            {
                c6003.add(8.5, format!("{} mentions audit/API event", f.path));
            }
            if joined.contains("user.lifecycle.")
                || joined.contains("user.account.")
                || joined.contains("reset_password")
                || joined.contains("password_reset")
                || joined.contains("deactivate")
                || joined.contains("account_create")
                || joined.contains("account_delete")
            {
                c3001.add(7.0, format!("{} mentions account lifecycle/change", f.path));
            }
            if joined.contains("group.user_membership")
                || joined.contains("group_membership")
                || joined.contains("group.add")
                || joined.contains("group.remove")
            {
                c3006.add(7.0, format!("{} mentions group membership", f.path));
            }
            if (joined.contains("authorize")
                || joined.contains("session.grant")
                || joined.contains("consent"))
                && !joined.contains("policy.evaluate_sign_on")
            {
                c3003.add(6.5, format!("{} mentions session/policy authorization", f.path));
            }
            if joined.contains("pefile")
                || joined.contains("directorycreate")
                || joined.contains("filewritten")
            {
                c1001.add(6.0, format!("{} mentions file/directory creation", f.path));
            }
            if joined.contains("driverload") || joined.contains("imagehash") {
                c1005.add(5.5, format!("{} mentions driver/image load", f.path));
            }
        }
        if matches!(leaf, "message" | "msg" | "logdesc" | "displaymessage" | "error") {
            let joined = f.sample_values.join(" ").to_ascii_lowercase();
            if joined.contains("logged on")
                || joined.contains("log on")
                || joined.contains("failed password")
                || joined.contains("accepted publickey")
                || joined.contains("authentication")
                || joined.contains("user login")
                || joined.contains("invalid username or password")
                || joined.contains("successful login")
                || joined.contains("invalid credentials")
                || joined.contains("login failure")
                || (joined.contains("unauthorized")
                    && active
                        .iter()
                        .any(|x| matches!(x.leaf_name.as_str(), "user" | "uname" | "username")))
            {
                c3002.add(9.0, format!("{} describes authentication", f.path));
            }
        }
    }

    if net_has_src_ip && net_has_dst_ip && !has_http_core && !has_dns_core && !has_api_core {
        c4001.add(4.5, "both source and destination IPs present");
    } else if ip_shape_count >= 2
        && (has_proto_shape
            || active.iter().any(|f| f.outcome_ratio >= 0.5)
            || active.iter().filter(|f| f.port_ratio >= 0.5).count() >= 2)
        && !has_http_core
        && !has_dns_core
        && !has_api_core
        && !has_auth_core
        && !has_auth_event_type
    {
        c4001.add(8.0, "positional network telemetry (multiple IP columns + ports/protocol/outcome)");
    } else if active.iter().any(|f| f.leaf_name.starts_with("col_") && f.ip_port_ratio >= 0.5)
        && active.iter().filter(|f| f.leaf_name.starts_with("col_")).count() >= 8
        && !has_http_core
        && !has_dns_core
        && !has_api_core
        && !has_auth_core
    {
        c4001.add(8.0, "positional TCP proxy/network telemetry (`ip:port` column + positional fields)");
    }
    if active.iter().any(|f| {
        f.leaf_name.starts_with("col_")
            && f.sample_values
                .iter()
                .any(|v| v.eq_ignore_ascii_case("GLOBALPROTECT") || v.eq_ignore_ascii_case("SYSTEM"))
    }) {
        c3002.add(14.0, "positional firewall system/VPN authentication CSV");
    }
    if ip_shape_count >= 1
        && active.iter().any(|f| {
            f.leaf_name.starts_with("col_")
                && f.sample_values.iter().any(|v| {
                    matches!(
                        v.to_ascii_lowercase().as_str(),
                        "dhcpack" | "dhcpoffer" | "dhcprequest" | "dhcpdiscover" | "dhcprelease" | "dhcpnak" | "assign" | "renew"
                    )
                })
        })
    {
        c4004.add(14.0, "positional DHCP lease CSV telemetry");
    }
    if ip_shape_count >= 1
        && active.iter().any(|f| {
            f.leaf_name.starts_with("col_")
                && f.sample_values
                    .iter()
                    .any(|v| v.eq_ignore_ascii_case("IAS") || v.eq_ignore_ascii_case("NPS"))
        })
        && active
            .iter()
            .any(|f| f.leaf_name.starts_with("col_") && f.domain_user_ratio >= 0.5)
    {
        c3002.add(14.0, "positional RADIUS/IAS authentication CSV telemetry");
    }
    if active.iter().filter(|f| f.leaf_name.starts_with("col_") && f.email_ratio >= 0.5).count() >= 2
        && active.iter().any(|f| f.leaf_name.starts_with("col_") && f.ip_ratio >= 0.5)
    {
        c4009.add(14.0, "positional email/MTA telemetry (2+ email columns + IP)");
    } else if active.iter().any(|f| f.leaf_name.starts_with("col_") && f.email_ratio >= 0.5)
        && active.iter().any(|f| f.leaf_name.starts_with("col_") && f.ip_ratio >= 0.5)
        && active.iter().any(|f| f.leaf_name.starts_with("col_") && f.outcome_ratio >= 0.5)
        && !has_http_core
    {
        c3002.add(12.0, "positional IdP/SSO authentication telemetry (email + IP + outcome)");
    }
    if active.iter().any(|f| f.leaf_name == "client_username" || f.leaf_name == "auth_result")
        && active.iter().any(|f| f.leaf_name == "ssid" || f.leaf_name == "ap_name")
    {
        c3002.add(12.0, "wireless client authentication/join telemetry");
    }
    if active.iter().any(|f| f.leaf_name == "username")
        && active.iter().any(|f| f.leaf_name == "object")
        && active.iter().any(|f| f.leaf_name == "reason")
        && active.iter().any(|f| f.leaf_name == "addr" && (f.ip_ratio >= 0.5 || f.ip_port_ratio >= 0.5))
    {
        c3002.add(10.0, "ACL authentication/authorization log (username + object + reason + addr)");
    }
    if active.iter().any(|f| f.leaf_name == "src_mac")
        && active.iter().any(|f| f.leaf_name == "src_intf")
        && !has_auth_core
        && !has_http_core
    {
        c4001.add(8.0, "layer-2 wireless/switch interface association telemetry");
    }
    if active
        .iter()
        .any(|f| matches!(f.leaf_name.as_str(), "switch_ip" | "switch_port" | "switchip" | "switchport"))
        && !has_auth_core
        && !has_http_core
    {
        c4001.add(10.0, "NAC switch network access telemetry");
    }
    if active.iter().any(|f| {
        f.leaf_name == "type"
            && f.sample_values.iter().any(|v| {
                matches!(
                    v.to_ascii_lowercase().as_str(),
                    "8021x_auth" | "port_status" | "port_security_violation"
                )
            })
    }) {
        if active.iter().any(|f| f.leaf_name == "identity") {
            c3002.add(10.0, "switch 802.1X authentication event");
        } else {
            c4001.add(10.0, "switch port/security network event");
        }
    }
    if active.iter().any(|f| {
        f.leaf_name == "objecttype"
            && f.sample_values.iter().any(|v| v.eq_ignore_ascii_case("File"))
    }) && active.iter().any(|f| f.leaf_name == "objectname")
        && active.iter().any(|f| f.leaf_name == "subjectip")
    {
        c1001.add(24.0, "NAS/ONTAP file audit XML (ObjectType=File + ObjectName + SubjectIP)");
    }
    if has_threat_csv_signal && !has_http_core {
        c2004.add(14.0, "threat/vulnerability telemetry row");
    }
    // Microsoft Sentinel ASIM canonical cross-standard class routing
    let has_asim_net = active
        .iter()
        .any(|f| matches!(f.leaf_name.as_str(), "srcipaddr" | "dstipaddr" | "srcportnumber" | "dstportnumber"));
    if has_asim_net {
        c4001.add(14.0, "ASIM NetworkSession telemetry (SrcIpAddr/DstIpAddr)");
    }
    if active
        .iter()
        .any(|f| matches!(f.leaf_name.as_str(), "httprequestmethod" | "urloriginal" | "httpstatuscode"))
    {
        c4002.add(16.0, "ASIM WebSession HTTP telemetry");
    }
    if active
        .iter()
        .any(|f| matches!(f.leaf_name.as_str(), "dnsquery" | "dnsquerytypename"))
    {
        c4003.add(16.0, "ASIM Dns telemetry");
    }
    // Corelight / Zeek v3 sensor stream routing (`path` + `system_name` or `write_ts`)
    let corelight_path_f = active.iter().find(|f| {
        f.leaf_name == "path"
            && f.path_segments.len() == 1
            && f.file_path_ratio < 0.5
            && f.url_path_ratio < 0.5
    });
    if let Some(pf) = corelight_path_f {
        if active
            .iter()
            .any(|f| matches!(f.leaf_name.as_str(), "system_name" | "write_ts" | "_write_ts"))
        {
            let pjoined = pf
                .sample_values
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join(" ");
            let has_4tuple = active.iter().any(|f| f.leaf_name == "id_orig_h")
                && active.iter().any(|f| f.leaf_name == "id_resp_h")
                && active.iter().any(|f| f.leaf_name == "id_orig_p")
                && active.iter().any(|f| f.leaf_name == "id_resp_p");
            let has_email_hdrs = active
                .iter()
                .any(|f| matches!(f.leaf_name.as_str(), "from" | "mailfrom" | "rcptto" | "email_to" | "subject"));
            if pjoined.contains("notice")
                || pjoined.contains("weird")
                || pjoined.contains("intel")
                || pjoined.contains("signature")
            {
                c2004.add(16.0, "Corelight/Zeek detection stream (notice/weird/intel)");
            } else if (pjoined.contains("files") || pjoined == "pe" || pjoined.contains(" pe"))
                && !has_4tuple
            {
                c1001.add(16.0, "Corelight/Zeek file analysis stream (files/pe)");
            } else if pjoined.contains("dns") {
                c4003.add(16.0, "Corelight/Zeek DNS stream");
            } else if pjoined.contains("http") {
                c4002.add(16.0, "Corelight/Zeek HTTP stream");
            } else if pjoined.contains("smtp") && has_email_hdrs {
                c4009.add(16.0, "Corelight/Zeek SMTP stream");
            } else if pjoined.contains("kerberos") || pjoined.contains("ntlm") || pjoined.contains("radius") {
                c3002.add(16.0, "Corelight/Zeek auth stream");
            } else if pjoined.contains("metric")
                || pjoined.contains("stats")
                || pjoined.contains("broker")
                || pjoined.contains("capture_loss")
                || pjoined.contains("reporter")
                || pjoined.contains("software")
                || pjoined.contains("known_")
                || pjoined.contains("cluster")
                || pjoined.contains("loaded_scripts")
                || pjoined.contains("packet_filter")
            {
                c6003.add(12.0, "Corelight/Zeek sensor telemetry/status stream");
            } else {
                c4001.add(12.0, "Corelight/Zeek network protocol stream");
            }
        }
    }
    // Cloud Security Policy Issue / Threat-Intel Indicator JSON (`IssueId` + `PolicyName`/`Severity`,
    // `indicator_types`/`threattypes`/`insighttype`, `CommonSecurityLog`)
    if (active.iter().any(|f| matches!(f.leaf_name.as_str(), "issueid" | "issue_id" | "insighttype" | "analyticinsightid"))
        && active.iter().any(|f| matches!(f.leaf_name.as_str(), "policyname" | "policy_name" | "severity" | "issuestatus" | "feeds" | "policyanalyticsid")))
        || active.iter().any(|f| matches!(f.leaf_name.as_str(), "indicator_types" | "threattypes" | "threat_types" | "data_attack_chain"))
    {
        c2004.add(16.0, "Cloud security issue / threat-intel indicator finding");
    }

    if active.iter().any(|f| f.leaf_name == "auth_status")
        && !active
            .iter()
            .any(|f| matches!(f.leaf_name.as_str(), "http_method" | "http_status"))
    {
        c3002.add(18.0, "application security prose authentication event");
    }

    // --- Category 5 Discovery / Inventory Classes (5001, 5003, 5021, 5023) ---
    // 5023 Cloud Resources Inventory Info (GCP Cloud Asset Inventory, AWS Config / VPC snapshots)
    let is_ec2_instance_inv = active.iter().any(|f| f.leaf_name == "instanceid")
        && active.iter().any(|f| f.leaf_name == "imageid")
        && active.iter().any(|f| f.leaf_name == "privatednsname");
    let has_cloud_asset_inv = !is_ec2_instance_inv
        && (active.iter().any(|f| {
            matches!(f.leaf_name.as_str(), "assettype" | "asset_type")
                && active.iter().any(|x| {
                    matches!(
                        x.leaf_name.as_str(),
                        "updatetime" | "ancestors" | "discoverydocumenturi" | "starttime"
                    ) || x
                        .path_segments
                        .first()
                        .is_some_and(|r| r.eq_ignore_ascii_case("resource") || r.eq_ignore_ascii_case("asset"))
                })
        }) || (active.iter().any(|f| f.leaf_name == "vpcid")
            && active.iter().any(|f| matches!(f.leaf_name.as_str(), "cidrblock" | "dhcpoptionsid" | "ownerid")))
            || (active.iter().any(|f| f.leaf_name == "configurationitemcapturetime")
                && active.iter().any(|f| f.leaf_name == "configurationitemversion")));
    if has_cloud_asset_inv && !has_alert_core {
        c5023.add(22.0, "Cloud resources / asset inventory snapshot");
    }

    // 5003 User Inventory Info (Okta/Duo/Entra/Workspace/Cloud Identity user/group/role snapshots)
    let has_user_inv = active.iter().any(|f| {
        (f.leaf_name == "odata.type" || f.path.eq_ignore_ascii_case("@odata.type"))
            && f.sample_values
                .iter()
                .any(|v| v.to_ascii_lowercase().contains("graph.user") || v.to_ascii_lowercase().contains("graph.group"))
    }) || active.iter().any(|f| {
        f.leaf_name == "kind"
            && f.sample_values.iter().any(|v| {
                let l = v.to_ascii_lowercase();
                l.contains("directory#user") || l.contains("directory#group") || l.contains("directory#roleassignment")
            })
    }) || (active.iter().any(|f| f.leaf_name == "groupkey" || f.path.to_ascii_lowercase().starts_with("groupkey."))
        && active.iter().any(|f| f.leaf_name == "displayname"))
        || (active.iter().any(|f| f.leaf_name == "is_enrolled")
            && active.iter().any(|f| matches!(f.leaf_name.as_str(), "realname" | "last_login" | "user_id")))
        || (active.iter().any(|f| f.path.eq_ignore_ascii_case("profile.firstname") || f.path.eq_ignore_ascii_case("profile.lastname"))
            && active.iter().any(|f| matches!(f.leaf_name.as_str(), "lastlogin" | "activated" | "lastupdated")))
        || (active.iter().any(|f| f.leaf_name == "roleassignmentid")
            && active.iter().any(|f| f.leaf_name == "assignedto"));
    if has_user_inv && !has_alert_core && !has_auth_event_type {
        c5003.add(22.0, "Directory / IAM user or group inventory snapshot");
    }

    // 5001 Device Inventory Info (MDM/CMDB/Endpoint/EC2 Host/Instance snapshots)
    let has_device_inv = !has_alert_core
        && !has_http_core
        && !has_process_core
        && !has_email_core
        && !has_cloud_asset_inv
        && !has_user_inv
        && !active.iter().any(|f| {
            matches!(
                f.leaf_name.as_str(),
                "sourceaddress" | "destinationaddress" | "dlppolicyname"
            )
        })
        && (is_ec2_instance_inv
            || active.iter().any(|f| {
                f.leaf_name == "kind"
                    && f.sample_values.iter().any(|v| {
                        let l = v.to_ascii_lowercase();
                        l.contains("chromeosdevice") || l.contains("mobiledevice")
                    })
            })
            || active.iter().any(|f| {
                matches!(
                    f.leaf_name.as_str(),
                    "udid"
                        | "manageddeviceownertype"
                        | "enrolleddatetime"
                        | "last_contact_time"
                        | "compliancestate"
                        | "sys_class_name"
                        | "autoplacement"
                )
            })
            || (active.iter().any(|f| matches!(f.leaf_name.as_str(), "primary_ip_address" | "primary_mac"))
                && active.iter().any(|f| matches!(f.leaf_name.as_str(), "agent_version" | "last_poll_timestamp" | "kernel_version" | "product_name")))
            || (active.iter().any(|f| matches!(f.leaf_name.as_str(), "serialnumber" | "serial_number" | "assettag" | "asset_tag"))
                && active.iter().any(|f| {
                    matches!(
                        f.leaf_name.as_str(),
                        "osversion" | "os_version" | "model" | "manufacturer" | "devicetype" | "devicename" | "device_name" | "fqdn"
                    )
                }))
            || (active.iter().any(|f| f.leaf_name == "endpoint_id")
                && active.iter().any(|f| matches!(f.leaf_name.as_str(), "os_family" | "os_version" | "device_name")))
            || (active.iter().any(|f| f.leaf_name == "asset_id")
                && active.iter().any(|f| matches!(f.leaf_name.as_str(), "asset_name" | "operating_system_name" | "asset_type")))
            || (active.iter().any(|f| f.leaf_name == "node_name")
                && active.iter().any(|f| f.leaf_name == "cluster_name")
                && active.iter().any(|f| f.leaf_name == "component")));
    if has_device_inv {
        c5001.add(22.0, "Device / MDM / CMDB / Host inventory snapshot");
    }

    // 5021 OSINT Inventory Info (MISP, Mandiant IOC, ThreatConnect, Team Cymru, VirusTotal/CTI, Spur IP context)
    let has_osint_inv = active.iter().any(|f| {
        matches!(
            f.leaf_name.as_str(),
            "to_ids" | "mscore" | "threatassessrating" | "threatassessscore" | "overall_rating" | "last_analysis_date"
        ) || f.path.to_ascii_lowercase().contains("last_analysis_stats")
    }) || (active.iter().any(|f| f.leaf_name == "ownername")
        && active.iter().any(|f| f.leaf_name == "rating")
        && active.iter().any(|f| f.leaf_name == "confidence"))
        || (active.iter().any(|f| f.leaf_name == "ip" && f.ip_ratio >= 0.5)
            && active.iter().any(|f| matches!(f.leaf_name.as_str(), "risks" | "tunnels"))
            && active.iter().any(|f| f.path.to_ascii_lowercase().starts_with("as.") || f.leaf_name == "infrastructure"));
    if has_osint_inv {
        c5021.add(22.0, "Threat intelligence / OSINT indicator record");
    }

    // 2002 Vulnerability Finding (CVE/CWE + CVSS/package/scanner/bug-bounty/DAST/QID findings)
    let has_vuln_finding = !has_guardduty
        && !has_securityhub
        && !has_email_core
        && ((!has_http_core
            && active.iter().any(|f| matches!(f.leaf_name.as_str(), "cveid" | "cve_id" | "cve"))
            && active.iter().any(|f| {
                matches!(
                    f.leaf_name.as_str(),
                    "cvssscore" | "cvss_score" | "cvssv3basescore" | "basescore" | "packagename" | "package_name" | "pluginid" | "pluginname" | "exploitability" | "exploitavailable"
                )
            }))
            || (active.iter().any(|f| matches!(f.leaf_name.as_str(), "cwe_id" | "cweid" | "weakness_name"))
                && active.iter().any(|f| {
                    matches!(
                        f.leaf_name.as_str(),
                        "cvss_score" | "severity_rating" | "program_handle" | "findingid" | "finding_id" | "scanid" | "pluginid" | "pluginname"
                    )
                }))
            || (active.iter().any(|f| f.leaf_name == "qid")
                && active.iter().any(|f| matches!(f.leaf_name.as_str(), "scanref" | "firstfounddatetime" | "timesfound")))
            || (active.iter().any(|f| f.path.to_ascii_lowercase().contains("vulnerability.cve.id"))
                && active.iter().any(|f| f.path.to_ascii_lowercase().contains("cvssv3") || f.path.to_ascii_lowercase().contains("offendingpackage")))
            || (active.iter().any(|f| f.leaf_name == "effective_severity_level")
                && active.iter().any(|f| {
                    f.path.to_ascii_lowercase().contains("problems.")
                        || f.path.to_ascii_lowercase().contains("coordinates.")
                })));
    if has_vuln_finding {
        c2002.add(28.0, "Structured vulnerability finding (CVE/CWE/QID + CVSS/package/plugin)");
    }

    // 6007 Scan Activity (Vulnerability/compliance scanner job lifecycle events — never AV threat alerts)
    let has_av_threat_fields = active.iter().any(|f| {
        matches!(
            f.leaf_name.as_str(),
            "threat_name" | "threat_type" | "threatname" | "threattype"
        )
    });
    let has_scan_lifecycle = !has_alert_core
        && !has_av_threat_fields
        && active.iter().any(|f| {
            matches!(
                f.leaf_name.as_str(),
                "scannername" | "scanner_name" | "scannerid" | "scanner_id" | "scanref" | "scan_ref" | "scantitle" | "scan_title"
            )
        })
        && active.iter().any(|f| {
            matches!(
                f.leaf_name.as_str(),
                "hostsscanned" | "hosts_scanned" | "vulnsfound" | "vulns_found" | "targetrange" | "target_range" | "eventtype" | "event_type"
            )
        });
    if has_scan_lifecycle && !has_vuln_finding {
        c6007.add(24.0, "Vulnerability/security scanner job lifecycle activity");
    }

    // Cloud DLP findings (findingId + infoType/likelihood) -> 2004 Detection Finding
    if active.iter().any(|f| matches!(f.leaf_name.as_str(), "findingid" | "finding_id"))
        && active.iter().any(|f| {
            matches!(f.leaf_name.as_str(), "likelihood" | "infotype" | "info_type")
                || f.path.to_ascii_lowercase().starts_with("infotype.")
        })
        && !has_vuln_finding
    {
        c2004.add(24.0, "Cloud DLP sensitive data inspection finding");
    }

    // Positional DNS CSV (Umbrella / DNS-proxy CSV with rcode + trailing-dot FQDN / qtype) -> 4003
    let has_pos_dns_rcode = active.iter().any(|f| {
        f.leaf_name.starts_with("col_")
            && f.sample_values.iter().any(|v| {
                matches!(
                    v.trim().to_ascii_uppercase().as_str(),
                    "NOERROR" | "NXDOMAIN" | "SERVFAIL" | "REFUSED"
                )
            })
    });
    let has_pos_dns_qtype_or_fqdn = active.iter().any(|f| {
        f.leaf_name.starts_with("col_")
            && f.sample_values.iter().any(|v| {
                let t = v.trim();
                let u = t.to_ascii_uppercase();
                (t.ends_with('.') && t.len() >= 4 && !t.contains(' ') && t.contains('.'))
                    || u.ends_with("(A)")
                    || u.ends_with("(AAAA)")
                    || u.ends_with("(CNAME)")
                    || u.ends_with("(TXT)")
            })
    });
    if has_pos_dns_rcode && has_pos_dns_qtype_or_fqdn {
        c4003.add(32.0, "Positional CSV DNS query/response telemetry (rcode + FQDN/qtype)");
    }

    // Structured File Access / FIM / NAS Audit -> 1001 File System Activity
    if ((active.iter().any(|f| matches!(f.leaf_name.as_str(), "filepath" | "file_path" | "object_path"))
        && active.iter().any(|f| matches!(f.leaf_name.as_str(), "sharename" | "share_name" | "accessmask" | "access_mask" | "rule_id")))
        || (active.iter().any(|f| f.leaf_name == "path")
            && active.iter().any(|f| f.leaf_name == "volume")
            && active.iter().any(|f| {
                f.leaf_name == "event_type"
                    && f.sample_values.iter().any(|v| {
                        let u = v.to_ascii_uppercase();
                        u.contains("WRITE") || u.contains("READ") || u.contains("DELETE") || u.contains("RENAME")
                    })
            })))
        && !has_alert_core
        && !has_process_core
    {
        c1001.add(24.0, "Structured NAS/FIM file access audit activity");
    }

    // Structured IAM / Directory / Password-Vault / Mesh Admin Audit -> 6003 API Activity
    if ((active.iter().any(|f| f.leaf_name == "technician") && active.iter().any(|f| f.leaf_name == "ou"))
        || (active.iter().any(|f| f.leaf_name == "actinguserid")
            && active.iter().any(|f| matches!(f.leaf_name.as_str(), "collectionid" | "installationid")))
        || (active.iter().any(|f| f.leaf_name == "nodeid")
            && active.iter().any(|f| f.leaf_name == "origin")
            && active.iter().any(|f| f.path.to_ascii_lowercase().contains("actor.loginname"))))
        && !has_alert_core
    {
        c6003.add(22.0, "Structured directory/vault/mesh admin audit activity");
    }

    // Object-Storage HTTP Server Access JSON (`httpstatus` + `hostheader` + `bytessent` + `bucket`) -> 4002
    if active.iter().any(|f| f.leaf_name == "httpstatus")
        && active.iter().any(|f| f.leaf_name == "hostheader")
        && active.iter().any(|f| f.leaf_name == "bytessent")
        && active.iter().any(|f| f.leaf_name == "bucket")
    {
        c4002.add(24.0, "Object-storage HTTP server access event");
    }

    // Kerberos protocol authentication (`request_type` + `client` + `service` + `cipher`) -> 3002
    if active.iter().any(|f| {
        f.leaf_name == "request_type"
            && f.sample_values
                .iter()
                .any(|v| matches!(v.trim().to_ascii_uppercase().as_str(), "AS" | "TGS"))
    }) && active.iter().any(|f| f.leaf_name == "client")
        && active.iter().any(|f| f.leaf_name == "service")
        && active.iter().any(|f| f.leaf_name == "cipher")
    {
        c3002.add(24.0, "Kerberos AS/TGS authentication telemetry");
    }

    // High-confidence 2004 Detection Finding boosts (Cloud SCC exposure, macOS EDR facts, XDR workbench,
    // Wireless IPS, Firewall rule assurance, NMS security/availability alarms, RFC5424 AV SD alerts)
    if active.iter().any(|f| f.leaf_name == "findingclass" || f.leaf_name == "notificationconfigname")
        && !has_vuln_finding
    {
        c2004.add(16.0, "Cloud Security Command Center findingClass/notification");
    }
    if active.iter().any(|f| f.path.to_ascii_lowercase().contains("match.facts"))
        && active.iter().any(|f| f.path.to_ascii_lowercase().contains("match.severity") || f.path.to_ascii_lowercase().contains("match.uuid"))
    {
        c2004.add(22.0, "Endpoint detection match facts + severity");
    }
    if active.iter().any(|f| f.path.to_ascii_lowercase().contains("impactscope"))
        && active.iter().any(|f| matches!(f.leaf_name.as_str(), "matchedrules" | "modeltype" | "alertprovider" | "investigationstatus"))
    {
        c2004.add(22.0, "XDR workbench detection / investigation finding");
    }
    if active.iter().any(|f| f.leaf_name == "signature")
        && !has_module_core
        && active.iter().any(|f| matches!(f.leaf_name.as_str(), "attacker_mac" | "target_mac" | "ap_ip"))
    {
        c2004.add(20.0, "Wireless IPS / IDS signature alert");
    }
    if active.iter().any(|f| f.leaf_name == "rule_name")
        && active.iter().any(|f| f.leaf_name == "severity")
        && active.iter().any(|f| matches!(f.leaf_name.as_str(), "firewall" | "src_net" | "dst_net" | "policy"))
    {
        c2004.add(18.0, "Firewall policy/rule assurance violation finding");
    }
    if active.iter().any(|f| f.leaf_name == "severity")
        && active.iter().any(|f| f.leaf_name == "category")
        && active.iter().any(|f| f.leaf_name == "device")
        && active.iter().any(|f| matches!(f.leaf_name.as_str(), "msg" | "message"))
        && !has_api_core
        && !has_http_core
    {
        c2004.add(14.0, "Infrastructure / NMS security & availability alarm");
    }
    if active.iter().any(|f| f.leaf_name == "etdn")
        && active.iter().any(|f| f.leaf_name == "msgid")
    {
        c2004.add(22.0, "RFC5424 structured-data endpoint security alert");
    }

    // Physical access control (3002 Authentication) & SAP/Enterprise/Storage/SaaS Audit (6003 API Activity)
    if active.iter().any(|f| matches!(f.leaf_name.as_str(), "cardholder_name" | "badge_id"))
        && active.iter().any(|f| matches!(f.leaf_name.as_str(), "reader_name" | "panel_name" | "event_type"))
    {
        c3002.add(20.0, "Physical badge/cardholder access control authentication");
    }
    if active.iter().any(|f| matches!(f.leaf_name.as_str(), "slguser" | "slgtcode" | "audit_class" | "tcode" | "mandt" | "changenr" | "objectclas"))
        && active.iter().any(|f| matches!(f.leaf_name.as_str(), "sysid" | "peer_ip" | "peer_address" | "slghost" | "mandant" | "client_ip" | "user" | "username"))
    {
        let is_sap_logon = active.iter().any(|f| {
            matches!(f.leaf_name.as_str(), "event_class" | "audit_class")
                && f.sample_values.iter().any(|v| v.to_ascii_uppercase().contains("LOGON"))
        });
        if is_sap_logon {
            c3002.add(18.0, "SAP security audit logon event");
        } else {
            c6003.add(18.0, "SAP security audit / SM20 / change document event");
        }
    }
    if active.iter().any(|f| matches!(f.leaf_name.as_str(), "actoremail" | "actor_email"))
        && active.iter().any(|f| matches!(f.leaf_name.as_str(), "actorip" | "actor_ip"))
        && active.iter().any(|f| matches!(f.leaf_name.as_str(), "targetresource" | "target_resource" | "eventtype" | "event_type"))
        && !has_alert_core
    {
        c6003.add(18.0, "SaaS compliance/governance audit event (actorEmail + actorIp + targetResource)");
    }
    if (active.iter().any(|f| f.leaf_name == "bucket")
        && active.iter().any(|f| f.leaf_name == "operation")
        && active.iter().any(|f| f.leaf_name == "requester"))
        || (active.iter().any(|f| f.leaf_name == "hmc")
            && active.iter().any(|f| f.leaf_name == "cmd")
            && active.iter().any(|f| f.leaf_name == "target"))
        || (active.iter().any(|f| f.leaf_name == "activitytype")
            && active.iter().any(|f| f.leaf_name == "objectname")
            && active.iter().any(|f| f.leaf_name == "eventdescription"))
        || (active.iter().any(|f| f.leaf_name == "auditcategory")
            && active.iter().any(|f| f.leaf_name == "resourceaccessed"))
        || (active.iter().any(|f| f.leaf_name == "documentid")
            && active.iter().any(|f| f.leaf_name == "repositoryid"))
        || (active.iter().any(|f| f.leaf_name == "action_type")
            && active.iter().any(|f| f.path.to_ascii_lowercase().starts_with("item."))
            && active.iter().any(|f| f.path.to_ascii_lowercase().starts_with("target.")))
    {
        c6003.add(18.0, "Structured storage/management/SaaS/UC API audit activity");
    }

    // Universal CloudEvents / CADF / Azure Diagnostic / SaaS object-audit (6003) & Telephony Auth (3002)
    if active.iter().any(|f| {
        matches!(
            f.leaf_name.as_str(),
            "cloudeventsversion" | "actorcuid" | "actoruserid" | "accountidentifier" | "connector_id" | "operatorid"
        ) || f.path_segments.first().is_some_and(|r| r.eq_ignore_ascii_case("initiator"))
            || (f.leaf_name == "resourceid"
                && f.sample_values
                    .iter()
                    .any(|v| v.to_ascii_lowercase().starts_with("/subscriptions/"))
                && active.iter().any(|x| matches!(x.leaf_name.as_str(), "operationname" | "category")))
    }) && !has_device_inv
        && !has_cloud_asset_inv
        && !has_user_inv
        && !has_alert_core
    {
        c6003.add(16.0, "CloudEvents / CADF / Cloud & SaaS control-plane audit event");
    }
    if active.iter().any(|f| matches!(f.leaf_name.as_str(), "objecttype" | "resource_type"))
        && active.iter().any(|f| matches!(f.leaf_name.as_str(), "objectid" | "action" | "action_type"))
        && !has_alert_core
        && !has_device_inv
    {
        c6003.add(14.0, "SaaS object/resource lifecycle audit event");
    }
    if active.iter().any(|f| {
        f.leaf_name == "context"
            && f.sample_values
                .iter()
                .any(|v| v.to_ascii_lowercase().contains("authentication"))
    }) {
        c3002.add(14.0, "Authentication telephony/MFA context event");
    }
    if active.iter().any(|f| f.leaf_name.starts_with("col_") && f.domain_user_ratio >= 0.5)
        && ip_shape_count == 1
        && !has_proto_shape
        && !has_auth_core
        && !active
            .iter()
            .any(|f| f.leaf_name.starts_with("col_") && f.sample_values.iter().any(|v| v.eq_ignore_ascii_case("IAS") || v.eq_ignore_ascii_case("NPS")))
    {
        c6003.add(14.0, "Positional CSV hypervisor/enterprise audit event (domain\\user + IP)");
    }

    // Serverless / Edge Worker execution traces (e.g., Cloudflare Workers Tail/Trace events:
    // ScriptName, EventType="scheduled"/"fetch", Outcome, CPUTimeMs, WallTimeMs, EventTimestampMs,
    // DispatchNamespace, Entrypoint, Exceptions) -> 6002 Application Lifecycle.
    let has_worker_trace = active.iter().any(|f| {
        matches!(
            f.leaf_name.as_str(),
            "scriptname" | "script_name" | "dispatchnamespace" | "walltimems" | "cputimems"
        )
    }) && active.iter().any(|f| {
        matches!(
            f.leaf_name.as_str(),
            "outcome"
                | "eventtype"
                | "event_type"
                | "eventtimestampms"
                | "entrypoint"
                | "exceptions"
                | "scriptname"
        )
    });
    if has_worker_trace && !has_alert_core && !has_http_core {
        c6002.add(24.0, "Serverless / edge worker execution trace telemetry");
    }

    // Container / Kubernetes / Cloud Run runtime stdout/stderr application logs (e.g., GCP
    // Cloud Logging `resource.type == "k8s_container"` with `textPayload`, `pod_name`,
    // `container_name`, `namespace_name`) -> 6002 Application Lifecycle (never Base Event 0).
    let has_k8s_container_log = (active.iter().any(|f| {
        f.path.eq_ignore_ascii_case("resource.type")
            && f.sample_values.iter().any(|v| {
                let vl = v.to_ascii_lowercase();
                vl.contains("k8s_container")
                    || vl.contains("cloud_run")
                    || vl.contains("ecs_task")
                    || vl.contains("container")
                    || vl.contains("gae_app")
            })
    }) || (active
        .iter()
        .any(|f| matches!(f.leaf_name.as_str(), "pod_name" | "podname" | "container_name" | "containername"))
        && active.iter().any(|f| {
            matches!(
                f.leaf_name.as_str(),
                "textpayload" | "message" | "log" | "stream" | "namespace_name" | "cluster_name"
            )
        })))
        && !has_k8s_audit
        && !has_gcp_audit
        && !has_alert_core
        && !has_http_core
        && !has_auth_core
        && !active.iter().any(|f| {
            f.path.to_ascii_lowercase().contains("nat_flows")
                || matches!(
                    f.leaf_name.as_str(),
                    "src_ip" | "dest_ip" | "dst_ip" | "srcip" | "dstip" | "connection"
                )
        });
    if has_k8s_container_log {
        c6002.add(22.0, "Kubernetes / container runtime application stdout/stderr log");
    }

    // GitHub / GitLab / CI-CD Webhook payloads (`github_event`, `github_delivery`, `workflow_run`,
    // or `repository` + `sender` + `action`) -> 6003 API Activity.
    let has_webhook_payload = active.iter().any(|f| {
        matches!(
            f.leaf_name.as_str(),
            "github_event" | "github_delivery" | "workflow_id" | "check_suite_id"
        ) || f.path.to_ascii_lowercase().starts_with("workflow_run.")
            || f.path.to_ascii_lowercase().starts_with("workflow_job.")
    }) || (active
        .iter()
        .any(|f| f.path.to_ascii_lowercase().starts_with("repository."))
        && active
            .iter()
            .any(|f| f.path.to_ascii_lowercase().starts_with("sender."))
        && active.iter().any(|f| f.leaf_name == "action"));
    if has_webhook_payload && !has_alert_core {
        c6003.add(22.0, "Structured SCM / CI-CD webhook activity event");
    }

    let mut all_scores = vec![
        c1001, c1005, c1006, c1007, c1008, c1009, c2002, c2004, c3001, c3002, c3003, c3006, c4001,
        c4002, c4003, c4004, c4005, c4006, c4007, c4008, c4009, c4010, c4011, c4012, c4013, c4014,
        c4015, c5001, c5003, c5021, c5023, c6002, c6003, c6005, c6006, c6007, c6008, c201001,
        c201002, c201003, c201004,
    ];

    // Generic structured fallback ONLY when no specialized class scored (>= 4.0), so feeds that
    // would otherwise drop to Base Event (0) route cleanly to API/Audit (6003), Detection (2004),
    // or Network (4001) when clear structural evidence exists.
    let top_specialized_score = all_scores
        .iter()
        .map(|c| c.score)
        .fold(0.0_f64, f64::max);
    if top_specialized_score < 4.0 && !matches!(format, DetectedFormat::UnstructuredText) {
        let has_op_field = active.iter().any(|f| {
            matches!(
                f.leaf_name.as_str(),
                "action"
                    | "operation"
                    | "event_type"
                    | "eventtype"
                    | "event_name"
                    | "eventname"
                    | "activity"
                    | "verb"
                    | "command"
                    | "event"
                    | "method"
                    | "audit_action"
                    | "deviceeventclassid"
                    | "cat"
            )
        });
        let has_actor = active.iter().any(|f| {
            matches!(
                f.leaf_name.as_str(),
                "user"
                    | "username"
                    | "user_name"
                    | "actor"
                    | "principal"
                    | "email"
                    | "user_email"
                    | "admin"
                    | "admin_name"
                    | "caller"
                    | "suser"
                    | "duser"
            )
        });
        let has_ti_risk = active.iter().any(|f| {
            matches!(
                f.leaf_name.as_str(),
                "ns_reputation_score"
                    | "ns_reputation_label"
                    | "malicious_counts"
                    | "threat_type"
                    | "insightid"
                    | "infobloxinsightid"
                    | "risk_score"
                    | "raw_score"
                    | "confidence"
                    | "es_score"
                    | "data_new_leak"
            )
        });
        let has_net_enrich = active.iter().any(|f| {
            matches!(
                f.leaf_name.as_str(),
                "ip_range"
                    | "range"
                    | "asn"
                    | "whois_id"
                    | "network"
                    | "proxy"
                    | "vpn"
                    | "tor"
                    | "hosting"
                    | "carrier"
                    | "domains"
                    | "domain"
                    | "isp"
                    | "as_domain"
                    | "route"
            )
        });
        let has_audit_mon = active.iter().any(|f| {
            matches!(
                f.leaf_name.as_str(),
                "eventid" | "metrickind" | "task_id" | "params_target" | "eventcategory"
            )
        });
        if has_op_field && has_actor {
            if let Some(c6003_slot) = all_scores.iter_mut().find(|c| c.class_uid == 6003) {
                c6003_slot.add(5.0, "generic structured audit event (operation + actor)");
            }
        } else if has_ti_risk {
            if let Some(c2004_slot) = all_scores.iter_mut().find(|c| c.class_uid == 2004) {
                c2004_slot.add(5.5, "structured threat-intel / reputation / insight finding");
            }
        } else if (ip_shape_count >= 1
            && (has_proto_shape
                || active.iter().any(|f| f.port_ratio >= 0.5 || f.outcome_ratio >= 0.5)))
            || has_net_enrich
        {
            if let Some(c4001_slot) = all_scores.iter_mut().find(|c| c.class_uid == 4001) {
                c4001_slot.add(5.0, "generic structured network / IP-enrichment event");
            }
        } else if has_audit_mon
            || (ip_shape_count >= 1
                && active
                    .iter()
                    .any(|f| matches!(f.leaf_name.as_str(), "type" | "event_type" | "eventtype")))
        {
            if let Some(c6003_slot) = all_scores.iter_mut().find(|c| c.class_uid == 6003) {
                c6003_slot.add(5.0, "structured audit / monitoring / typed-IP event");
            }
        } else if active.iter().any(|f| {
            f.leaf_name == "message"
                && f.sample_values.iter().any(|s| {
                    let sl = s.to_ascii_lowercase();
                    sl.contains("failed login")
                        || sl.contains("login failed")
                        || sl.contains("logged in")
                        || sl.contains("bad password")
                        || sl.contains("authentication fail")
                })
        }) {
            if let Some(c3002_slot) = all_scores.iter_mut().find(|c| c.class_uid == 3002) {
                c3002_slot.add(6.0, "structured JSON event carrying authentication prose message");
            }
        } else if active.len() >= 3
            && active.iter().any(|f| {
                matches!(
                    f.leaf_name.as_str(),
                    "scriptname"
                        | "script_name"
                        | "service"
                        | "service_name"
                        | "app"
                        | "app_name"
                        | "appname"
                        | "container_name"
                        | "pod_name"
                        | "function_name"
                        | "component"
                        | "logger"
                        | "worker"
                        | "textpayload"
                        | "outcome"
                        | "entrypoint"
                )
            })
        {
            if let Some(c6002_slot) = all_scores.iter_mut().find(|c| c.class_uid == 6002) {
                c6002_slot.add(
                    5.5,
                    "structured application / worker / container telemetry (avoid Base Event 0)",
                );
            }
        }
    }

    // Hot-reloadable dynamic Forge Profiles (NAN-6107): boost matched class score cleanly.
    if let Some(dyn_profile) =
        crate::profiles::global_profile_registry().match_cluster(fields, unwrapped_lines)
    {
        let target_uid = dyn_profile.spec.ocsf.class_uid;
        let boost = dyn_profile.spec.ocsf.score_boost;
        let reason = format!(
            "matched dynamic forge-profile `{}` ({})",
            dyn_profile.spec.id, dyn_profile.spec.display_name
        );
        if let Some(existing) = all_scores.iter_mut().find(|c| c.class_uid == target_uid) {
            existing.add(boost, reason);
        } else {
            let mut extra = ClassScore::new(target_uid, "Dynamic Forge Profile");
            extra.add(boost, reason);
            all_scores.push(extra);
        }
    }

    finalize_candidates(all_scores)
}

/// Compile Drain-mined `<*>` text templates into named capture groups (`slot_1`, `slot_2`, ...)
/// and profile every captured slot through [`FieldShapeProfile`] so unstructured text feeds surface
/// IP, port, timestamp, email, URL, HTTP method/status, and outcome signals instead of falling back
/// blindly to Base Event (`0`).
pub(crate) fn try_profile_drain_capture_slots(
    samples: &[String],
    templates: &[TextTemplate],
) -> Option<BTreeMap<String, FieldShapeProfile>> {
    if samples.is_empty() || templates.is_empty() {
        return None;
    }

    let mut compiled: Vec<(regex::Regex, usize)> = Vec::new();
    for tmpl in templates.iter().take(20) {
        let mut pattern = String::from("^");
        let mut slot_idx = 0usize;
        for (tok_idx, tok) in tmpl.template.split_whitespace().enumerate() {
            if tok_idx > 0 {
                pattern.push_str(r"\s+");
            }
            if tok == "<*>" {
                slot_idx += 1;
                pattern.push_str(&format!(r"(?P<slot_{slot_idx}>\S+)"));
            } else {
                pattern.push_str(&regex::escape(tok));
            }
        }
        pattern.push('$');
        if slot_idx > 0 && pattern.len() <= 1024 {
            if let Ok(re) = regex::Regex::new(&pattern) {
                compiled.push((re, slot_idx));
            }
        }
    }
    if compiled.is_empty() {
        return None;
    }

    let mut rows: Vec<JsonMap<String, JsonValue>> = Vec::new();
    for raw in samples {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        for (re, slot_count) in &compiled {
            if let Some(caps) = re.captures(line) {
                let mut map = JsonMap::new();
                for idx in 1..=*slot_count {
                    let key = format!("slot_{idx}");
                    if let Some(m) = caps.name(&key) {
                        let cleaned = m
                            .as_str()
                            .trim_matches(|c| matches!(c, '"' | '\'' | '[' | ']' | '(' | ')' | ',' | ';'))
                            .trim_end_matches(':');
                        if !cleaned.is_empty() {
                            map.insert(key, JsonValue::String(cleaned.to_string()));
                        }
                    }
                }
                if !map.is_empty() {
                    rows.push(map);
                }
                break;
            }
        }
    }
    if rows.is_empty() {
        return None;
    }
    let refs: Vec<&JsonMap<String, JsonValue>> = rows.iter().collect();
    let fields = profile_cluster_fields(&refs);
    if fields.is_empty() {
        None
    } else {
        Some(fields)
    }
}

/// Detect when native `DetectedFormat::Syslog` left the syslog message body unparsed (or missed
/// body IP entities behind non-canonical keys like `rhost=`), and fall back to the general Drain
/// prose template inducer so Stage-1 profiling and Stage-3 VRL `parse_regex` stay 100% in sync.
fn try_fallback_syslog_to_prose_induction(
    parsed_rows: &[JsonMap<String, JsonValue>],
    unwrapped_samples: &[String],
) -> Option<crate::prose_inducer::ProseInductionResult> {
    if parsed_rows.is_empty() || unwrapped_samples.is_empty() {
        return None;
    }

    // Preserve feeds already owned by dedicated Stage-2 syslog domain routers.
    let handled_by_syslog_domain = unwrapped_samples.iter().any(|s| {
        s.contains("%ASA-")
            || s.contains("%PIX-")
            || s.contains("%FWSM-")
            || (s.contains("%FTD-") && !s.contains("SrcIP:") && !s.contains("DeviceUUID:"))
            || s.contains("IKE_AUTH")
            || s.contains("IKE_SA_INIT")
            || s.contains("peer configs matching")
            || s.contains("selected proposal: IKE:")
            || ((s.contains("ACCEPT host=") || s.contains("CLOSE host=")) && s.contains("port="))
            || s.contains("esxcli ")
    }) || (unwrapped_samples.iter().any(|s| s.contains("Hostd["))
        && unwrapped_samples.iter().any(|s| s.contains("logged in as ")));
    if handled_by_syslog_domain {
        return None;
    }

    let mut rows_with_body_fields = 0usize;
    let mut rows_with_rich_kv = 0usize;
    let mut raw_ip_lines = 0usize;
    let mut rows_with_canonical_ip = 0usize;
    let mut rows_with_auth_status = 0usize;
    let mut rows_with_user = 0usize;

    for row in parsed_rows {
        let mut body_field_count = 0usize;
        let mut has_canon_ip = false;
        let mut has_auth_status = false;
        let mut has_user = false;
        if let Some(msg) = row.get("message").and_then(JsonValue::as_str) {
            if crate::prose_inducer::body_contains_ip(msg) {
                raw_ip_lines += 1;
            }
        }
        for (k, v) in row {
            let kl = k.to_ascii_lowercase();
            let is_envelope = matches!(
                kl.as_str(),
                "appname"
                    | "facility"
                    | "hostname"
                    | "message"
                    | "procid"
                    | "msgid"
                    | "severity"
                    | "timestamp"
                    | "version"
                    | "relay"
            );
            if !is_envelope {
                body_field_count += 1;
            }
            if kl == "auth_status" {
                has_auth_status = true;
            }
            if matches!(
                kl.as_str(),
                "user"
                    | "username"
                    | "user_name"
                    | "account"
                    | "acct"
                    | "suser"
                    | "duser"
                    | "usrname"
                    | "targetusername"
                    | "target_user"
                    | "actor"
                    | "principal"
                    | "login"
                    | "email"
            ) && v.as_str().is_some_and(|s| !s.trim().is_empty())
            {
                has_user = true;
            }
            let is_canon_ip_key = !is_envelope
                && (kl.starts_with("col_")
                    || kl.contains("ip")
                    || kl.contains("addr")
                    || matches!(
                        kl.as_str(),
                        "src"
                            | "dst"
                            | "client"
                            | "remote"
                            | "origin"
                            | "orig_h"
                            | "resp_h"
                            | "id.orig_h"
                            | "id.resp_h"
                            | "id_orig_h"
                            | "id_resp_h"
                            | "host_address"
                            | "target_host"
                            | "tx"
                            | "rx"
                    ));
            if is_canon_ip_key {
                if let Some(sv) = v.as_str() {
                    let s = sv.trim().strip_prefix("::ffff:").unwrap_or(sv.trim());
                    if s.parse::<IpAddr>().is_ok() || is_ip_port_or_iface(s) {
                        has_canon_ip = true;
                    }
                }
            }
        }
        if body_field_count > 0 {
            rows_with_body_fields += 1;
        }
        if body_field_count >= 6 {
            rows_with_rich_kv += 1;
        }
        if has_canon_ip {
            rows_with_canonical_ip += 1;
        }
        if has_auth_status {
            rows_with_auth_status += 1;
        }
        if has_user {
            rows_with_user += 1;
        }
    }

    let not_rich_kv = rows_with_rich_kv * 2 < parsed_rows.len();
    let native_auth_ip_active = rows_with_user >= 2
        && rows_with_canonical_ip >= 2
        && rows_with_user * 4 >= parsed_rows.len()
        && rows_with_canonical_ip * 4 >= parsed_rows.len();
    let unparsed_body = rows_with_body_fields * 2 < parsed_rows.len() && !native_auth_ip_active;
    let missed_body_ip =
        raw_ip_lines * 2 >= parsed_rows.len() && rows_with_canonical_ip == 0 && not_rich_kv;
    let missed_auth_user = rows_with_auth_status > 0 && rows_with_user == 0 && not_rich_kv;
    if !unparsed_body && !missed_body_ip && !missed_auth_user {
        return None;
    }

    let ind = crate::prose_inducer::induce_prose_templates(unwrapped_samples)?;
    if ind.coverage_ratio < 0.70
        || ind.templates.is_empty()
        || ind.total_preposition_bound_slots == 0
        || !ind.templates.iter().any(|t| t.has_high_signal_entity)
    {
        return None;
    }

    let induced_ip_rows = ind
        .extracted_rows
        .iter()
        .filter(|r| r.contains_key("src_ip") || r.contains_key("dst_ip"))
        .count();
    let induced_user_rows = ind
        .extracted_rows
        .iter()
        .filter(|r| r.contains_key("user"))
        .count();

    if missed_body_ip && !unparsed_body && induced_ip_rows * 2 < raw_ip_lines {
        return None;
    }

    if missed_auth_user && !unparsed_body && !missed_body_ip {
        // Strict monotonic improvement guard when native auth prose missed all usernames.
        if ind.coverage_ratio < 0.80
            || induced_ip_rows < rows_with_canonical_ip
            || induced_user_rows * 2 < parsed_rows.len()
        {
            return None;
        }
    }

    Some(ind)
}

fn rank_prose_induced_candidates(
    ind: &crate::prose_inducer::ProseInductionResult,
    fields: &BTreeMap<String, FieldShapeProfile>,
    unwrapped_samples: &[String],
    templates: &[TextTemplate],
) -> Vec<ClassCandidate> {
    let structured = rank_structured_candidates(
        &DetectedFormat::UnstructuredText,
        fields,
        unwrapped_samples,
        templates,
    );
    let textual = rank_unstructured_candidates(unwrapped_samples, templates);
    let mut bonus = Vec::new();

    if fields.contains_key("sender") && fields.contains_key("recipient") {
        bonus.push(ClassCandidate {
            class_uid: 4009,
            class_name: "Email Activity".to_string(),
            score: 12.0,
            rationale: "prose-induced email relay event (sender + recipient)".to_string(),
        });
    } else if ind.has_auth_cue
        && !ind.has_network_flow_cue
        && fields.contains_key("user")
        && !fields.contains_key("dst_ip")
    {
        bonus.push(ClassCandidate {
            class_uid: 3002,
            class_name: "Authentication".to_string(),
            score: 10.0,
            rationale: "prose-induced authentication event (auth cue + user + single endpoint)"
                .to_string(),
        });
    } else if fields.contains_key("src_ip")
        && (fields.contains_key("dst_ip")
            || fields.contains_key("src_mac")
            || fields.contains_key("src_intf")
            || fields.contains_key("protocol")
            || fields.contains_key("rule_name"))
    {
        bonus.push(ClassCandidate {
            class_uid: 4001,
            class_name: "Network Activity".to_string(),
            score: 6.0,
            rationale: "prose-induced network/access-control event".to_string(),
        });
    }

    let base = merge_candidate_lists(structured, textual);
    if bonus.is_empty() {
        base
    } else {
        merge_candidate_lists(base, bonus)
    }
}

fn merge_candidate_lists(
    primary: Vec<ClassCandidate>,
    secondary: Vec<ClassCandidate>,
) -> Vec<ClassCandidate> {
    let mut by_uid: BTreeMap<u32, ClassCandidate> = BTreeMap::new();
    for cand in primary.into_iter().chain(secondary.into_iter()) {
        if cand.class_uid == 0 {
            continue;
        }
        by_uid
            .entry(cand.class_uid)
            .and_modify(|existing| {
                existing.score += cand.score;
                if !existing.rationale.contains(&cand.rationale) {
                    existing.rationale = format!("{}; {}", existing.rationale, cand.rationale);
                }
            })
            .or_insert(cand);
    }
    let mut merged: Vec<ClassCandidate> = by_uid.into_values().collect();
    merged.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.class_uid.cmp(&b.class_uid))
    });
    merged.truncate(3);
    if merged.is_empty() {
        merged.push(ClassCandidate {
            class_uid: 0,
            class_name: "Base Event".to_string(),
            score: 0.1,
            rationale: "No domain-specific schema signals detected".to_string(),
        });
    }
    merged
}

fn rank_unstructured_candidates(
    samples: &[String],
    templates: &[TextTemplate],
) -> Vec<ClassCandidate> {
    let mut c4001 = ClassScore::new(4001, "Network Activity");
    let mut c4002 = ClassScore::new(4002, "HTTP Activity");
    let mut c4003 = ClassScore::new(4003, "DNS Activity");
    let mut c4009 = ClassScore::new(4009, "Email Activity");
    let mut c3002 = ClassScore::new(3002, "Authentication");
    let mut c1007 = ClassScore::new(1007, "Process Activity");
    let mut c6003 = ClassScore::new(6003, "API Activity");

    let corpus: String = templates
        .iter()
        .map(|t| t.template.as_str())
        .chain(samples.iter().take(12).map(|s| s.as_str()))
        .collect::<Vec<_>>()
        .join("\n")
        .to_ascii_lowercase();

    if corpus.contains("%asa-")
        || corpus.contains("built outbound")
        || corpus.contains("built inbound")
        || corpus.contains("teardown")
        || corpus.contains("tcp connection")
        || corpus.contains("udp connection")
        || corpus.contains("deny tcp")
        || corpus.contains("deny udp")
        || corpus.contains("iptables")
        || corpus.contains("ike_auth")
        || corpus.contains("ike_sa_init")
        || corpus.contains("peer configs matching")
    {
        c4001.add(9.0, "firewall/network/IPsec connection text patterns");
    }
    if corpus.contains("sshd")
        || corpus.contains("failed password")
        || corpus.contains("accepted publickey")
        || corpus.contains("accepted password")
        || corpus.contains("pam_unix")
        || corpus.contains("authentication failure")
        || corpus.contains("aaa user authentication")
        || corpus.contains("-1130")
        || corpus.contains("access denied for user")
        || corpus.contains("authenticator failed")
        || corpus.contains("failed authentication attempt")
        || corpus.contains("invalid admin token")
        || corpus.contains("invalid totp")
        || corpus.contains("token is invalid")
        || corpus.contains("username or password is incorrect")
        || corpus.contains("wrong password")
        || corpus.contains("miniserv.pl")
        || corpus.contains("login failure for user")
        || corpus.contains("accept host=")
    {
        c3002.add(9.5, "Authentication failure/logon text patterns");
    }
    if corpus.contains("http/1.")
        || corpus.contains("http/2")
        || (corpus.contains("client: ") && corpus.contains("request: \""))
        || (corpus.contains("[client ") && corpus.contains("[length "))
    {
        c4002.add(9.5, "HTTP access/error protocol markers in text");
    }
    if corpus.contains("nxdomain")
        || corpus.contains("noerror")
        || corpus.contains("query[")
        || corpus.contains("query (cache)")
        || corpus.contains("zone transfer")
        || corpus.contains("/axfr/in")
        || corpus.contains("/a/in")
        || corpus.contains("/any/in")
    {
        c4003.add(9.5, "DNS query/zone-transfer markers in text");
    }
    if corpus.contains("rejected rcpt <")
        || corpus.contains("sender verify fail for <")
        || corpus.contains("smtp auth")
    {
        c4009.add(8.5, "SMTP/email delivery/rejection text patterns");
    }
    if corpus.contains("execve") || corpus.contains("cmdline=") {
        c1007.add(7.0, "process execution markers in text");
    }
    if corpus.contains("executed cmd:") || corpus.contains("esxcli ") {
        c6003.add(9.0, "administrative CLI/API command execution text patterns");
    }

    finalize_candidates(vec![c4001, c4002, c4003, c4009, c3002, c1007, c6003])
}

fn finalize_candidates(mut scores: Vec<ClassScore>) -> Vec<ClassCandidate> {
    scores.retain(|c| c.score > 0.0);
    scores.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.class_uid.cmp(&b.class_uid))
    });
    let mut out: Vec<ClassCandidate> = scores
        .into_iter()
        .take(3)
        .map(ClassScore::into_candidate)
        .collect();
    if out.is_empty() {
        out.push(ClassCandidate {
            class_uid: 0,
            class_name: "Base Event".to_string(),
            score: 0.1,
            rationale: "No domain-specific schema signals detected".to_string(),
        });
    }
    out
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// NAN-6314 (f082): the merged, sparse computation gives the numbers of the definition.
    #[test]
    fn key_presence_index_agrees_with_the_mutual_information_definition() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = |below: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % below
        };
        for round in 0..60 {
            let rows = 2 + next(40) as usize;
            let keys: Vec<String> = (0..1 + next(60)).map(|k| format!("k{k:02}")).collect();
            let row_keys: Vec<BTreeSet<String>> = (0..rows)
                .map(|_| keys.iter().filter(|_| next(3) != 0).cloned().collect())
                .collect();
            let raw: Vec<Option<String>> = (0..rows)
                .map(|_| (next(5) != 0).then(|| format!("v{}", next(1 + round % 7))))
                .collect();
            let values: Vec<Option<&str>> = raw.iter().map(Option::as_deref).collect();
            let index = KeyPresenceIndex::new(&row_keys, &keys);
            let labels = partition_labels(&values);
            let mut total = 0.0;
            for key in &keys {
                let expected = binary_key_mutual_info(&row_keys, key, &values);
                let actual = index.mutual_information(index.pattern_of(key).unwrap(), &labels);
                assert!((expected - actual).abs() < 1e-9, "{key}: {expected} vs {actual}");
                total += expected;
            }
            assert!((total - index.mutual_information_total(&labels)).abs() < 1e-8);
        }
    }

    /// Batches within the request limits (500 samples, 2 MiB) that made discovery quadratic.
    fn hostile_batches() -> Vec<(&'static str, Vec<String>)> {
        let batch = |rows: usize, line: &dyn Fn(usize) -> String| -> Vec<String> {
            (0..rows).map(line).collect()
        };
        let field = |out: &mut String, key: &str, value: &str| {
            if out.len() > 1 {
                out.push(',');
            }
            out.push_str(&format!("\"{key}\":\"{value}\""));
        };
        vec![
            // Many keys in one row or the other, many shared keys that tell the rows apart.
            ("wide_pair", batch(12, &|row| {
                let mut line = String::from("{");
                for k in 0..6_000usize {
                    field(&mut line, &format!("s{k:x}"), if (k + row) % 3 == 0 { "ab" } else { "cd" });
                    if (k * 2_654_435_761) >> (row + 8) & 1 == 1 {
                        field(&mut line, &format!("v{k:x}"), "x");
                    }
                }
                line + "}"
            })),
            // Many `<parent>.event` fields, each splitting the rows in its own way.
            ("named_columns", batch(24, &|row| {
                let mut line = String::from("{");
                for k in 0..2_500usize {
                    if line.len() > 1 {
                        line.push(',');
                    }
                    let bit = (k * 2_654_435_761) >> (row % 24 + 6) & 1;
                    line.push_str(&format!("\"p{k:x}\":{{\"event\":\"{}\"}}", ["ab", "cd"][bit]));
                }
                line + "}"
            })),
            // Every candidate splits the rows in its own way and every other key is in a set of
            // rows of its own, so no work can be shared.
            ("all_different", {
                // The `index`th set of `size` rows out of 20.
                let subset = |mut index: usize, size: usize| -> u32 {
                    let choose = |n: usize, k: usize| (0..k).fold(1usize, |c, i| c * (n - i) / (i + 1));
                    let (mut set, mut left) = (0u32, size);
                    for row in 0..20usize {
                        if left == 0 {
                            break;
                        }
                        let with_row = choose(19 - row, left - 1);
                        if index < with_row {
                            set |= 1 << row;
                            left -= 1;
                        } else {
                            index -= with_row;
                        }
                    }
                    set
                };
                let candidates: Vec<u32> = (0..7_500).map(|k| subset(k * 22, 11)).collect();
                let optional: Vec<u32> = (0..15_500).map(|k| subset(k, 5)).collect();
                batch(20, &|row| {
                    let mut line = String::from("{");
                    for (k, rows) in candidates.iter().enumerate() {
                        if rows >> row & 1 == 1 {
                            let value = if (k * 2_654_435_761) >> (row + 8) & 1 == 1 { "aa" } else { "bb" };
                            field(&mut line, &format!("c{k:x}"), value);
                        }
                    }
                    for (k, rows) in optional.iter().enumerate() {
                        if rows >> row & 1 == 1 {
                            field(&mut line, &format!("v{k:x}"), "x");
                        }
                    }
                    line + "}"
                })
            }),
        ]
    }

    #[test]
    fn likely_discriminators_are_scored_first_under_the_ceiling() {
        let paths = ["a.color", "b.event_type", "c.color", "d.category"].map(String::from);
        let segments = paths.clone().map(|p| p.split('.').map(String::from).collect::<Vec<_>>());
        let mut candidates: Vec<_> = paths.iter().zip(&segments).collect();
        prioritize_candidates(&mut candidates, |path| if path == "c.color" { 9 } else { 5 });
        let order: Vec<&str> = candidates.iter().map(|(path, _)| path.as_str()).collect();
        assert_eq!(order, ["b.event_type", "d.category", "c.color", "a.color"]);
    }

    #[test]
    fn a_missing_value_never_shares_a_label_with_a_present_one() {
        let labels = |values: [Option<&str>; 3]| partition_labels(&values);
        assert_ne!(labels([Some("x"), Some("y"), None]), labels([Some("p"), Some("q"), Some("r")]));
        assert_ne!(labels([None, Some("x"), None]), labels([Some("p"), Some("q"), Some("p")]));
        assert_ne!(labels([Some("__missing__"), None, None]), labels([None, None, None]));
        assert_eq!(labels([Some("x"), None, Some("y")]), labels([Some("p"), None, Some("q")]));
    }

    /// NAN-6314 (f082): `alpha.event` is missing where `beta.event` has its third value. Read as
    /// the same split, `beta.event` would get the class count of `alpha.event`.
    #[test]
    fn a_column_with_gaps_does_not_hide_a_better_discriminator() {
        // Keys of every row, so that the class of the rows decides and not the keys they have.
        let same = (0..100).map(|k| format!(r#""k{k}":"same""#)).collect::<Vec<_>>().join(",");
        let row = |alpha: Option<&str>, beta: &str, rest: &str| {
            let alpha = alpha.map_or(String::new(), |v| format!(r#""alpha":{{"event":"{v}"}},"#));
            format!(r#"{{{alpha}"beta":{{"event":"{beta}"}},{rest},{same}}}"#)
        };
        let login = r#""user":"jdoe","src_ip":"192.0.2.7","result":"success","auth_method":"password","query":"","rcode":"""#;
        let dns = r#""user":"","src_ip":"192.0.2.7","result":"","auth_method":"","query":"www.example.com","rcode":"NOERROR""#;
        let with_gap: Vec<String> = (0..9)
            .map(|i| match i % 3 {
                0 => row(Some("x"), "p", login),
                1 => row(Some("y"), "q", login),
                _ => row(None, "r", dns),
            })
            .collect();
        let without_alpha: Vec<String> = (0..9)
            .map(|i| match i % 3 {
                0 => row(None, "p", login),
                1 => row(None, "q", login),
                _ => row(None, "r", dns),
            })
            .collect();
        let path = |samples: &[String]| profile_samples(samples).discriminator_path;
        assert_eq!(path(&without_alpha), Some(vec!["beta".to_string(), "event".to_string()]));
        assert_eq!(path(&with_gap), path(&without_alpha));
    }

    thread_local! {
        /// The (key pattern, row) pairs read by [`KeyPresenceIndex::mutual_information_total`].
        pub(super) static MI_CELLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// NAN-6314 (f082). Before the fix each batch ran for minutes. The time depends on the machine,
    /// so the scoring work is counted too.
    #[test]
    fn wide_batches_are_profiled_in_bounded_time() {
        for (name, samples) in hostile_batches() {
            let bytes: usize = samples.iter().map(String::len).sum();
            assert!(bytes <= 2 * 1024 * 1024, "{name} is within the request limit: {bytes}");
            let started = std::time::Instant::now();
            MI_CELLS.set(0);
            let profile = profile_samples(&samples);
            let took = started.elapsed();
            let cells = MI_CELLS.get();
            eprintln!("{name}: {bytes} bytes in {took:?}, {cells} cells");
            assert!(cells <= 100_000_000, "{name} read {cells} cells");
            if name == "all_different" {
                assert!(cells > 90_000_000, "this batch reaches the ceiling, not only {cells} cells");
            }
            assert!(!profile.sub_clusters.is_empty());
            assert!(took < std::time::Duration::from_secs(60), "{name} took {took:?}");
        }
    }

    fn load_real_feeds() -> BTreeMap<String, Vec<String>> {
        let raw = include_str!("../tests/fixtures/real_feeds.json");
        serde_json::from_str(raw).expect("valid real_feeds.json fixture")
    }

    fn top_class(cluster: &SubClusterProfile) -> u32 {
        cluster
            .candidate_classes
            .first()
            .map(|c| c.class_uid)
            .unwrap_or(0)
    }

    #[test]
    fn profile_conduit_proxy_real_feed() {
        let feeds = load_real_feeds();
        let profile = profile_samples(&feeds["conduit_proxy"]);

        assert_eq!(profile.envelope, EnvelopeKind::None);
        assert_eq!(profile.format, DetectedFormat::Json);
        assert_eq!(profile.total_samples, 5);
        assert!(profile.discriminator_path.is_none());
        assert_eq!(profile.sub_clusters.len(), 1);

        let cluster = &profile.sub_clusters[0];
        assert!(cluster.discriminator_value.is_none());
        assert_eq!(top_class(cluster), 4002);

        let host = &cluster.fields["host"];
        assert!(host.domain_ratio >= 0.99);
        assert!(
            host.public_etld1_count >= 2,
            "expected >= 2 public eTLD+1 domains on host, got {}",
            host.public_etld1_count
        );

        let upstream = &cluster.fields["upstream_addr"];
        assert!(
            upstream.ip_port_ratio >= 0.9,
            "expected ip_port_ratio >= 0.9, got {}",
            upstream.ip_port_ratio
        );

        assert!(cluster.fields["client_ip"].ip_ratio >= 0.99);
        assert!(cluster.fields["method"].http_method_ratio >= 0.99);
        assert!(cluster.fields["status_code"].http_status_ratio >= 0.99);
        assert!(cluster.fields["full_url"].url_ratio >= 0.99);
        assert!(cluster.fields["path"].url_path_ratio >= 0.99);
        assert!(cluster.fields["timestamp"].rfc3339_ratio >= 0.99);
        assert!(cluster.fields["action"].outcome_ratio >= 0.99);
        assert!(cluster.fields["threat_signals"].is_array);
        assert!((cluster.fields["username"].null_rate - 1.0).abs() < 1e-9);
    }

    #[test]
    fn profile_sysmon_single_eid_feeds_rank_exact_classes() {
        let feeds = load_real_feeds();

        // Sysmon EID 1: Process Create -> 1007 (MUST NOT be poisoned into 3002 by LogonId/LogonGuid!)
        let eid1 = profile_samples(&feeds["sysmon_eid1_proc_create"]);
        assert_eq!(eid1.format, DetectedFormat::Json);
        assert_eq!(eid1.sub_clusters.len(), 1);
        assert!(eid1.discriminator_path.is_none());
        let c1 = &eid1.sub_clusters[0];
        assert_eq!(top_class(c1), 1007);
        assert!(
            !c1.candidate_classes.iter().any(|c| c.class_uid == 3002),
            "LogonId/LogonGuid must not trigger 3002: {:?}",
            c1.candidate_classes
        );
        assert!(c1.fields["event_data.UtcTime"].utc_space_ts_ratio >= 0.99);
        assert!(c1.fields["event_data.Hashes"].kv_hash_ratio >= 0.99);
        assert!(c1.fields["event_data.User"].domain_user_ratio >= 0.99);
        assert!(c1.fields["event_data.Image"].win_path_ratio >= 0.99);
        assert_eq!(c1.fields["computer"].public_etld1_count, 0);

        // Sysmon EID 3: Network Connect -> 4001
        let eid3 = profile_samples(&feeds["sysmon_eid3_network"]);
        assert_eq!(eid3.sub_clusters.len(), 1);
        let c3 = &eid3.sub_clusters[0];
        assert_eq!(top_class(c3), 4001);
        assert!(c3.fields["event_data.SourceIp"].ip_ratio >= 0.99);
        assert!(c3.fields["event_data.DestinationIp"].ip_ratio >= 0.99);
        assert!(c3.fields["event_data.DestinationPort"].port_ratio >= 0.99);
        assert!(c3.fields["event_data.Protocol"].proto_ratio >= 0.99);
        assert!((c3.fields["event_data.DestinationHostname"].null_rate - 1.0).abs() < 1e-9);

        // Sysmon EID 22: DNS Query -> 4003 (NOT 1007!)
        let eid22 = profile_samples(&feeds["sysmon_eid22_dns"]);
        assert_eq!(eid22.sub_clusters.len(), 1);
        let c22 = &eid22.sub_clusters[0];
        assert_eq!(top_class(c22), 4003);
        assert!(c22.fields["event_data.QueryName"].domain_ratio >= 0.99);
        assert!(c22.fields["event_data.QueryName"].public_etld1_count >= 3);
    }

    #[test]
    fn profile_sysmon_mixed_real_and_five_eid_synthetic_splits_by_event_id() {
        let feeds = load_real_feeds();

        // 1. Real fixture `sysmon_mixed` (EID 1, 5, 10)
        let mixed_real = profile_samples(&feeds["sysmon_mixed"]);
        assert_eq!(mixed_real.discriminator_path, Some(vec!["event_id".to_string()]));
        assert!(mixed_real.discriminator_mutual_info > 0.15);
        assert_eq!(mixed_real.sub_clusters.len(), 3);
        for cluster in &mixed_real.sub_clusters {
            assert_eq!(
                top_class(cluster),
                1007,
                "cluster {:?} should rank 1007",
                cluster.discriminator_value
            );
        }

        // 2. Full 5-EID combined Sysmon (EID 1 + 3 + 7 + 10 + 22)
        let eid7_samples = vec![
            r#"{"channel":"Microsoft-Windows-Sysmon/Operational","computer":"WS-ENG-001.corp.local","event_data":{"Company":"Microsoft Corporation","Description":"NTDLL","FileVersion":"10.0.19041.1","Hashes":"SHA256=1CD644B750884906B707419C8F40598C04F1402E4E93CBF4A33F3254846DC870","Image":"C:\\Windows\\System32\\cmd.exe","ImageLoaded":"C:\\Windows\\System32\\amsi.dll","OriginalFileName":"amsi.dll","ProcessGuid":"{11111111-1111-1111-1111-111111111111}","ProcessId":"4210","RuleName":"ImageLoad","Signature":"Microsoft Windows","SignatureStatus":"Valid","Signed":"true","User":"CORP.LOCAL\\alice","UtcTime":"2026-11-26 23:35:42.375"},"event_id":7,"host":"WS-ENG-001.corp.local","provider_name":"Microsoft-Windows-Sysmon","record_id":70001,"task":7,"task_name":"Image loaded","timestamp":"2026-11-26T23:35:42.375Z","user_name":"NT AUTHORITY\\SYSTEM"}"#.to_string(),
            r#"{"channel":"Microsoft-Windows-Sysmon/Operational","computer":"WS-ENG-002.corp.local","event_data":{"Company":"Microsoft Corporation","Description":"KernelBase","FileVersion":"10.0.19041.2","Hashes":"SHA256=BDA9854320005138F08F8968D2C07FDDBB3546E8622C9D349AC847B36CCE9AB6","Image":"C:\\Windows\\System32\\powershell.exe","ImageLoaded":"C:\\Windows\\System32\\clr.dll","OriginalFileName":"clr.dll","ProcessGuid":"{22222222-2222-2222-2222-222222222222}","ProcessId":"5210","RuleName":"ImageLoad","Signature":"Microsoft Windows","SignatureStatus":"Valid","Signed":"true","User":"CORP.LOCAL\\bob","UtcTime":"2026-11-26 23:35:43.375"},"event_id":7,"host":"WS-ENG-002.corp.local","provider_name":"Microsoft-Windows-Sysmon","record_id":70002,"task":7,"task_name":"Image loaded","timestamp":"2026-11-26T23:35:43.375Z","user_name":"NT AUTHORITY\\SYSTEM"}"#.to_string(),
        ];

        let mut combined = Vec::new();
        combined.extend(feeds["sysmon_eid1_proc_create"].iter().take(2).cloned());
        combined.extend(feeds["sysmon_eid3_network"].iter().take(2).cloned());
        combined.extend(eid7_samples);
        combined.extend(feeds["sysmon_mixed"].iter().take(2).cloned()); // EID 10
        combined.extend(feeds["sysmon_eid22_dns"].iter().take(2).cloned());

        let profile = profile_samples(&combined);
        assert_eq!(profile.discriminator_path, Some(vec!["event_id".to_string()]));
        assert!(
            profile.discriminator_mutual_info > 0.15,
            "expected MI > 0.15, got {}",
            profile.discriminator_mutual_info
        );
        assert_eq!(profile.sub_clusters.len(), 5);

        let by_eid: HashMap<&str, u32> = profile
            .sub_clusters
            .iter()
            .map(|c| (c.discriminator_value.as_deref().unwrap(), top_class(c)))
            .collect();
        assert_eq!(by_eid.get("1"), Some(&1007));
        assert_eq!(by_eid.get("3"), Some(&4001));
        assert_eq!(by_eid.get("7"), Some(&1005));
        assert_eq!(by_eid.get("10"), Some(&1007));
        assert_eq!(by_eid.get("22"), Some(&4003));
    }

    #[test]
    fn profile_windows_event_4624_and_cloudtrail() {
        let feeds = load_real_feeds();

        // Single-EID 4624 (first 4 samples) must NOT split and must rank 3002
        let single_4624: Vec<String> = feeds["windows_event_4624"].iter().take(4).cloned().collect();
        let p_single = profile_samples(&single_4624);
        assert_eq!(p_single.envelope, EnvelopeKind::None);
        assert_eq!(p_single.format, DetectedFormat::Json);
        assert!(p_single.discriminator_path.is_none());
        assert_eq!(p_single.sub_clusters.len(), 1);
        assert_eq!(top_class(&p_single.sub_clusters[0]), 3002);

        // Full fixture (contains 4624 + 4625): every sub-cluster ranks 3002
        let p_full = profile_samples(&feeds["windows_event_4624"]);
        assert!(!p_full.sub_clusters.is_empty());
        for c in &p_full.sub_clusters {
            assert_eq!(top_class(c), 3002);
        }

        // AWS CloudTrail: single cluster, top class 6003
        let ct = profile_samples(&feeds["aws_cloudtrail"]);
        assert_eq!(ct.envelope, EnvelopeKind::None);
        assert_eq!(ct.format, DetectedFormat::Json);
        assert!(ct.discriminator_path.is_none());
        assert_eq!(ct.sub_clusters.len(), 1);
        assert_eq!(top_class(&ct.sub_clusters[0]), 6003);
    }

    #[test]
    fn profile_apache_access_native_vrl_probe() {
        let feeds = load_real_feeds();
        let profile = profile_samples(&feeds["apache_access"]);

        assert_eq!(profile.envelope, EnvelopeKind::None);
        assert_eq!(profile.format, DetectedFormat::ApacheCombined);
        assert!(profile.discriminator_path.is_none());
        assert_eq!(profile.sub_clusters.len(), 1);

        let c = &profile.sub_clusters[0];
        assert_eq!(top_class(c), 4002);

        // Exact VRL 0.38 `parse_apache_log(msg, "combined")` output fields
        for required_key in ["host", "method", "path", "status", "size", "timestamp", "agent", "referrer"] {
            assert!(
                c.fields.contains_key(required_key),
                "missing VRL parse_apache_log field `{required_key}`; present: {:?}",
                c.fields.keys().collect::<Vec<_>>()
            );
        }
        assert!(c.fields["host"].ip_ratio >= 0.99);
        assert!(c.fields["method"].http_method_ratio >= 0.99);
        assert!(c.fields["path"].url_path_ratio >= 0.99);
        assert!(c.fields["status"].http_status_ratio >= 0.99);
        assert!(c.fields["timestamp"].rfc3339_ratio >= 0.99);
    }

    #[test]
    fn profile_envelopes_eventbridge_splunk_azure_single_msg_and_syslog_prefix() {
        let feeds = load_real_feeds();

        // 1. AWS EventBridge wrapping CloudTrail
        let eb_samples: Vec<String> = feeds["aws_cloudtrail"]
            .iter()
            .map(|inner| {
                let detail: JsonValue = serde_json::from_str(inner).unwrap();
                serde_json::json!({
                    "version": "0",
                    "id": "eb-1234",
                    "detail-type": "AWS API Call via CloudTrail",
                    "source": "aws.s3",
                    "account": "345678901234",
                    "time": "2026-11-26T23:35:42Z",
                    "region": "us-east-2",
                    "resources": [],
                    "detail": detail,
                })
                .to_string()
            })
            .collect();
        let eb = profile_samples(&eb_samples);
        assert_eq!(eb.envelope, EnvelopeKind::AwsEventBridge);
        assert_eq!(eb.format, DetectedFormat::Json);
        assert_eq!(top_class(&eb.sub_clusters[0]), 6003);

        // 2. SingleMessageJson wrapping Apache Combined
        let sm_samples: Vec<String> = feeds["apache_access"]
            .iter()
            .map(|line| serde_json::json!({ "message": line }).to_string())
            .collect();
        let sm = profile_samples(&sm_samples);
        assert_eq!(sm.envelope, EnvelopeKind::SingleMessageJson);
        assert_eq!(sm.format, DetectedFormat::ApacheCombined);
        assert_eq!(top_class(&sm.sub_clusters[0]), 4002);

        // 3. AzureEventHub wrapping Conduit Proxy
        let az_samples: Vec<String> = feeds["conduit_proxy"]
            .iter()
            .map(|inner| {
                let rec: JsonValue = serde_json::from_str(inner).unwrap();
                serde_json::json!({ "records": [rec] }).to_string()
            })
            .collect();
        let az = profile_samples(&az_samples);
        assert_eq!(az.envelope, EnvelopeKind::AzureEventHub);
        assert_eq!(az.format, DetectedFormat::Json);
        assert_eq!(top_class(&az.sub_clusters[0]), 4002);

        // 4. SplunkHec wrapping Sysmon EID 1
        let hec_samples: Vec<String> = feeds["sysmon_eid1_proc_create"]
            .iter()
            .map(|inner| {
                let ev: JsonValue = serde_json::from_str(inner).unwrap();
                serde_json::json!({
                    "time": 1764200142.375,
                    "host": "ws-eng-102",
                    "sourcetype": "xmlwineventlog:sysmon",
                    "index": "windows",
                    "event": ev,
                })
                .to_string()
            })
            .collect();
        let hec = profile_samples(&hec_samples);
        assert_eq!(hec.envelope, EnvelopeKind::SplunkHec);
        assert_eq!(hec.format, DetectedFormat::Json);
        assert_eq!(top_class(&hec.sub_clusters[0]), 1007);

        // 5. SyslogPrefix wrapping JSON
        let sys_json: Vec<String> = feeds["conduit_proxy"]
            .iter()
            .map(|inner| format!("<134>Nov 26 23:35:42 proxy01 conduit[412]: {inner}"))
            .collect();
        let sj = profile_samples(&sys_json);
        assert_eq!(sj.envelope, EnvelopeKind::SyslogPrefix);
        assert_eq!(sj.format, DetectedFormat::Json);
        assert_eq!(top_class(&sj.sub_clusters[0]), 4002);

        // 6. SyslogPrefix wrapping CEF
        let sys_cef = vec![
            "<134>Nov 26 23:35:42 fw01 CEF:0|Palo Alto|PAN-OS|10.2|TRAFFIC|end|3|src=10.1.2.3 dst=198.51.100.10 spt=54321 dpt=443 proto=tcp".to_string(),
            "<134>Nov 26 23:35:43 fw01 CEF:0|Palo Alto|PAN-OS|10.2|TRAFFIC|end|3|src=10.1.2.4 dst=198.51.100.11 spt=54322 dpt=80 proto=tcp".to_string(),
        ];
        let sc = profile_samples(&sys_cef);
        assert_eq!(sc.envelope, EnvelopeKind::SyslogPrefix);
        assert_eq!(sc.format, DetectedFormat::Cef);
        assert_eq!(top_class(&sc.sub_clusters[0]), 4001);

        // 7. SyslogPrefix wrapping Apache Combined and KV
        let sys_apache: Vec<String> = feeds["apache_access"]
            .iter()
            .map(|line| format!("<134>Nov 26 23:35:42 web01 httpd: {line}"))
            .collect();
        let sa = profile_samples(&sys_apache);
        assert_eq!(sa.envelope, EnvelopeKind::SyslogPrefix);
        assert_eq!(sa.format, DetectedFormat::ApacheCombined);
        assert_eq!(top_class(&sa.sub_clusters[0]), 4002);

        let sys_kv = vec![
            "<134>Nov 26 23:35:42 fw01 kernel: src_ip=10.1.2.3 dst_ip=8.8.8.8 dst_port=53 proto=udp action=allow".to_string(),
            "<134>Nov 26 23:35:43 fw01 kernel: src_ip=10.1.2.4 dst_ip=1.1.1.1 dst_port=443 proto=tcp action=deny".to_string(),
        ];
        let skv = profile_samples(&sys_kv);
        assert_eq!(skv.envelope, EnvelopeKind::SyslogPrefix);
        assert_eq!(skv.format, DetectedFormat::KeyValue);
        assert_eq!(top_class(&skv.sub_clusters[0]), 4001);

        // 8. Nested 2-level recursive unwrap: SingleMessageJson wrapping AwsEventBridge
        let nested_eb: Vec<String> = eb_samples
            .iter()
            .map(|eb_line| serde_json::json!({ "message": eb_line }).to_string())
            .collect();
        let neb = profile_samples(&nested_eb);
        assert_eq!(neb.envelope, EnvelopeKind::SingleMessageJson);
        assert_eq!(neb.format, DetectedFormat::Json);
        assert_eq!(top_class(&neb.sub_clusters[0]), 6003);
    }

    #[test]
    fn profile_one_sample_per_eid_sysmon_and_eid11_file_create() {
        let feeds = load_real_feeds();
        let eid7 = r#"{"channel":"Microsoft-Windows-Sysmon/Operational","computer":"WS-ENG-001.corp.local","event_data":{"Hashes":"SHA256=1CD644B750884906B707419C8F40598C04F1402E4E93CBF4A33F3254846DC870","Image":"C:\\Windows\\System32\\cmd.exe","ImageLoaded":"C:\\Windows\\System32\\amsi.dll","OriginalFileName":"amsi.dll","ProcessGuid":"{11111111-1111-1111-1111-111111111111}","ProcessId":"4210","SignatureStatus":"Valid","Signed":"true","User":"CORP.LOCAL\\alice","UtcTime":"2026-11-26 23:35:42.375"},"event_id":7,"host":"WS-ENG-001.corp.local","record_id":70001,"task":7,"task_name":"Image loaded","timestamp":"2026-11-26T23:35:42.375Z"}"#.to_string();
        let eid11 = r#"{"channel":"Microsoft-Windows-Sysmon/Operational","computer":"WS-ENG-001.corp.local","event_data":{"CreationUtcTime":"2026-11-26 23:35:42.300","Image":"C:\\Windows\\System32\\powershell.exe","ProcessGuid":"{33333333-3333-3333-3333-333333333333}","ProcessId":"4800","RuleName":"FileCreate","TargetFilename":"C:\\Users\\Public\\payload.exe","User":"CORP.LOCAL\\alice","UtcTime":"2026-11-26 23:35:42.375"},"event_id":11,"host":"WS-ENG-001.corp.local","record_id":70003,"task":11,"task_name":"File created","timestamp":"2026-11-26T23:35:42.375Z"}"#.to_string();

        // Single-sample EID 11 ranks 1001 File System Activity
        let p11 = profile_samples(std::slice::from_ref(&eid11));
        assert_eq!(top_class(&p11.sub_clusters[0]), 1001);

        // 1 sample each of EID 1, 3, 7, 10, 11, 22 -> still splits cleanly by event_id!
        let one_each = vec![
            feeds["sysmon_eid1_proc_create"][0].clone(),
            feeds["sysmon_eid3_network"][0].clone(),
            eid7,
            feeds["sysmon_mixed"][0].clone(), // EID 10
            eid11,
            feeds["sysmon_eid22_dns"][0].clone(),
        ];
        let p = profile_samples(&one_each);
        assert_eq!(p.discriminator_path, Some(vec!["event_id".to_string()]));
        assert_eq!(p.sub_clusters.len(), 6);

        let by_eid: HashMap<&str, u32> = p
            .sub_clusters
            .iter()
            .map(|c| (c.discriminator_value.as_deref().unwrap(), top_class(c)))
            .collect();
        assert_eq!(by_eid.get("1"), Some(&1007));
        assert_eq!(by_eid.get("3"), Some(&4001));
        assert_eq!(by_eid.get("7"), Some(&1005));
        assert_eq!(by_eid.get("10"), Some(&1007));
        assert_eq!(by_eid.get("11"), Some(&1001));
        assert_eq!(by_eid.get("22"), Some(&4003));
    }

    #[test]
    fn kv_probe_never_misfires_on_apache_or_unstructured_text() {
        let feeds = load_real_feeds();
        for line in &feeds["apache_access"] {
            assert!(
                probe_valid_kv(line).is_none(),
                "KV probe misfired on Apache CLF: {line}"
            );
        }
        assert!(probe_valid_kv(
            r#"10.1.2.3 - - [26/Nov/2026:23:35:42 +0000] "GET /search?a=1&b=2&c=3 HTTP/1.1" 200 512 "-" "curl/8.5""#
        )
        .is_none());
        assert!(probe_valid_kv(
            "%ASA-6-302013: Built outbound TCP connection 412345 for outside:198.51.100.10/443 to inside:10.1.2.3/54321"
        )
        .is_none());
    }

    #[test]
    fn profile_other_native_formats_nginx_syslog_leef_kv_xml_csv() {
        // Nginx Combined (with trailing compression ratio)
        let nginx = vec![
            r#"172.17.0.1 - alice [01/Apr/2021:12:02:31 +0000] "POST /api/login HTTP/1.1" 200 153 "https://app.example.com" "Mozilla/5.0" "2.75""#.to_string(),
            r#"172.17.0.2 - bob [01/Apr/2021:12:02:32 +0000] "GET /dashboard HTTP/1.1" 200 412 "https://app.example.com" "curl/8.5.0" "1.50""#.to_string(),
        ];
        let pn = profile_samples(&nginx);
        assert_eq!(pn.format, DetectedFormat::NginxCombined);
        assert_eq!(top_class(&pn.sub_clusters[0]), 4002);
        assert!(pn.sub_clusters[0].fields.contains_key("client"));
        assert!(pn.sub_clusters[0].fields.contains_key("referer"));

        // Apache Common
        let apache_common = vec![
            r#"127.0.0.1 - frank [10/Oct/2026:13:55:36 +0000] "GET /index.html HTTP/1.1" 200 2326"#.to_string(),
            r#"127.0.0.2 - alice [10/Oct/2026:13:55:37 +0000] "POST /submit HTTP/1.1" 201 512"#.to_string(),
        ];
        assert_eq!(profile_samples(&apache_common).format, DetectedFormat::ApacheCommon);

        // Apache Error
        let apache_err = vec![
            "[01/Mar/2026:12:00:19 +0000] [core:error] [pid 4803:tid 3814] [client 147.159.108.175:24259] File does not exist: /var/www/favicon.ico".to_string(),
            "[01/Mar/2026:12:00:20 +0000] [core:warn] [pid 4803:tid 3815] [client 147.159.108.176:24260] Timeout waiting for output".to_string(),
        ];
        assert_eq!(profile_samples(&apache_err).format, DetectedFormat::ApacheError);

        // Structured RFC5424 Syslog (without inner JSON/CEF/LEEF)
        let syslog = vec![
            r#"<13>1 2026-11-26T20:45:38.119Z host01 sshd 2426 ID931 [meta@32473 user="alice"] Accepted publickey for alice"#.to_string(),
            r#"<13>1 2026-11-26T20:45:39.200Z host01 sshd 2427 ID932 [meta@32473 user="bob"] Failed password for bob"#.to_string(),
        ];
        let ps = profile_samples(&syslog);
        assert_eq!(ps.envelope, EnvelopeKind::None);
        assert_eq!(ps.format, DetectedFormat::Syslog);
        assert!(ps.sub_clusters[0].fields.contains_key("hostname"));
        assert!(ps.sub_clusters[0].fields.contains_key("appname"));

        // LEEF
        let leef = vec![
            "LEEF:2.0|IBM|QRadar|7.5|100|src=10.0.0.1\tdst=8.8.8.8\tdstPort=53\tproto=udp".to_string(),
            "LEEF:2.0|IBM|QRadar|7.5|100|src=10.0.0.2\tdst=1.1.1.1\tdstPort=443\tproto=tcp".to_string(),
        ];
        let pl = profile_samples(&leef);
        assert_eq!(pl.format, DetectedFormat::Leef);
        assert_eq!(top_class(&pl.sub_clusters[0]), 4001);

        // KeyValue
        let kv = vec![
            r#"src_ip=10.1.2.3 dst_ip=198.51.100.5 src_port=51234 dst_port=443 proto=tcp action=allow"#.to_string(),
            r#"src_ip=10.1.2.4 dst_ip=198.51.100.6 src_port=51235 dst_port=80 proto=tcp action=deny"#.to_string(),
        ];
        let pkv = profile_samples(&kv);
        assert_eq!(pkv.format, DetectedFormat::KeyValue);
        assert_eq!(top_class(&pkv.sub_clusters[0]), 4001);

        // XML
        let xml = vec![
            "<Event><SourceIp>10.1.2.3</SourceIp><DestinationIp>8.8.8.8</DestinationIp><DestinationPort>53</DestinationPort><Protocol>udp</Protocol></Event>".to_string(),
            "<Event><SourceIp>10.1.2.4</SourceIp><DestinationIp>1.1.1.1</DestinationIp><DestinationPort>443</DestinationPort><Protocol>tcp</Protocol></Event>".to_string(),
        ];
        let px = profile_samples(&xml);
        assert_eq!(px.format, DetectedFormat::Xml);
        assert_eq!(top_class(&px.sub_clusters[0]), 4001);

        // Headered CSV
        let csv = vec![
            "timestamp,src_ip,dst_ip,dst_port,proto,action".to_string(),
            "2026-11-26T23:35:42Z,10.1.2.3,198.51.100.10,443,tcp,allow".to_string(),
            "2026-11-26T23:35:43Z,10.1.2.4,198.51.100.11,80,tcp,deny".to_string(),
        ];
        let pcsv = profile_samples(&csv);
        assert_eq!(
            pcsv.format,
            DetectedFormat::Csv {
                headers: vec![
                    "timestamp".into(),
                    "src_ip".into(),
                    "dst_ip".into(),
                    "dst_port".into(),
                    "proto".into(),
                    "action".into(),
                ]
            }
        );
        assert_eq!(top_class(&pcsv.sub_clusters[0]), 4001);
    }

    #[test]
    fn profile_cisco_asa_unstructured_text_mines_drain_templates() {
        let asa_logs = vec![
            "%ASA-6-302013: Built outbound TCP connection 412345 for outside:198.51.100.10/443 (198.51.100.10/443) to inside:10.1.2.3/54321 (10.1.2.3/54321)".to_string(),
            "%ASA-6-302013: Built outbound TCP connection 412346 for outside:198.51.100.20/80 (198.51.100.20/80) to inside:10.1.2.4/54322 (10.1.2.4/54322)".to_string(),
            "%ASA-6-302013: Built outbound TCP connection 412347 for outside:203.0.113.5/443 (203.0.113.5/443) to inside:10.1.2.5/54323 (10.1.2.5/54323)".to_string(),
            "%ASA-6-302014: Teardown TCP connection 412345 for outside:198.51.100.10/443 to inside:10.1.2.3/54321 duration 0:00:30 bytes 1540 TCP FINs".to_string(),
            "%ASA-6-302014: Teardown TCP connection 412346 for outside:198.51.100.20/80 to inside:10.1.2.4/54322 duration 0:01:12 bytes 8920 TCP FINs".to_string(),
        ];

        let profile = profile_samples(&asa_logs);
        assert_eq!(profile.envelope, EnvelopeKind::None);
        assert_eq!(profile.format, DetectedFormat::UnstructuredText);
        assert_eq!(profile.sub_clusters.len(), 1);

        let cluster = &profile.sub_clusters[0];
        assert_eq!(top_class(cluster), 4001);
        assert_eq!(
            cluster.templates.len(),
            2,
            "expected 2 distinct ASA templates, got: {:?}",
            cluster.templates
        );
        assert_eq!(cluster.templates[0].sample_count, 3);
        assert!(cluster.templates[0].template.starts_with("%ASA-6-302013: Built outbound TCP connection <*>"));
        assert_eq!(cluster.templates[0].example_lines.len(), 3);
        assert_eq!(cluster.templates[1].sample_count, 2);
        assert!(cluster.templates[1].template.starts_with("%ASA-6-302014: Teardown TCP connection <*>"));
    }

    #[test]
    fn value_shapes_ipv6_port_hashes_epochs_dns_and_etld1() {
        let samples = vec![
            serde_json::json!({
                "peer": "[2001:db8::1]:443",
                "sha": "1cd644b750884906b707419c8f40598c04f1402e4e93cbf4a33f3254846dc870",
                "email": "alice@corp.example.co.uk",
                "ts_ms": 1764200142375_i64,
                "ts_sec": 1764200142_i64,
                "qtype": "AAAA",
                "rcode": "NXDOMAIN",
                "ext_host": "api.service.co.uk",
                "int_host": "dc01.corp.local",
                "unix_path": "/usr/bin/curl"
            })
            .to_string(),
            serde_json::json!({
                "peer": "[2001:db8::2]:8443",
                "sha": "bda9854320005138f08f8968d2c07fddbb3546e8622c9d349ac847b36cce9ab6",
                "email": "bob@sub.github.io",
                "ts_ms": 1764200143375_i64,
                "ts_sec": 1764200143_i64,
                "qtype": "TXT",
                "rcode": "NOERROR",
                "ext_host": "docs.google.com",
                "int_host": "app02.prod.internal",
                "unix_path": "/etc/passwd"
            })
            .to_string(),
        ];

        let profile = profile_samples(&samples);
        let f = &profile.sub_clusters[0].fields;
        assert!((f["peer"].ip_port_ratio - 1.0).abs() < 1e-9);
        assert!((f["sha"].sha256_ratio - 1.0).abs() < 1e-9);
        assert!((f["email"].email_ratio - 1.0).abs() < 1e-9);
        assert!((f["ts_ms"].epoch_ms_ratio - 1.0).abs() < 1e-9);
        assert!((f["ts_sec"].epoch_sec_ratio - 1.0).abs() < 1e-9);
        assert!((f["qtype"].dns_qtype_ratio - 1.0).abs() < 1e-9);
        assert!((f["rcode"].dns_rcode_ratio - 1.0).abs() < 1e-9);
        assert_eq!(f["ext_host"].public_etld1_count, 2);
        assert_eq!(f["int_host"].public_etld1_count, 0);
        assert!((f["unix_path"].file_path_ratio - 1.0).abs() < 1e-9);
        assert_eq!(f["unix_path"].win_path_ratio, 0.0);
        assert_eq!(extract_public_etld1("api.service.co.uk").as_deref(), Some("service.co.uk"));
        assert_eq!(extract_public_etld1("dc01.corp.local"), None);
        assert_eq!(extract_public_etld1("MpCmdRun.exe"), None);

        // Empty batch returns clean default profile
        let empty = profile_samples(&[]);
        assert_eq!(empty.total_samples, 0);
        assert!(empty.sub_clusters.is_empty());
    }

    #[test]
    fn profile_v2_unseen_vendor_feeds_discriminator_hints_and_shapes() {
        // 1. Okta: chooses `eventType` over prose `displayMessage`, flattens `target.0.displayName`
        let okta = vec![
            r#"{"uuid":"u1","published":"2024-10-30T10:00:00.123Z","version":"0","eventType":"user.authentication.sso","displayMessage":"User single sign on to app Salesforce Production Portal","outcome":{"result":"SUCCESS"},"actor":{"alternateId":"alice@corp.com","displayName":"Alice"},"client":{"ipAddress":"198.51.100.10","geographicalContext":{"city":"Boston"}},"target":[{"id":"0oa1","type":"AppInstance","displayName":"Salesforce"}]}"#.to_string(),
            r#"{"uuid":"u2","published":"2024-10-30T10:01:00.456Z","version":"0","eventType":"user.authentication.sso","displayMessage":"User single sign on to app Workday HR Management System","outcome":{"result":"FAILURE"},"actor":{"alternateId":"bob@corp.com","displayName":"Bob"},"client":{"ipAddress":"198.51.100.11","geographicalContext":{"city":"Austin"}},"target":[{"id":"0oa2","type":"AppInstance","displayName":"Workday"}]}"#.to_string(),
            r#"{"uuid":"u3","published":"2024-10-30T10:02:00.789Z","version":"0","eventType":"system.api_token.create","displayMessage":"Create API token for automation service account deployment","outcome":{"result":"SUCCESS"},"actor":{"alternateId":"admin@corp.com","displayName":"Admin"},"client":{"ipAddress":"198.51.100.12","geographicalContext":{"city":"Seattle"}},"target":[{"id":"tok1","type":"Token","displayName":"CI Token"}]}"#.to_string(),
            r#"{"uuid":"u4","published":"2024-10-30T10:03:00.999Z","version":"0","eventType":"system.api_token.create","displayMessage":"Create API token for security audit read only integration","outcome":{"result":"SUCCESS"},"actor":{"alternateId":"sec@corp.com","displayName":"Sec"},"client":{"ipAddress":"198.51.100.13","geographicalContext":{"city":"Denver"}},"target":[{"id":"tok2","type":"Token","displayName":"Audit Token"}]}"#.to_string(),
        ];
        let p_okta = profile_samples(&okta);
        assert_eq!(p_okta.discriminator_path, Some(vec!["eventType".to_string()]));
        assert!(p_okta
            .sub_clusters
            .iter()
            .any(|c| c.fields.contains_key("target.0.displayName")));

        // 2. CrowdStrike Falcon: chooses `event_simpleName`, detects fractional-second epoch_sec
        let cs = vec![
            r#"{"event_simpleName":"ProcessRollup2","ContextTimeStamp":"1730281800.456","ComputerName":"WIN-WKSTN-01","UserName":"alice","ImageFileName":"\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe","CommandLine":"cmd.exe /c whoami","RawProcessId":"4120","ParentBaseFileName":"explorer.exe","SHA256HashData":"1cd644b750884906b707419c8f40598c04f1402e4e93cbf4a33f3254846dc870","aid":"a1"}"#.to_string(),
            r#"{"event_simpleName":"NetworkConnectIP4","ContextTimeStamp":"1730281801.789","ComputerName":"WIN-WKSTN-01","LocalAddressIP4":"10.1.2.3","LocalPort":"51234","RemoteAddressIP4":"198.51.100.42","RemotePort":"443","Protocol":"6","aid":"a1"}"#.to_string(),
            r#"{"event_simpleName":"DnsRequest","ContextTimeStamp":"1730281802.123","ComputerName":"WIN-WKSTN-01","DomainName":"api.github.com","RequestType":"1","IP4Records":"140.82.121.6","aid":"a1"}"#.to_string(),
        ];
        let p_cs = profile_samples(&cs);
        assert_eq!(
            p_cs.discriminator_path,
            Some(vec!["event_simpleName".to_string()])
        );
        let proc_cluster = p_cs
            .sub_clusters
            .iter()
            .find(|c| c.discriminator_value.as_deref() == Some("ProcessRollup2"))
            .expect("ProcessRollup2 cluster");
        assert!(
            proc_cluster.fields["ContextTimeStamp"].epoch_sec_ratio >= 0.99,
            "fractional epoch string must be detected as epoch_sec"
        );

        // 3. GitHub Audit: chooses `action` (dotted API/auth actions) while firewall `action=allow/deny` is ignored
        let gh = vec![
            r#"{"@timestamp":1730281800123,"action":"repo.create","actor":"alice","actor_ip":"198.51.100.5","org":"acme","repo":"acme/app"}"#.to_string(),
            r#"{"@timestamp":1730281801123,"action":"user.login","actor":"bob","actor_ip":"198.51.100.6","org":"acme"}"#.to_string(),
            r#"{"@timestamp":1730281802123,"action":"org.add_member","actor":"alice","actor_ip":"198.51.100.5","org":"acme","user":"charlie"}"#.to_string(),
        ];
        let p_gh = profile_samples(&gh);
        assert_eq!(p_gh.discriminator_path, Some(vec!["action".to_string()]));

        // 4. FortiGate bare `<189>` KV: preserves `date` + `time`, sets `date_only_ratio`/`time_only_ratio` + `split_date_time` hint
        let fgt = vec![
            r#"<189>date=2024-10-30 time=09:54:00 devname="FGT60F" devid="FGT60F0001" logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.1.2.3 srcport=54321 dstip=198.51.100.42 dstport=443 proto=6 action="accept" policyid=12 sentbyte=1420 rcvdbyte=8920 reason="none""#.to_string(),
            r#"<189>date=2024-10-30 time=09:54:05 devname="FGT60F" devid="FGT60F0001" logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.1.2.4 srcport=54322 dstip=198.51.100.43 dstport=80 proto=6 action="deny" policyid=14 sentbyte=64 rcvdbyte=0 reason="none""#.to_string(),
        ];
        let p_fgt = profile_samples(&fgt);
        assert_eq!(p_fgt.envelope, EnvelopeKind::SyslogPrefix);
        assert_eq!(p_fgt.format, DetectedFormat::KeyValue);
        let fgt_c = &p_fgt.sub_clusters[0];
        assert!(fgt_c.fields.contains_key("date"), "bare <189> must preserve date field");
        assert!((fgt_c.fields["date"].date_only_ratio - 1.0).abs() < 1e-9);
        assert!((fgt_c.fields["time"].time_only_ratio - 1.0).abs() < 1e-9);
        assert!(
            fgt_c.profile_hints.iter().any(|h| h.contains("split_date_time")),
            "expected split_date_time hint, got: {:?}",
            fgt_c.profile_hints
        );
        assert_eq!(top_class(fgt_c), 4001);

        // 5. Cisco ASA Syslog: extracts `%ASA-*` message IDs into `profile_hints` and scores both 4001 & 3002
        let asa = vec![
            "<166>Oct 30 09:54:00 fw-asa-01 %ASA-6-113005: AAA user authentication Rejected : reason = AAA failure : server = 10.0.0.10 : user = bob : user IP = 203.0.113.55".to_string(),
            "<166>Oct 30 09:54:01 fw-asa-01 %ASA-6-302013: Built outbound TCP connection 412345 for outside:198.51.100.10/443 (198.51.100.10/443) to inside:10.1.2.3/54321 (10.1.2.3/54321)".to_string(),
            "<164>Oct 30 09:54:02 fw-asa-01 %ASA-4-106023: Deny tcp src outside:203.0.113.99/55555 dst inside:10.1.2.3/22 by access-group \"outside_in\"".to_string(),
        ];
        let p_asa = profile_samples(&asa);
        assert_eq!(p_asa.format, DetectedFormat::Syslog);
        let asa_c = &p_asa.sub_clusters[0];
        let hints_joined = asa_c.profile_hints.join(" ");
        for id in ["%ASA-6-113005", "%ASA-6-302013", "%ASA-4-106023"] {
            assert!(
                hints_joined.contains(id),
                "expected {id} in profile_hints: {:?}",
                asa_c.profile_hints
            );
        }
        assert!(
            asa_c.candidate_classes.iter().any(|c| c.class_uid == 4001),
            "expected 4001 candidate for ASA: {:?}",
            asa_c.candidate_classes
        );
        assert!(
            asa_c.candidate_classes.iter().any(|c| c.class_uid == 3002),
            "expected 3002 candidate for ASA AAA: {:?}",
            asa_c.candidate_classes
        );
    }

    #[test]
    fn profiler_samples_32_kv_array_elements_and_detects_kv_array_hints() {
        let samples = vec![
            r#"<Event><System><EventID>4688</EventID><TimeCreated SystemTime="2026-05-01T12:00:00Z"/></System><EventData><Data Name="D0">0</Data><Data Name="D1">1</Data><Data Name="D2">2</Data><Data Name="D3">3</Data><Data Name="D4">4</Data><Data Name="D5">5</Data><Data Name="D6">6</Data><Data Name="D7">7</Data><Data Name="D8">8</Data><Data Name="D9">9</Data><Data Name="D10">10</Data><Data Name="D11">11</Data><Data Name="TargetUserName">alice</Data><Data Name="D13">13</Data><Data Name="D14">14</Data><Data Name="IpAddress">198.51.100.21</Data><Data Name="D16">16</Data><Data Name="CommandLine">cmd.exe /c whoami</Data></EventData></Event>"#.to_string(),
            r#"<Event><System><EventID>4688</EventID><TimeCreated SystemTime="2026-05-01T12:00:05Z"/></System><EventData><Data Name="D0">0</Data><Data Name="D1">1</Data><Data Name="D2">2</Data><Data Name="D3">3</Data><Data Name="D4">4</Data><Data Name="D5">5</Data><Data Name="D6">6</Data><Data Name="D7">7</Data><Data Name="D8">8</Data><Data Name="D9">9</Data><Data Name="D10">10</Data><Data Name="D11">11</Data><Data Name="TargetUserName">bob</Data><Data Name="D13">13</Data><Data Name="D14">14</Data><Data Name="IpAddress">198.51.100.22</Data><Data Name="D16">16</Data><Data Name="CommandLine">powershell.exe -enc AAAA</Data></EventData></Event>"#.to_string(),
        ];
        let profile = profile_samples(&samples);
        assert_eq!(profile.format, DetectedFormat::Xml);
        let c = &profile.sub_clusters[0];
        let keys: Vec<&String> = c.fields.keys().collect();
        for expected in ["TargetUserName", "IpAddress", "CommandLine"] {
            assert!(
                keys.iter().any(|k| k.contains(expected)),
                "KV element {expected} beyond index 2 must be visible to profiler; keys={keys:?}"
            );
        }
        assert!(
            c.profile_hints
                .iter()
                .any(|h| h.contains("kv_array_lookup")),
            "profiler must emit kv_array_lookup hint for Windows EventData Data[]; hints={:?}",
            c.profile_hints
        );
    }

    #[test]
    fn profiler_supports_headerless_positional_csv_and_1024_discriminators() {
        assert_eq!(DISCRIMINATOR_MAX_DISTINCT, 1024);

        // 1. Headerless PAN-OS positional CSV with YYYY/MM/DD HH:MM:SS timestamp
        let panos = vec![
            "1,2026/05/01 12:00:00,001801001,TRAFFIC,end,2560,2026/05/01 12:00:00,10.1.2.3,198.51.100.42,0.0.0.0,0.0.0.0,allow-web,alice,,ssl,vsys1,trust,untrust,ethernet1/1,ethernet1/2,log-fwd,2026/05/01 12:00:00,12345,1,54321,443,0,0,0x400000,tcp,allow,2048,512,1536,10".to_string(),
            "1,2026/05/01 12:00:01,001801001,TRAFFIC,end,2560,2026/05/01 12:00:01,10.1.2.4,198.51.100.43,0.0.0.0,0.0.0.0,deny-ssh,bob,,ssh,vsys1,trust,untrust,ethernet1/1,ethernet1/2,log-fwd,2026/05/01 12:00:01,12346,1,54322,22,0,0,0x400000,tcp,deny,128,64,64,2".to_string(),
        ];
        let p_csv = profile_samples(&panos);
        assert!(
            matches!(p_csv.format, DetectedFormat::Csv { .. }),
            "expected DetectedFormat::Csv, got {:?}",
            p_csv.format
        );
        let csv_c = &p_csv.sub_clusters[0];
        assert!(csv_c.fields.contains_key("col_1"), "expected positional col_1");
        assert!(csv_c.fields.contains_key("col_7"), "expected positional col_7");
        assert!(
            csv_c.fields["col_1"].utc_space_ts_ratio >= 0.99,
            "PAN-OS YYYY/MM/DD HH:MM:SS must be recognized as timestamp"
        );
        assert!(
            csv_c.fields["col_7"].ip_ratio >= 0.99,
            "PAN-OS src_ip col_7 must be recognized as ip"
        );

        // 2. 400 distinct discriminator values (> old 256 cap, <= new 1024 cap)
        let mut multi_samples = Vec::new();
        for i in 0..400usize {
            let payload = if i % 2 == 0 {
                format!(
                    r#"{{"event_type":"TYPE_{i:03}","ts":"2026-05-01T12:00:00Z","src_ip":"10.0.0.1","http_method":"GET","url":"https://a.example/{i}"}}"#
                )
            } else {
                format!(
                    r#"{{"event_type":"TYPE_{i:03}","ts":"2026-05-01T12:00:00Z","user":"alice_{i}","auth_result":"success","process_name":"sshd"}}"#
                )
            };
            multi_samples.push(payload);
        }
        let p_multi = profile_samples(&multi_samples);
        assert_eq!(
            p_multi.discriminator_path,
            Some(vec!["event_type".to_string()]),
            "400 distinct event types must remain discoverable under DISCRIMINATOR_MAX_DISTINCT=1024"
        );
        assert_eq!(p_multi.sub_clusters.len(), 400);
    }

    #[test]
    fn bp4_bp6_bp7_bp9_dirty_json_xml_ns_epoch_ns_and_unique_id_rejection() {
        // 1. BP-4: Dirty JSON stream with 60% valid JSON + 40% garbage still detects Json
        let dirty = vec![
            r#"{"ts":"2026-11-27T12:00:00Z","method":"GET","path":"/a","status":200,"src_ip":"10.0.0.1"}"#.to_string(),
            "<<<CORRUPT TRUNCATED LINE>>>".to_string(),
            r#"{"ts":"2026-11-27T12:00:01Z","method":"POST","path":"/b","status":201,"src_ip":"10.0.0.2"}"#.to_string(),
            "not json at all".to_string(),
            r#"{"ts":"2026-11-27T12:00:02Z","method":"DELETE","path":"/c","status":204,"src_ip":"10.0.0.3"}"#.to_string(),
        ];
        assert_eq!(profile_samples(&dirty).format, DetectedFormat::Json);

        // 2. BP-6: normalize_field_leaf_name strips `@` and XML namespace prefix (`fw:Action` -> `action`)
        assert_eq!(normalize_field_leaf_name("@ip"), "ip");
        assert_eq!(normalize_field_leaf_name("fw:Action"), "action");
        assert_eq!(normalize_field_leaf_name("soapenv:Body"), "body");

        // 3. BP-7: 19-digit nanosecond epoch detection (`epoch_ns_ratio`) + Algorithm/Value KV array
        let cf_samples = vec![
            r#"{"EdgeStartTimestamp":1764249001123456789,"ClientRequestMethod":"GET","ClientRequestURI":"/v1","EdgeResponseStatus":200,"FileHashes":[{"Algorithm":"SHA256","Value":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}"#.to_string(),
            r#"{"EdgeStartTimestamp":1764249002123456789,"ClientRequestMethod":"POST","ClientRequestURI":"/v2","EdgeResponseStatus":201,"FileHashes":[{"Algorithm":"SHA256","Value":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]}"#.to_string(),
        ];
        let p_cf = profile_samples(&cf_samples);
        let c_cf = &p_cf.sub_clusters[0];
        assert!(
            c_cf.fields["EdgeStartTimestamp"].epoch_ns_ratio >= 0.99,
            "19-digit epoch must set epoch_ns_ratio >= 0.99"
        );
        assert!(
            c_cf.fields.keys().any(|k| k.contains("[Algorithm=SHA256].Value")),
            "Algorithm/Value KV array must expose virtual lookup leaf; keys={:?}",
            c_cf.fields.keys().collect::<Vec<_>>()
        );

        // 4. BP-9: Unique sequential record IDs (`ct-01..ct-06`) rejected as discriminator
        let ct_like: Vec<String> = (1..=6)
            .map(|i| {
                if i % 2 == 0 {
                    format!(r#"{{"eventID":"ct-0{i}","eventName":"ConsoleLogin","user":"alice","ts":"2026-11-27T12:00:0{i}Z","responseElements":{{"ConsoleLogin":"Success"}}}}"#)
                } else {
                    format!(r#"{{"eventID":"ct-0{i}","eventName":"PutObject","bucket":"b{i}","ts":"2026-11-27T12:00:0{i}Z","requestParameters":{{"key":"k{i}"}}}}"#)
                }
            })
            .collect();
        let p_ct = profile_samples(&ct_like);
        assert_ne!(
            p_ct.discriminator_path,
            Some(vec!["eventID".to_string()]),
            "sequential unique record IDs must never be chosen as discriminator"
        );
    }

    #[test]
    fn w12_quoted_kv_and_apache_error_bracketed_kv_detection() {
        // 1. Auditd-style quoted `KEY="val"` KV with short 2-pair lines & embedded spaces in parens
        let auditd_like = vec![
            r#"ARCH=x86_64 SYSCALL=execve AUID="ubuntu" UID="ubuntu" GID="ubuntu" EUID="ubuntu""#.to_string(),
            r#"OUID="root" OGID="root""#.to_string(),
            r#"type=PATH msg=audit(1723034043.944:39397): item=0 name="/etc/profile.d" inode=75 ouid=0 ogid=0 nametype=NORMAL"#.to_string(),
            r#"type=PATH msg=audit(03/12/2026 12:50:53.064:362729) : item=1 name=/usr/local/bin/app inode=1035372 ouid=root ogid=root nametype=DELETE"#.to_string(),
            r#"type=SYSCALL msg=audit(1723214214.268:131846): arch=c000003e syscall=59 success=yes exit=0 ppid=75428 pid=75479 comm="whoami" exe="/usr/bin/whoami" key="recon""#.to_string(),
            r#"type=PROCTITLE msg=audit(03/12/2026 13:47:00.893:69676) : proctitle=node --no-warnings=DEP0040 /home/ubuntu/app --yolo"#.to_string(),
            r#"ARCH=x86_64 SYSCALL=openat AUID="alice" UID="alice" GID="alice""#.to_string(),
        ];
        let p_kv = profile_samples(&auditd_like);
        assert_eq!(
            p_kv.format,
            DetectedFormat::KeyValue,
            "quoted KEY=\"val\" KV batch with short 2-pair lines must classify as KeyValue"
        );
        let all_kv_keys: BTreeSet<&str> = p_kv
            .sub_clusters
            .iter()
            .flat_map(|c| c.fields.keys().map(String::as_str))
            .collect();
        assert!(all_kv_keys.contains("OUID") && all_kv_keys.contains("SYSCALL") && all_kv_keys.contains("exe"));

        // Multiline Java prose with embedded k=v must still remain UnstructuredText!
        let java_prose = vec![
            "2026-11-27 13:40:01.123 INFO  [http-nio-8080-exec-1] c.e.s.AuthFilter - Authenticated user=alice ip=198.51.100.14 method=GET uri=/api/v1/orders status=200".to_string(),
            "2026-11-27 13:40:10.789 ERROR [http-nio-8080-exec-7] c.e.s.BearerAuthFilter - Failed token kid=k-99 from ip=203.0.113.88\njava.lang.Exception: boom\n\tat Foo.bar(Foo.java:1)".to_string(),
        ];
        assert_eq!(profile_samples(&java_prose).format, DetectedFormat::UnstructuredText);

        // 2. Apache 2.4 error logs with empty module `[:error]`, IPv6 `[client ::1:37752]`,
        //    and bracketed `[key "val"]` attributes (e.g. ModSecurity WAF)
        let modsec_like = vec![
            r#"[Thu Sep 30 13:27:06.010524 2021] [:error] [pid 2560:tid 140496349419264] [client ::1:37752] [client ::1] ModSecurity: Access denied with code 403 (phase 2). [file "/etc/rules/949.conf"] [line "93"] [id "949110"] [msg "Inbound Anomaly Score Exceeded"] [severity "CRITICAL"] [hostname "localhost"] [uri "/"] [unique_id "abc123"]"#.to_string(),
            r#"[Thu Sep 30 13:27:06.009964 2021] [:error] [pid 2560:tid 140496349419264] [client ::1:37752] [client ::1] ModSecurity: Warning. [file "/etc/rules/930.conf"] [line "47"] [id "930100"] [msg "Path Traversal Attack"] [severity "CRITICAL"] [hostname "localhost"] [uri "/etc/passwd"] [unique_id "abc124"]"#.to_string(),
        ];
        let p_err = profile_samples(&modsec_like);
        assert_eq!(
            p_err.format,
            DetectedFormat::ApacheError,
            "Apache 2.4 error log with [:error] and bracketed [key \"val\"] must classify as ApacheError"
        );
        let c_err = &p_err.sub_clusters[0];
        assert!(c_err.fields["timestamp"].utc_space_ts_ratio >= 0.99);
        assert!(c_err.fields["client"].ip_ratio >= 0.99);
        assert_eq!(c_err.fields["client"].sample_values[0], "::1");
        assert_eq!(c_err.fields["port"].sample_values[0], "37752");
        assert!(c_err.fields.contains_key("id"));
        assert!(c_err.fields.contains_key("msg"));
        assert!(c_err.fields.contains_key("uri"));
        assert!(c_err.fields.contains_key("file"));

        // 3. ctime / Osquery UTC timestamp detected as utc_space_ts
        let ctime_json = vec![
            r#"{"calendarTime":"Tue Sep 11 16:14:21 2018 UTC","hostIdentifier":"test.lan","name":"osq"}"#.to_string(),
            r#"{"calendarTime":"Wed Sep 12 08:05:09 2018 UTC","hostIdentifier":"test.lan","name":"osq"}"#.to_string(),
        ];
        let p_ctime = profile_samples(&ctime_json);
        assert!(
            p_ctime.sub_clusters[0].fields["calendarTime"].utc_space_ts_ratio >= 0.99,
            "ctime UTC timestamp must set utc_space_ts_ratio >= 0.99"
        );

        // 4. RFC 5424 structured-data-only syslog must stay Syslog (never misclassified as KeyValue)
        let rfc5424_sd_only = vec![
            r#"<14>1 2026-11-27T09:46:12.123Z edge-01 FLOW - SESSION_CREATE [vendor@2636 source-address="10.10.1.55" source-port="51422" destination-address="198.51.100.34" destination-port="443" protocol-id="6" username="alice"]"#.to_string(),
            r#"<14>1 2026-11-27T09:47:12.456Z edge-01 FLOW - SESSION_CLOSE [vendor@2636 source-address="10.10.1.55" source-port="51422" destination-address="198.51.100.34" destination-port="443" protocol-id="6" username="alice"]"#.to_string(),
        ];
        let p_5424 = profile_samples(&rfc5424_sd_only);
        assert_eq!(p_5424.envelope, EnvelopeKind::None);
        assert_eq!(p_5424.format, DetectedFormat::Syslog);
    }

    #[test]
    fn f03_mi_discriminator_rejects_hex32_tenant_ids_and_prefers_zeek_path() {
        // 1. CrowdStrike FDR with 32-char hex `cid`/`aid` constant per tenant subset + `fdr_event_type`
        let crowdstrike = vec![
            r#"{"cid":"a1b2c3d4e5f60718293a4b5c6d7e8f90","aid":"11111111222222223333333344444444","fdr_event_type":"ProcessRollup2","ImageFileName":"cmd.exe","CommandLine":"cmd /c whoami","timestamp":"1700000001000"}"#.to_string(),
            r#"{"cid":"a1b2c3d4e5f60718293a4b5c6d7e8f90","aid":"11111111222222223333333344444444","fdr_event_type":"ProcessRollup2","ImageFileName":"ps.exe","CommandLine":"ps -ef","timestamp":"1700000002000"}"#.to_string(),
            r#"{"cid":"00ffeeddccbbaa998877665544332211","aid":"55555555666666667777777788888888","fdr_event_type":"DnsRequest","DomainName":"example.com","RequestType":"A","timestamp":"1700000003000"}"#.to_string(),
            r#"{"cid":"00ffeeddccbbaa998877665544332211","aid":"55555555666666667777777788888888","fdr_event_type":"DnsRequest","DomainName":"api.example.com","RequestType":"AAAA","timestamp":"1700000004000"}"#.to_string(),
            r#"{"cid":"a1b2c3d4e5f60718293a4b5c6d7e8f90","aid":"11111111222222223333333344444444","fdr_event_type":"NetworkConnectIP4","LocalAddressIP4":"10.0.0.5","RemoteAddressIP4":"93.184.216.34","RemotePort":"443","timestamp":"1700000005000"}"#.to_string(),
        ];
        let p_cs = profile_samples(&crowdstrike);
        assert_ne!(p_cs.discriminator_path, Some(vec!["cid".to_string()]));
        assert_ne!(p_cs.discriminator_path, Some(vec!["aid".to_string()]));
        assert_eq!(
            p_cs.discriminator_path,
            Some(vec!["fdr_event_type".to_string()]),
            "CrowdStrike must split on fdr_event_type, got {:?}",
            p_cs.discriminator_path
        );

        // 2. Zeek with `_path` (high cardinality 7/8) and `_system_name` -> MUST pick `_path`
        let zeek = vec![
            r#"{"_path":"conn","_system_name":"sensor-a","ts":1700000001.0,"id.orig_h":"10.0.0.1","id.resp_h":"1.1.1.1","proto":"tcp","orig_bytes":100}"#.to_string(),
            r#"{"_path":"dns","_system_name":"sensor-a","ts":1700000002.0,"id.orig_h":"10.0.0.1","query":"example.com","qtype_name":"A","rcode_name":"NOERROR"}"#.to_string(),
            r#"{"_path":"http","_system_name":"sensor-a","ts":1700000003.0,"id.orig_h":"10.0.0.1","method":"GET","host":"example.com","uri":"/","status_code":200}"#.to_string(),
            r#"{"_path":"ssh","_system_name":"sensor-b","ts":1700000004.0,"id.orig_h":"10.0.0.2","client":"SSH-2.0-OpenSSH_9.0","hassh":"abc123","auth_attempts":1}"#.to_string(),
            r#"{"_path":"ssl","_system_name":"sensor-b","ts":1700000005.0,"id.orig_h":"10.0.0.2","server_name":"tls.example.com","cipher":"TLS_AES_128_GCM_SHA256","version":"TLSv13"}"#.to_string(),
            r#"{"_path":"dhcp","_system_name":"sensor-b","ts":1700000006.0,"client_addr":"10.0.0.50","assigned_addr":"10.0.0.50","lease_time":3600}"#.to_string(),
            r#"{"_path":"smb_mapping","_system_name":"sensor-b","ts":1700000007.0,"id.orig_h":"10.0.0.3","share_name":"IPC$","smb_version":"3.1.1","tree_type":"IPC"}"#.to_string(),
            r#"{"_path":"conn","_system_name":"sensor-a","ts":1700000008.0,"id.orig_h":"10.0.0.4","id.resp_h":"8.8.8.8","proto":"udp","orig_bytes":64}"#.to_string(),
        ];
        let p_zeek = profile_samples(&zeek);
        assert_eq!(
            p_zeek.discriminator_path,
            Some(vec!["_path".to_string()]),
            "Zeek must split on _path instead of _system_name, got {:?}",
            p_zeek.discriminator_path
        );

        // 3. Disallowed names & 32-char hex constant across 2 subsets
        let bad_names = vec![
            r#"{"TTL":"64","user_id":"u-1","custom_hex":"abcdef0123456789abcdef0123456789","event_kind":"dns","qname":"a.com","qtype":"A"}"#.to_string(),
            r#"{"TTL":"64","user_id":"u-1","custom_hex":"abcdef0123456789abcdef0123456789","event_kind":"dns","qname":"b.com","qtype":"AAAA"}"#.to_string(),
            r#"{"TTL":"128","user_id":"u-2","custom_hex":"1234567890abcdef1234567890abcdef","event_kind":"http","http_method":"GET","url":"/ok","status_code":200}"#.to_string(),
            r#"{"TTL":"128","user_id":"u-2","custom_hex":"1234567890abcdef1234567890abcdef","event_kind":"http","http_method":"POST","url":"/go","status_code":201}"#.to_string(),
        ];
        let p_bad = profile_samples(&bad_names);
        assert_eq!(p_bad.discriminator_path, Some(vec!["event_kind".to_string()]));
    }

    #[test]
    fn f04_and_f11_expanded_class_scoring_and_json_or_kv_detection() {
        // 1. JsonOrKv dual-format detection (Grafana mixed JSON + Logfmt)
        let mixed_grafana = vec![
            r#"{"t":"2026-11-27T12:00:00Z","logger":"context","level":"info","msg":"Request Completed","method":"GET","path":"/api/dashboards","status":200,"remote_addr":"198.51.100.10"}"#.to_string(),
            r#"{"t":"2026-11-27T12:00:01Z","logger":"context","level":"error","msg":"Invalid username or password","remote_addr":"198.51.100.11","uname":"admin"}"#.to_string(),
            r#"t=2026-11-27T12:00:02Z lvl=info msg="Request Completed" logger=context method=POST path=/login status=401 remote_addr=198.51.100.12"#.to_string(),
            r#"t=2026-11-27T12:00:03Z lvl=eror msg="Invalid username or password" logger=context user=admin remote_addr=198.51.100.13"#.to_string(),
        ];
        let p_dual = profile_samples(&mixed_grafana);
        assert_eq!(
            p_dual.format,
            DetectedFormat::JsonOrKv,
            "mixed JSON + Logfmt feed must detect as JsonOrKv"
        );
        assert_eq!(p_dual.sub_clusters[0].sample_count, 4);

        // 2. Expanded OCSF class scoring coverage across 4004-4015, 201001-201004, 1006/1008/1009, 6005-6008
        let cases: &[(&str, u32)] = &[
            (
                r#"{"ts":"2026-11-27T12:00:00Z","client_addr":"10.0.0.10","assigned_addr":"10.0.0.10","lease_time":3600,"dhcp_type":"ACK"}"#,
                4004,
            ),
            (
                r#"{"ts":"2026-11-27T12:00:00Z","src_ip":"10.0.0.1","rdp_cookie":"mstshash=admin","keyboard_layout":"en-US","desktop_width":1920}"#,
                4005,
            ),
            (
                r#"{"ts":"2026-11-27T12:00:00Z","src_ip":"10.0.0.1","smb_version":"3.1.1","share_name":"ADMIN$","smb_command":"TREE_CONNECT"}"#,
                4006,
            ),
            (
                r#"{"ts":"2026-11-27T12:00:00Z","src_ip":"10.0.0.1","client_version":"SSH-2.0-OpenSSH_9.0","hassh":"ec7378c1a92f5a8dde428b7ddf08a282","kex_alg":"curve25519-sha256"}"#,
                4007,
            ),
            (
                r#"{"ts":"2026-11-27T12:00:00Z","src_ip":"10.0.0.1","ftp_command":"RETR","ftp_arg":"backup.tar.gz","reply_code":226}"#,
                4008,
            ),
            (
                r#"{"ts":"2026-11-27T12:00:00Z","mail_from":"a@example.com","rcpt_to":"b@corp.com","helo":"mail.example.com","spf_result":"pass"}"#,
                4009,
            ),
            (
                r#"{"ts":"2026-11-27T12:00:00Z","src_ip":"10.0.0.1","tunnel_interface":"wg0","vpn_gateway":"203.0.113.5","wireguard_peer":"pk-1"}"#,
                4014,
            ),
            (
                r#"{"ts":"2026-11-27T12:00:00Z","qname":"corp.local","qtype":"AXFR","soa_serial":2026112701}"#,
                4015,
            ),
            (
                r#"{"ts":"2026-11-27T12:00:00Z","registry_key":"HKLM\\Software\\Run","hive":"HKLM"}"#,
                201001,
            ),
            (
                r#"{"ts":"2026-11-27T12:00:00Z","registry_path":"HKLM\\Software\\Run","registry_value_name":"Updater","registry_value_data":"evil.exe"}"#,
                201002,
            ),
            (
                r#"{"ts":"2026-11-27T12:00:00Z","service_name":"EvilSvc","service_file_name":"C:\\Windows\\Temp\\svc.exe","service_start_type":"auto"}"#,
                201004,
            ),
            (
                r#"{"ts":"2026-11-27T12:00:00Z","scheduled_task":"NightlySync","cron_expr":"0 2 * * *","job_command":"/usr/local/bin/sync.sh"}"#,
                1006,
            ),
            (
                r#"{"ts":"2026-11-27T12:00:00Z","event_log_name":"Security","log_cleared":"true","eventlog_service":"EventLog"}"#,
                1008,
            ),
            (
                r#"{"ts":"2026-11-27T12:00:00Z","script_name":"deploy.ps1","script_language":"powershell","script_content":"Invoke-WebRequest ..."}"#,
                1009,
            ),
            (
                r#"{"ts":"2026-11-27T12:00:00Z","database_name":"billing","sql_query":"SELECT * FROM invoices","table_name":"invoices","rows_affected":42}"#,
                6005,
            ),
            (
                r#"{"ts":"2026-11-27T12:00:00Z","site_url":"https://acme.sharepoint.com/sites/eng","drive_id":"drv-1","sharing_link":"https://acme.sharepoint.com/s/1"}"#,
                6006,
            ),
            (
                r#"{"ts":"2026-11-27T12:00:00Z","exception_type":"NullPointerException","stack_trace":"at com.acme.Main.run(Main.java:42)","error_code":"ERR_NPE"}"#,
                6008,
            ),
        ];

        for &(sample, expected_uid) in cases {
            let p = profile_samples(&[sample.to_string(), sample.to_string()]);
            let top = p.sub_clusters[0]
                .candidate_classes
                .first()
                .map(|c| c.class_uid);
            assert_eq!(
                top,
                Some(expected_uid),
                "expected top candidate {expected_uid} for {sample}, got {:?}",
                p.sub_clusters[0].candidate_classes
            );
        }
    }

    #[test]
    fn w14_discriminator_blocklist_canonical_boost_prefixed_kv_and_headerless_syslog() {
        // 1. Disallowed discriminator names block timestamps, ports, URIs, scores, and resource/tenant IDs
        for blocked in [
            "time", "ts", "t", "timestamp", "date",
            "dstport", "dest_port", "src_port", "sport", "dport",
            "uri", "url", "request_uri", "http_uri",
            "spamscore", "risk_score", "severity", "level", "priority",
            "vpc_id", "bucket", "bucket_name", "account_id", "account_name",
            "org_id", "cluster_name", "_system_name", "system_name",
            "user_id", "userid", "actor", "cid", "aid", "rcode",
        ] {
            assert!(
                is_disallowed_discriminator_name(blocked),
                "expected {blocked:?} to be blocked as discriminator"
            );
        }
        for canonical in [
            "event_type", "eventtype", "_path", "operationname",
            "eventname", "eventid", "event_simplename", "category", "action_type",
        ] {
            assert!(
                !is_disallowed_discriminator_name(canonical),
                "canonical discriminator {canonical:?} must NOT be blocked"
            );
            assert!(
                discriminator_name_bonus(canonical) >= 0.13,
                "canonical discriminator {canonical:?} must have strong positive MI prior"
            );
        }

        // End-to-end Zeek JSON: `_system_name` blocked, `_path` chosen!
        let zeek_samples = vec![
            r#"{"_path":"dns","_system_name":"tap-1","ts":1700000001.1,"id.orig_h":"10.0.0.1","query":"a.example.com","rcode":0}"#.to_string(),
            r#"{"_path":"dns","_system_name":"tap-2","ts":1700000002.1,"id.orig_h":"10.0.0.2","query":"b.example.com","rcode":3}"#.to_string(),
            r#"{"_path":"conn","_system_name":"tap-1","ts":1700000003.1,"id.orig_h":"10.0.0.1","id.resp_h":"198.51.100.1","orig_bytes":500,"conn_state":"SF"}"#.to_string(),
            r#"{"_path":"conn","_system_name":"tap-2","ts":1700000004.1,"id.orig_h":"10.0.0.2","id.resp_h":"198.51.100.2","orig_bytes":700,"conn_state":"S0"}"#.to_string(),
        ];
        let p_zeek = profile_samples(&zeek_samples);
        assert_eq!(p_zeek.discriminator_path, Some(vec!["_path".to_string()]));

        // 2. Prefixed KV (auditd + Proxmox iptables) & KV with `protocol="HTTP/1.1"` (nginx_plus_kv)
        let nginx_kv = vec![
            r#"site="localhost" server="10.0.1.31" dest_port="80" src_ip="203.0.113.42" protocol="HTTP/1.1" status="200" http_method="GET" uri_path="/""#.to_string(),
            r#"site="localhost" server="10.0.1.31" dest_port="80" src_ip="203.0.113.43" protocol="HTTP/1.1" status="404" http_method="POST" uri_path="/login""#.to_string(),
        ];
        assert_eq!(profile_samples(&nginx_kv).format, DetectedFormat::KeyValue);

        let auditd_kv = vec![
            r#"type=SYSCALL msg=audit(1723214214.268:131846): arch=c000003e syscall=59 success=yes exit=0 ppid=75428 pid=75429 comm="sh" exe="/usr/bin/dash""#.to_string(),
            r#"type=PATH msg=audit(03/12/2026 12:50:53.064:362729) : item=1 name="/etc/passwd" inode=75 mode=0100644 ouid=0 ogid=0"#.to_string(),
        ];
        let p_aud = profile_samples(&auditd_kv);
        assert_eq!(p_aud.format, DetectedFormat::KeyValue);
        assert!(p_aud.sub_clusters.iter().any(|c| c.fields.contains_key("timestamp")));

        let proxmox_kv = vec![
            "0 5 GROUP-security1-IN 20/Jun/2022:15:52:26 +0200 IN=fwbr101i0 OUT=fwbr101i0 MAC=a2:1b:bb:df:61:a5:6e:68:28:cc:2a:0c:08:00 SRC=10.3.95.34 DST=10.3.95.200 PROTO=TCP SPT=51606 DPT=22".to_string(),
            "0 0 PVEFW-HOST-IN 20/Jun/2022:13:09:14 +0200 ACCEPT: IN=vmbr0.94 MAC=24:8a:07:9a:2a:f2:d4:af:f7:44:93:1f:08:00 SRC=10.3.95.34 DST=10.3.94.12 PROTO=TCP SPT=56386 DPT=8006".to_string(),
        ];
        assert_eq!(profile_samples(&proxmox_kv).format, DetectedFormat::KeyValue);

        // 3. Headerless ISO-8601/RFC3339 syslog (Dovecot) & VMware double-timestamp syslog
        let dovecot_syslog = vec![
            "2024-12-31T06:56:17.784598+01:00 mail dovecot: auth-worker(10377): sql(alice@example.com,192.168.1.1): unknown user".to_string(),
            "2025-01-01T17:05:06.533969+01:00 mail2 dovecot: auth: passwd-file(bob@example.com,192.168.1.2): unknown user".to_string(),
        ];
        assert_eq!(profile_samples(&dovecot_syslog).format, DetectedFormat::Syslog);

        let vmw_syslog = vec![
            "Jul  7 18:54:48 192.168.8.233 2025-07-07T18:53:37.663Z localhost.localdomain shell[1798020]: [root]: esxcli system settings encryption set -e 1".to_string(),
            "May  9 17:31:14 192.168.8.233 2025-05-09T17:29:25.617Z localhost.lan Hostd[263192]: [Originator@6876 sub=Vimsvc] User root logged in".to_string(),
        ];
        let p_vmw = profile_samples(&vmw_syslog);
        assert_eq!(p_vmw.format, DetectedFormat::Syslog);
        let ts_vals = &p_vmw.sub_clusters[0].fields["timestamp"].sample_values;
        assert!(
            ts_vals.iter().any(|v| v == "2025-07-07T18:53:37.663Z"),
            "VMware double-timestamp syslog must extract inner ISO-8601 timestamp: {ts_vals:?}"
        );
    }

    #[test]
    fn w16_drain_capture_slot_profiling_extracts_shapes_and_ranks_non_base() {
        // 1. Direct Drain capture-slot profiling extracts IP, email, and RFC3339 shapes into `slot_*`
        let auth_lines = vec![
            "AUTH_FAIL 2026-11-27T10:00:01Z client 198.51.100.10 user alice@corp.example.com bad password".to_string(),
            "AUTH_FAIL 2026-11-27T10:00:02Z client 198.51.100.11 user bob@corp.example.com bad password".to_string(),
            "AUTH_FAIL 2026-11-27T10:00:03Z client 198.51.100.12 user carol@corp.example.com bad password".to_string(),
        ];
        let templates = mine_drain_templates(&auth_lines);
        let slot_fields = try_profile_drain_capture_slots(&auth_lines, &templates)
            .expect("Drain capture slots must profile into FieldShapeProfile map");
        assert!(slot_fields.keys().all(|k| k.starts_with("slot_")));
        assert!(
            slot_fields.values().any(|f| f.ip_ratio >= 0.99),
            "expected Drain capture slot with ip_ratio >= 0.99, got {:?}",
            slot_fields.keys().collect::<Vec<_>>()
        );
        assert!(
            slot_fields.values().any(|f| f.email_ratio >= 0.99),
            "expected Drain capture slot with email_ratio >= 0.99"
        );
        assert!(
            slot_fields.values().any(|f| f.rfc3339_ratio >= 0.99),
            "expected Drain capture slot with rfc3339_ratio >= 0.99"
        );

        // 2. Full `profile_samples` fallback path when heterogeneous line lengths bypass positional regex
        let mixed = vec![
            "AUTH_FAIL 2026-11-27T10:00:01Z client 198.51.100.10 user alice@corp.example.com failed password".to_string(),
            "AUTH_FAIL 2026-11-27T10:00:02Z client 198.51.100.11 user bob@corp.example.com failed password".to_string(),
            "BOOT ok".to_string(),
            "HEARTBEAT ok".to_string(),
            "AUTH_FAIL 2026-11-27T10:00:03Z client 198.51.100.12 user carol@corp.example.com failed password".to_string(),
        ];
        let profile = profile_samples(&mixed);
        assert_eq!(profile.format, DetectedFormat::UnstructuredText);
        let cluster = &profile.sub_clusters[0];
        assert!(
            cluster.profile_hints.iter().any(|h| h == "drain_slot_profiled"),
            "expected drain_slot_profiled hint, got {:?}",
            cluster.profile_hints
        );
        assert!(cluster.fields.values().any(|f| f.ip_ratio >= 0.5));
        assert_eq!(
            top_class(cluster),
            3002,
            "expected Drain-profiled auth text to rank 3002, got {:?}",
            cluster.candidate_classes
        );
    }

    #[test]
    fn google_secops_parity_envelopes_and_syslog_grammars() {
        // 1. Azure VNet Flow Logs v4 (`flowRecords.flows[0].flowGroups[0].flowTuples[0]`)
        let vnet_flow = vec![
            r#"{"time":"2026-11-12T08:14:22.142Z","flowLogVersion":4,"category":"FlowLogFlowEvent","flowRecords":{"flows":[{"aclID":"acl-1","flowGroups":[{"rule":"AllowHttps","flowTuples":["1794471262,10.20.1.5,198.51.100.12,51234,443,6,O,B,NX,12,1840,10,9200"]}]}]}}"#.to_string(),
            r#"{"time":"2026-11-12T08:15:22.142Z","flowLogVersion":4,"category":"FlowLogFlowEvent","flowRecords":{"flows":[{"aclID":"acl-1","flowGroups":[{"rule":"AllowDns","flowTuples":["1794471322,10.20.1.6,198.51.100.53,54012,53,17,O,E,NX,2,140,2,220"]}]}]}}"#.to_string(),
        ];
        let p_vf = profile_samples(&vnet_flow);
        assert_eq!(p_vf.format, DetectedFormat::Json);
        assert_eq!(top_class(&p_vf.sub_clusters[0]), 4001);
        assert!(p_vf.sub_clusters[0].fields.contains_key("src_ip"));
        assert!(p_vf.sub_clusters[0].fields.contains_key("bytes_out"));

        // 2. RFC5424 space-in-APP-NAME Structured Data fallback
        let rfc5424_sd = vec![
            r#"<134>1 2026-11-15T06:05:11.000Z ksc01.corp.internal KES 12.6 - GNRL_EV_VIRUS_FOUND [event@23668 p1="C:\Temp\drop.exe" p2="Trojan.Test" p3="wks-01.corp.internal" p4="10.21.4.9" p5="CORP\alice" p6="Quarantined" etdn="Malware detected"]"#.to_string(),
            r#"<134>1 2026-11-15T06:14:22.000Z ksc01.corp.internal KES 12.6 - GNRL_EV_ATTACK_DETECTED [event@23668 p1="C:\Temp\exp.exe" p2="Exploit.Test" p3="wks-02.corp.internal" p4="10.21.4.10" p5="CORP\bob" p6="Blocked" etdn="Attack detected"]"#.to_string(),
        ];
        let p_sd = profile_samples(&rfc5424_sd);
        assert_eq!(p_sd.format, DetectedFormat::Syslog);
        assert_eq!(top_class(&p_sd.sub_clusters[0]), 2004);
        assert!(p_sd.sub_clusters[0].fields.contains_key("etdn"));

        // 3. BIND `view` DNS + RPZ rewrite
        let bind_rpz = vec![
            "<134>Nov 15 08:45:01 dns01.corp.internal named[8123]: 15-Nov-2026 08:45:01.412 rpz: info: client @0x7f1234 10.12.3.45#52011 (c2.malicious.example): view _default: rpz QNAME NXDOMAIN rewrite c2.malicious.example/A/IN via rpz.local".to_string(),
            "<134>Nov 15 08:45:29 dns01.corp.internal named[8123]: 15-Nov-2026 08:45:29.509 rpz: info: client @0x7f1235 10.12.4.18#54802 (phish.bad.example): view _default: rpz QNAME NODATA rewrite phish.bad.example/AAAA/IN via rpz.local".to_string(),
        ];
        let p_rpz = profile_samples(&bind_rpz);
        assert_eq!(p_rpz.format, DetectedFormat::Syslog);
        assert_eq!(top_class(&p_rpz.sub_clusters[0]), 4003);

        // 4. ISC Kea DHCPv4 (must bypass inline KV and extract lease_ip + src_mac)
        let kea = vec![
            "<134>Nov 15 08:55:01 dhcp01 kea-dhcp4[5112]: INFO  DHCP4_LEASE_ALLOC [hwtype=1 00:50:56:9c:11:01], cid=[01:00:50:56:9c:11:01], tid=0x4a2f: lease 10.18.4.50 has been allocated for 3600 seconds".to_string(),
            "<134>Nov 15 08:55:18 dhcp01 kea-dhcp4[5112]: INFO  DHCP4_LEASE_ALLOC [hwtype=1 00:50:56:9c:11:02], cid=[01:00:50:56:9c:11:02], tid=0x4a30: lease 10.18.4.51 has been allocated for 3600 seconds".to_string(),
        ];
        let p_kea = profile_samples(&kea);
        assert_eq!(p_kea.format, DetectedFormat::Syslog);
        assert!(p_kea.sub_clusters[0].fields.contains_key("lease_ip"));
        assert_eq!(top_class(&p_kea.sub_clusters[0]), 4004);

        // 5. Access Manager SSO (`AuthAccept` must bypass trailing bracket KV)
        let sso = vec![
            r#"<134>Nov 15 13:50:00 sm01.corp.internal SiteMinder: AuthAccept alice [15/Nov/2026:13:50:00 +0000] "198.51.100.11 /portal/home" [idletime=3600;maxtime=28800;authlevel=5] [0] [corp-agent]"#.to_string(),
            r#"<134>Nov 15 13:53:00 sm01.corp.internal SiteMinder: AuthReject bob [15/Nov/2026:13:53:00 +0000] "198.51.100.12 /portal/home" [idletime=3600;maxtime=28800;authlevel=0] [24] [corp-agent]"#.to_string(),
        ];
        let p_sso = profile_samples(&sso);
        assert_eq!(p_sso.format, DetectedFormat::Syslog);
        assert_eq!(top_class(&p_sso.sub_clusters[0]), 3002);
        assert!(p_sso.sub_clusters[0].fields.contains_key("user"));
        assert!(p_sso.sub_clusters[0].fields.contains_key("src_ip"));

        // 6. Comma-colon KV without trailing spaces + bare path capture (Symantec SEP)
        let sep = vec![
            r"<134>Nov 15 11:01:05 sepm01.corp.internal SymantecServer: Site: CorpSite,Server: sepm01,Domain: Default,Virus found,IP Address: 10.22.9.44,Computer name: WKS-044,Source: Real Time Scan,Risk name: Trojan.Gen,C:\Users\alice\drop.exe".to_string(),
            r"<134>Nov 15 11:10:22 sepm01.corp.internal SymantecServer: Site: CorpSite,Server: sepm01,Domain: Default,Security Risk Found,IP Address: 10.24.2.18,Computer name: WKS-018,Source: Scheduled Scan,Risk name: Heur.AdvML,C:\Users\bob\drop2.exe".to_string(),
        ];
        let p_sep = profile_samples(&sep);
        assert_eq!(p_sep.format, DetectedFormat::Syslog);
        assert_eq!(top_class(&p_sep.sub_clusters[0]), 2004);
        assert!(p_sep.sub_clusters[0].fields.contains_key("file_path"));

        // 7. ECS SplunkHec false-positive guard (must keep full ECS envelope, not unwrap `.event`)
        let ecs = vec![
            r#"{"@timestamp":"2026-11-15T10:00:00Z","ecs":{"version":"8.11"},"event":{"category":"network","action":"connection_allowed"},"source":{"ip":"10.1.1.5","port":51200},"destination":{"ip":"198.51.100.10","port":443},"network":{"transport":"tcp"}}"#.to_string(),
            r#"{"@timestamp":"2026-11-15T10:01:00Z","ecs":{"version":"8.11"},"event":{"category":"network","action":"connection_allowed"},"source":{"ip":"10.1.1.6","port":51201},"destination":{"ip":"198.51.100.11","port":443},"network":{"transport":"tcp"}}"#.to_string(),
        ];
        let p_ecs = profile_samples(&ecs);
        assert_eq!(p_ecs.envelope, EnvelopeKind::None);
        assert_eq!(top_class(&p_ecs.sub_clusters[0]), 4001);
    }

    #[test]
    fn spaceless_long_identifier_discriminates_polymorphic_clusters() {
        // Spaceless hierarchical identifiers > 36 chars (e.g. osquery pack names or
        // reverse-DNS keys) are categorical discriminators, not prose.
        let samples = vec![
            r#"{"name":"pack/incident-response/process_events","hostIdentifier":"h1","unixTime":1796072000,"columns":{"cmdline":"/usr/bin/curl -s https://a.example","cwd":"/tmp","parent":"100","path":"/usr/bin/curl","pid":"201","uid":"0"}}"#.to_string(),
            r#"{"name":"pack/incident-response/process_events","hostIdentifier":"h2","unixTime":1796072001,"columns":{"cmdline":"/bin/zsh -c id","cwd":"/home/u","parent":"101","path":"/bin/zsh","pid":"202","uid":"501"}}"#.to_string(),
            r#"{"name":"pack/incident-response/socket_events","hostIdentifier":"h1","unixTime":1796072002,"columns":{"action":"connect","local_address":"10.0.0.1","local_port":"51234","protocol":"6","remote_address":"198.51.100.77","remote_port":"443","success":"1"}}"#.to_string(),
            r#"{"name":"pack/incident-response/socket_events","hostIdentifier":"h2","unixTime":1796072003,"columns":{"action":"connect","local_address":"10.0.0.2","local_port":"51235","protocol":"6","remote_address":"203.0.113.19","remote_port":"8443","success":"0"}}"#.to_string(),
            r#"{"name":"pack/incident-response/file_events","hostIdentifier":"h1","unixTime":1796072004,"columns":{"action":"CREATED","md5":"d41d8cd98f00b204e9800998ecf8427e","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","size":"4821","target_path":"/tmp/a.sh"}}"#.to_string(),
            r#"{"name":"pack/incident-response/file_events","hostIdentifier":"h2","unixTime":1796072005,"columns":{"action":"UPDATED","md5":"9e107d9d372bb6826bd81d3542a419d6","sha256":"d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592","size":"1240","target_path":"/etc/hosts"}}"#.to_string(),
            r#"{"name":"pack/incident-response/logged_in_users","hostIdentifier":"h1","unixTime":1796072006,"columns":{"host":"198.51.100.14","pid":"22419","tty":"pts/0","type":"user","user":"ops_sre"}}"#.to_string(),
            r#"{"name":"pack/incident-response/logged_in_users","hostIdentifier":"h2","unixTime":1796072007,"columns":{"host":"10.42.0.5","pid":"19208","tty":"pts/1","type":"user","user":"deploy"}}"#.to_string(),
        ];
        let p = profile_samples(&samples);
        assert_eq!(p.discriminator_path, Some(vec!["name".to_string()]));
        assert_eq!(p.sub_clusters.len(), 4);
        assert!(p.discriminator_mutual_info > 0.3);
    }

    #[test]
    fn nested_single_element_array_dedup_and_source_stream_discriminator() {
        let samples = vec![
            r#"{"id":"1","timestamp":1796073000000,"source":"edge_logs","event_message":"GET 200","metadata":[{"project":"p1","request":[{"method":"GET","path":"/rest/v1/users","headers":[{"cf-connecting-ip":"203.0.113.42","user-agent":"Mozilla/5.0","x-forwarded-proto":"https"}]}],"response":[{"status_code":200}]}]}"#.to_string(),
            r#"{"id":"2","timestamp":1796073001000,"source":"edge_logs","event_message":"POST 201","metadata":[{"project":"p1","request":[{"method":"POST","path":"/storage/v1/obj","headers":[{"cf-connecting-ip":"198.51.100.88","user-agent":"curl/8.7","x-forwarded-proto":"https"}]}],"response":[{"status_code":201}]}]}"#.to_string(),
            r#"{"id":"3","timestamp":1796073002000,"source":"auth_logs","event_message":"Login","metadata":[{"project":"p1","level":"info","remote_addr":"203.0.113.42","status":200,"auth_event":[{"action":"login","actor_username":"alice@example.com"}]}]}"#.to_string(),
            r#"{"id":"4","timestamp":1796073003000,"source":"auth_logs","event_message":"Logout","metadata":[{"project":"p1","level":"info","remote_addr":"198.51.100.88","status":204,"auth_event":[{"action":"logout","actor_username":"bob@example.com"}]}]}"#.to_string(),
            r#"{"id":"5","timestamp":1796073004000,"source":"postgres_logs","event_message":"SELECT","metadata":[{"project":"p1","host":"db.internal","parsed":[{"user_name":"postgres","database_name":"postgres","command_tag":"SELECT","sql_state_code":"00000","connection_from":"10.0.0.5:51234"}]}]}"#.to_string(),
            r#"{"id":"6","timestamp":1796073005000,"source":"postgres_logs","event_message":"FATAL","metadata":[{"project":"p1","host":"db.internal","parsed":[{"user_name":"postgres","database_name":"postgres","command_tag":"authentication","sql_state_code":"28P01","connection_from":"192.0.2.177:61402"}]}]}"#.to_string(),
        ];
        let p = profile_samples(&samples);
        assert_eq!(p.discriminator_path, Some(vec!["source".to_string()]));
        assert_eq!(p.sub_clusters.len(), 3);
        let edge = p
            .sub_clusters
            .iter()
            .find(|c| c.discriminator_value.as_deref() == Some("edge_logs"))
            .expect("edge_logs cluster");
        assert_eq!(top_class(edge), 4002);
        // Single-element wrapper arrays must NOT duplicate every leaf via wildcard `*`.
        assert!(edge
            .fields
            .keys()
            .all(|k| !k.contains(".*.") && !k.ends_with(".*")));
        assert!(edge
            .fields
            .contains_key("metadata.0.request.0.headers.0.cf-connecting-ip"));
        assert!(!is_dns_qtype("https"));
        assert!(is_dns_qtype("HTTPS"));
    }
}
