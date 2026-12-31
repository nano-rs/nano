// SPDX-License-Identifier: AGPL-3.0-or-later

//! VRL-driven before/after parser field diff engine.
//!
//! Compiles both the prior and candidate parser VRL programs under
//! [`ocsf_forge::verifier::compile_vrl_safe`], executes both on a bounded
//! deduplicated sample set (capped at 32 samples), flattens non-volatile leaf
//! paths, and detects added fields, removed fields, 1:1 moved fields, JSON
//! type changes, and `class_uid` transitions (distinguishing Base Event
//! recovery `0 -> X` from breaking class flips `X -> Y`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use ocsf_forge::cegis::parse_parser_yaml;
use ocsf_forge::verifier::{compile_vrl_checked, compile_vrl_safe, execute_vrl_on_sample, CompileError};
use serde_json::Value;

use super::types::{EtchClassChange, EtchFieldDiff, EtchMovedField, EtchTypeChange};
use crate::error::ApiError;
use crate::handlers::parsers_forge::extract_vrl_code_from_yaml;

/// Maximum paired samples evaluated when computing a parser field diff.
pub const MAX_DIFF_SAMPLES: usize = 32;

/// Minimum matched-sample confidence ratio required to classify a
/// `removed -> added` pair as a moved field.
pub const MOVE_CONFIDENCE_THRESHOLD: f64 = 0.6;

/// Volatile or routing-only output paths excluded from field-level diffing.
/// (`class_uid` is analyzed separately via `class_uid_changes`.)
const IGNORED_DIFF_PATHS: &[&str] = &[
    "time",
    "timestamp",
    "raw_data",
    "message",
    "metadata.uid",
    "metadata.processed_time",
    "metadata.logged_time",
    "id",
    "_id",
    "ingest_time_ms",
    "event_time_ms",
    "class_uid",
    "category_uid",
    "type_uid",
];

fn is_ignored_diff_path(path_lower: &str) -> bool {
    IGNORED_DIFF_PATHS.contains(&path_lower)
}

/// Extract VRL source code and any embedded golden samples from a `parser.yaml` document.
pub(crate) fn extract_vrl_and_samples(yaml: &str) -> (Option<String>, Vec<String>) {
    let vrl;
    let mut samples = Vec::new();

    if let Ok(parsed) = parse_parser_yaml(yaml) {
        vrl = if parsed.parser_vrl.trim().is_empty() {
            extract_vrl_code_from_yaml(yaml)
        } else {
            Some(parsed.parser_vrl)
        };
        samples = parsed
            .golden_samples
            .into_iter()
            .map(|g| g.raw)
            .filter(|s| !s.trim().is_empty())
            .collect();
        if !samples.is_empty() {
            return (vrl, samples);
        }
    } else {
        vrl = extract_vrl_code_from_yaml(yaml);
    }

    if let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(yaml) {
        if let Some(map) = doc.as_mapping() {
            for key in ["golden_samples", "samples"] {
                if let Some(seq) = map
                    .get(serde_yaml::Value::String(key.to_string()))
                    .and_then(|v| v.as_sequence())
                {
                    for item in seq {
                        if let Some(s) = item.as_str() {
                            if !s.trim().is_empty() {
                                samples.push(s.to_string());
                            }
                        } else if let Some(m) = item.as_mapping() {
                            if let Some(raw) = m
                                .get(serde_yaml::Value::String("raw".to_string()))
                                .or_else(|| m.get(serde_yaml::Value::String("input".to_string())))
                                .and_then(|v| v.as_str())
                            {
                                if !raw.trim().is_empty() {
                                    samples.push(raw.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    (vrl, samples)
}

/// Compute the structured field diff and candidate VRL outputs asynchronously
/// on a thread of its own: hand-written VRL runs in a worker process and may wait for one.
/// `principal` is whose share of the parser workers this uses.
pub async fn compute_parser_field_diff(
    principal: &str,
    prior_yaml: Option<&str>,
    candidate_yaml: &str,
    extra_samples: &[String],
) -> Result<(EtchFieldDiff, Vec<Value>), ApiError> {
    let prior_owned = prior_yaml.map(str::to_owned);
    let candidate_owned = candidate_yaml.to_owned();
    let samples_owned = extra_samples.to_vec();

    ocsf_forge::vrl_sandbox::run_job_for(principal, move || {
        compute_parser_field_diff_sync(prior_owned.as_deref(), &candidate_owned, &samples_owned)
    })
    .await
    .map_err(|e| ApiError::InternalError(format!("parser field diff worker failed: {e}")))?
}

/// Collect source slugs declared in a `parser.yaml` document (`name`,
/// `source_type`, `match_values`, and stripped `_ocsf` stems).
pub(crate) fn extract_yaml_source_slugs(yaml: &str) -> BTreeSet<String> {
    let mut slugs = BTreeSet::new();
    let mut push_slug = |raw: &str| {
        let norm = raw.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return;
        }
        if let Some(stem) = norm.strip_suffix("_ocsf") {
            if !stem.is_empty() {
                slugs.insert(stem.to_string());
            }
        }
        slugs.insert(norm);
    };

    if let Ok(parsed) = parse_parser_yaml(yaml) {
        push_slug(&parsed.name);
        if let Some(ref st) = parsed.source_type {
            push_slug(st);
        }
    }

    if let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(yaml) {
        if let Some(map) = doc.as_mapping() {
            for key in ["name", "source_type", "log_source"] {
                if let Some(s) = map
                    .get(serde_yaml::Value::String(key.to_string()))
                    .and_then(|v| v.as_str())
                {
                    push_slug(s);
                }
            }
            // Extract `match_values` (sequence of strings or single string) at top-level
            // or under `routing:` / `match:`.
            let mut collect_match_values = |val: &serde_yaml::Value| {
                if let Some(seq) = val.as_sequence() {
                    for item in seq {
                        if let Some(s) = item.as_str() {
                            push_slug(s);
                        }
                    }
                } else if let Some(s) = val.as_str() {
                    push_slug(s);
                }
            };
            if let Some(mv) = map.get(serde_yaml::Value::String("match_values".to_string())) {
                collect_match_values(mv);
            }
            for nested in ["routing", "match"] {
                if let Some(sub) = map
                    .get(serde_yaml::Value::String(nested.to_string()))
                    .and_then(|v| v.as_mapping())
                {
                    for key in ["match_values", "values", "source_type"] {
                        if let Some(mv) = sub.get(serde_yaml::Value::String(key.to_string())) {
                            collect_match_values(mv);
                        }
                    }
                }
            }
        }
    }

    slugs
}

/// Extract emitted `metadata.log_source` / `source_type` values from a VRL output JSON object.
fn extract_output_source_slugs(val: &Value, out: &mut BTreeSet<String>) {
    let mut push_slug = |raw: &str| {
        let norm = raw.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            out.insert(norm);
        }
    };
    if let Some(s) = val.get("source_type").and_then(Value::as_str) {
        push_slug(s);
    }
    if let Some(s) = val
        .get("metadata")
        .and_then(|m| m.get("log_source"))
        .and_then(Value::as_str)
    {
        push_slug(s);
    }
}

/// Scan a VRL program for literal `class_uid` assignments (`.class_uid = 4003`,
/// `"class_uid": 4003`, `'class_uid': 4003`, `class_uid: 4003`, `class_uid = 4003`)
/// and detect non-literal / dynamic `class_uid` assignments (`R2-P1-2`).
///
/// Returns `(literal_class_uids, has_dynamic_assignment)`.
pub(crate) fn extract_vrl_class_uids(vrl: &str) -> (BTreeSet<u32>, bool) {
    fn parse_rhs_class_uid(rhs: &str) -> Result<u32, ()> {
        let trimmed = rhs.trim_start();
        if trimmed.is_empty() {
            return Err(());
        }
        // Quoted integer literal: `"4003"` or `'4003'`.
        for quote in ['"', '\''] {
            if let Some(after_open) = trimmed.strip_prefix(quote) {
                let Some(close_idx) = after_open.find(quote) else {
                    return Err(());
                };
                let inner = &after_open[..close_idx];
                if inner.is_empty() || !inner.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(());
                }
                let after_close = after_open[close_idx + 1..].trim_start_matches([' ', '\t']);
                if matches!(
                    after_close.chars().next(),
                    Some('+' | '-' | '*' | '/' | '%' | '?' | '.' | '(' | '|' | '&')
                ) {
                    return Err(());
                }
                return inner.parse::<u32>().map_err(|_| ());
            }
        }
        // Unquoted integer literal: `4003`.
        let digits_len = trimmed
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits_len == 0 {
            return Err(());
        }
        let digits = &trimmed[..digits_len];
        let rest = &trimmed[digits_len..];
        // Must not be followed immediately by an identifier/float/operator continuation.
        if let Some(ch) = rest.chars().next() {
            if ch.is_alphanumeric() || ch == '_' || ch == '.' {
                return Err(());
            }
        }
        let after_ws = rest.trim_start_matches([' ', '\t']);
        if matches!(
            after_ws.chars().next(),
            Some('+' | '-' | '*' | '/' | '%' | '?' | '.' | '(' | '|' | '&')
        ) {
            return Err(());
        }
        digits.parse::<u32>().map_err(|_| ())
    }

    let mut uids = BTreeSet::new();
    let mut has_dynamic = false;
    let mut i = 0usize;
    let len = vrl.len();

    while i < len {
        let rem = &vrl[i..];
        let ch = rem.chars().next().unwrap();

        // Line comment (`# ... \n`).
        if ch == '#' {
            let end = rem.find('\n').map(|p| p + 1).unwrap_or(rem.len());
            i += end;
            continue;
        }

        // Quoted string literal (`"..."` or `'...'`): also detects object keys `"class_uid": <rhs>`.
        if ch == '"' || ch == '\'' {
            let quote = ch;
            let mut j = i + 1;
            let mut closed = None;
            while j < len {
                let s = &vrl[j..];
                let c = s.chars().next().unwrap();
                if c == '\\' {
                    j += 1;
                    if j < len {
                        let next_c = vrl[j..].chars().next().unwrap();
                        j += next_c.len_utf8();
                    }
                    continue;
                }
                if c == quote {
                    closed = Some(j);
                    j += 1;
                    break;
                }
                j += c.len_utf8();
            }
            if let Some(close_pos) = closed {
                let content = &vrl[i + 1..close_pos];
                if content == "class_uid" {
                    let after_key = vrl[j..].trim_start();
                    if let Some(rhs) = after_key.strip_prefix(':') {
                        match parse_rhs_class_uid(rhs) {
                            Ok(uid) => {
                                uids.insert(uid);
                            }
                            Err(()) => {
                                has_dynamic = true;
                            }
                        }
                    }
                }
            }
            i = j;
            continue;
        }

        // Identifier token (`class_uid` in `.class_uid = <rhs>`, `class_uid = <rhs>`, or `class_uid: <rhs>`).
        if ch.is_ascii_alphabetic() || ch == '_' {
            let ident_len = rem
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            let ident = &rem[..ident_len];
            let next_pos = i + ident_len;
            if ident == "class_uid" {
                let after = vrl[next_pos..].trim_start();
                if let Some(rhs) = after.strip_prefix('=') {
                    // Ignore comparisons (`==`).
                    if !rhs.starts_with('=') {
                        match parse_rhs_class_uid(rhs) {
                            Ok(uid) => {
                                uids.insert(uid);
                            }
                            Err(()) => {
                                has_dynamic = true;
                            }
                        }
                    }
                } else if let Some(rhs) = after.strip_prefix(':') {
                    match parse_rhs_class_uid(rhs) {
                        Ok(uid) => {
                            uids.insert(uid);
                        }
                        Err(()) => {
                            has_dynamic = true;
                        }
                    }
                }
            }
            i = next_pos;
            continue;
        }

        i += ch.len_utf8();
    }

    (uids, has_dynamic)
}

/// Synchronous core of [`compute_parser_field_diff`], testable directly without async overhead.
pub(crate) fn compute_parser_field_diff_sync(
    prior_yaml: Option<&str>,
    candidate_yaml: &str,
    extra_samples: &[String],
) -> Result<(EtchFieldDiff, Vec<Value>), ApiError> {
    let (cand_vrl_opt, cand_goldens) = extract_vrl_and_samples(candidate_yaml);
    let cand_vrl = cand_vrl_opt.ok_or_else(|| {
        ApiError::BadRequest("candidate parser.yaml does not contain executable VRL".to_string())
    })?;
    let cand_compiled = compile_vrl_checked(&cand_vrl).map_err(|e| match e {
        CompileError::Rejected(e) => {
            ApiError::BadRequest(format!("candidate parser VRL failed to compile: {e}"))
        }
        CompileError::NotChecked(e) => {
            ApiError::ServiceUnavailable(format!("candidate parser VRL could not be checked: {e}"))
        }
    })?;

    let (mut emitted_class_uids, mut has_dynamic_class_uid) = extract_vrl_class_uids(&cand_vrl);
    let mut emitted_source_types: BTreeSet<String> = extract_yaml_source_slugs(candidate_yaml);
    let mut diff_incomplete_reason: Option<String> = None;

    let (prior_compiled, prior_goldens) = if let Some(py) = prior_yaml.filter(|s| !s.trim().is_empty())
    {
        emitted_source_types.extend(extract_yaml_source_slugs(py));
        let (prior_vrl_opt, goldens) = extract_vrl_and_samples(py);
        match prior_vrl_opt {
            Some(vrl) => {
                let (prior_vrl_classes, prior_dyn) = extract_vrl_class_uids(&vrl);
                emitted_class_uids.extend(prior_vrl_classes);
                has_dynamic_class_uid |= prior_dyn;
                match compile_vrl_safe(&vrl) {
                    Ok(compiled) => (Some(compiled), goldens),
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            "prior parser VRL failed to compile during field diff; marking diff incomplete"
                        );
                        diff_incomplete_reason = Some(format!(
                            "prior parser VRL failed to compile ({err}); diff cannot rule out removed fields"
                        ));
                        (None, goldens)
                    }
                }
            }
            None => {
                diff_incomplete_reason = Some(
                    "prior parser YAML does not contain executable VRL; diff cannot rule out removed fields"
                        .to_string(),
                );
                (None, goldens)
            }
        }
    } else {
        diff_incomplete_reason = Some(
            "prior parser YAML is missing or empty; diff cannot rule out removed fields"
                .to_string(),
        );
        (None, Vec::new())
    };

    // Build deduplicated sample set (prior goldens + candidate goldens + extra samples, capped at 32).
    let mut samples: Vec<String> = Vec::with_capacity(MAX_DIFF_SAMPLES);
    let mut seen_samples: HashSet<String> = HashSet::new();
    for raw in prior_goldens
        .into_iter()
        .chain(cand_goldens.into_iter())
        .chain(extra_samples.iter().cloned())
    {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen_samples.insert(trimmed.to_string()) {
            samples.push(raw);
            if samples.len() >= MAX_DIFF_SAMPLES {
                break;
            }
        }
    }

    if samples.is_empty() {
        let reason = diff_incomplete_reason.unwrap_or_else(|| {
            "no test samples available to compare prior and candidate parser outputs".to_string()
        });
        return Ok((
            EtchFieldDiff {
                emitted_class_uids: emitted_class_uids.into_iter().collect(),
                has_dynamic_class_uid,
                emitted_source_types: emitted_source_types.into_iter().collect(),
                diff_incomplete_reason: Some(reason),
                ..EtchFieldDiff::default()
            },
            Vec::new(),
        ));
    }

    // Per-sample flattened views: path -> (json_type, normalized_value).
    type FlatSample = BTreeMap<String, (&'static str, String)>;

    let mut prior_samples: Vec<Option<FlatSample>> = Vec::with_capacity(samples.len());
    let mut cand_samples: Vec<Option<FlatSample>> = Vec::with_capacity(samples.len());
    let mut candidate_outputs: Vec<Value> = Vec::with_capacity(samples.len());

    let mut prior_field_types: HashMap<String, HashMap<&'static str, usize>> = HashMap::new();
    let mut cand_field_types: HashMap<String, HashMap<&'static str, usize>> = HashMap::new();
    let mut class_transitions: BTreeSet<(u32, u32)> = BTreeSet::new();
    let mut samples_compared: usize = 0;
    let mut prior_executed_ok: usize = 0;
    let mut cand_executed_ok: usize = 0;

    for sample in &samples {
        let prior_out = prior_compiled
            .as_ref()
            .and_then(|p| execute_vrl_on_sample(p, sample).ok());
        let cand_out = execute_vrl_on_sample(&cand_compiled, sample).ok();

        if let Some(ref pval) = prior_out {
            prior_executed_ok += 1;
            extract_output_source_slugs(pval, &mut emitted_source_types);
        }
        if let Some(ref cval) = cand_out {
            cand_executed_ok += 1;
            extract_output_source_slugs(cval, &mut emitted_source_types);
        }

        let prior_class = prior_out.as_ref().and_then(extract_class_uid);
        let cand_class = cand_out.as_ref().and_then(extract_class_uid);
        if let Some(uid) = prior_class {
            emitted_class_uids.insert(uid);
        }
        if let Some(uid) = cand_class {
            emitted_class_uids.insert(uid);
        }
        if let (Some(old_uid), Some(new_uid)) = (prior_class, cand_class) {
            if old_uid != new_uid {
                class_transitions.insert((old_uid, new_uid));
            }
        }

        if cand_out.is_some() || prior_out.is_some() {
            samples_compared += 1;
        }

        let prior_flat = prior_out.as_ref().map(|val| {
            let mut flat = BTreeMap::new();
            flatten_leaf_paths(val, "", &mut flat);
            for (path, (ty, _)) in &flat {
                *prior_field_types
                    .entry(path.clone())
                    .or_default()
                    .entry(*ty)
                    .or_insert(0) += 1;
            }
            flat
        });

        let cand_flat = cand_out.map(|val| {
            let mut flat = BTreeMap::new();
            flatten_leaf_paths(&val, "", &mut flat);
            for (path, (ty, _)) in &flat {
                *cand_field_types
                    .entry(path.clone())
                    .or_default()
                    .entry(*ty)
                    .or_insert(0) += 1;
            }
            candidate_outputs.push(val);
            flat
        });

        prior_samples.push(prior_flat);
        cand_samples.push(cand_flat);
    }

    if diff_incomplete_reason.is_none() && (prior_executed_ok == 0 || cand_executed_ok == 0) {
        diff_incomplete_reason = Some(format!(
            "parser VRL execution produced insufficient comparable outputs (prior_ok={prior_executed_ok}, candidate_ok={cand_executed_ok})"
        ));
    }

    // A sample that a limit stopped has no output: fields the program would
    // have written must not look removed, nor removed ones unnoticed (NAN-6314).
    if diff_incomplete_reason.is_none() {
        let stopped = prior_compiled.as_ref().and_then(|p| p.stopped()).or_else(|| cand_compiled.stopped());
        diff_incomplete_reason =
            stopped.map(|error| format!("parser VRL did not run on every sample ({error})"));
    }

    let prior_fields: BTreeSet<String> = prior_field_types.keys().cloned().collect();
    let cand_fields: BTreeSet<String> = cand_field_types.keys().cloned().collect();

    let added_fields: Vec<String> = cand_fields.difference(&prior_fields).cloned().collect();
    let removed_fields: Vec<String> = prior_fields.difference(&cand_fields).cloned().collect();

    // Detect best 1:1 moved fields among removed -> added pairs.
    let moved_fields = if prior_compiled.is_some() {
        detect_moved_fields(&removed_fields, &added_fields, &prior_samples, &cand_samples)
    } else {
        Vec::new()
    };

    // Detect dominant JSON type changes on fields present in both prior and candidate outputs.
    let mut type_changes: Vec<EtchTypeChange> = Vec::new();
    for path in prior_fields.intersection(&cand_fields) {
        let Some(old_ty) = prior_field_types.get(path).and_then(dominant_type) else {
            continue;
        };
        let Some(new_ty) = cand_field_types.get(path).and_then(dominant_type) else {
            continue;
        };
        if old_ty != new_ty {
            type_changes.push(EtchTypeChange {
                path: path.clone(),
                old_type: old_ty.to_string(),
                new_type: new_ty.to_string(),
            });
        }
    }

    let class_uid_changes: Vec<EtchClassChange> = class_transitions
        .into_iter()
        .map(|(old_class_uid, new_class_uid)| EtchClassChange {
            old_class_uid,
            new_class_uid,
            is_base_event_recovery: old_class_uid == 0 && new_class_uid != 0,
        })
        .collect();

    let diff = EtchFieldDiff {
        added_fields,
        removed_fields,
        moved_fields,
        type_changes,
        class_uid_changes,
        samples_compared,
        emitted_class_uids: emitted_class_uids.into_iter().collect(),
        has_dynamic_class_uid,
        emitted_source_types: emitted_source_types.into_iter().collect(),
        diff_incomplete_reason,
    };

    Ok((diff, candidate_outputs))
}

fn extract_class_uid(val: &Value) -> Option<u32> {
    let raw = val.get("class_uid")?;
    match raw {
        Value::Number(n) => n
            .as_u64()
            .and_then(|u| u32::try_from(u).ok())
            .or_else(|| {
                n.as_f64()
                    .filter(|f| f.is_finite() && *f >= 0.0 && f.fract() == 0.0 && *f <= u32::MAX as f64)
                    .map(|f| f as u32)
            }),
        Value::String(s) => s.trim().parse::<u32>().ok(),
        _ => None,
    }
}

fn normalize_number(n: &serde_json::Number) -> String {
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    if let Some(u) = n.as_u64() {
        return u.to_string();
    }
    if let Some(f) = n.as_f64() {
        if f.is_finite() && f.fract() == 0.0 && f >= i64::MIN as f64 && f <= i64::MAX as f64 {
            return (f as i64).to_string();
        }
    }
    n.to_string()
}

fn flatten_leaf_paths(
    val: &Value,
    prefix: &str,
    out: &mut BTreeMap<String, (&'static str, String)>,
) {
    match val {
        Value::Null => {}
        Value::Object(map) => {
            if map.is_empty() {
                return;
            }
            let inside_unmapped = prefix == "unmapped" || prefix.starts_with("unmapped.");
            for (k, v) in map {
                let key_trimmed = k.trim();
                if key_trimmed.is_empty() {
                    continue;
                }
                // Preserve original key case inside `unmapped.*` (P1-11);
                // lowercase canonical OCSF path segments outside `unmapped`.
                let key_seg = if inside_unmapped {
                    key_trimmed.to_string()
                } else {
                    key_trimmed.to_ascii_lowercase()
                };
                let next_path = if prefix.is_empty() {
                    key_seg
                } else {
                    format!("{prefix}.{key_seg}")
                };
                if is_ignored_diff_path(&next_path.to_ascii_lowercase()) {
                    continue;
                }
                flatten_leaf_paths(v, &next_path, out);
            }
        }
        Value::Array(arr) => {
            if arr.is_empty()
                || prefix.is_empty()
                || is_ignored_diff_path(&prefix.to_ascii_lowercase())
            {
                return;
            }
            let norm = serde_json::to_string(arr).unwrap_or_default();
            if !norm.is_empty() {
                out.insert(prefix.to_string(), ("array", norm));
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty()
                || prefix.is_empty()
                || is_ignored_diff_path(&prefix.to_ascii_lowercase())
            {
                return;
            }
            out.insert(prefix.to_string(), ("string", trimmed.to_string()));
        }
        Value::Number(n) => {
            if prefix.is_empty() || is_ignored_diff_path(&prefix.to_ascii_lowercase()) {
                return;
            }
            out.insert(prefix.to_string(), ("number", normalize_number(n)));
        }
        Value::Bool(b) => {
            if prefix.is_empty() || is_ignored_diff_path(&prefix.to_ascii_lowercase()) {
                return;
            }
            out.insert(prefix.to_string(), ("boolean", b.to_string()));
        }
    }
}

fn dominant_type(counts: &HashMap<&'static str, usize>) -> Option<&'static str> {
    counts
        .iter()
        .max_by(|(ty_a, cnt_a), (ty_b, cnt_b)| cnt_a.cmp(cnt_b).then_with(|| ty_b.cmp(ty_a)))
        .map(|(&ty, _)| ty)
}

fn is_non_trivial_value(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return false;
    }
    !matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "true" | "false" | "0" | "1" | "-" | "n/a" | "none" | "null" | "unknown" | "[]" | "{}"
    )
}

fn leaf_token(path: &str) -> &str {
    path.rsplit('.').next().unwrap_or(path)
}

fn detect_moved_fields(
    removed_fields: &[String],
    added_fields: &[String],
    prior_samples: &[Option<BTreeMap<String, (&'static str, String)>>],
    cand_samples: &[Option<BTreeMap<String, (&'static str, String)>>],
) -> Vec<EtchMovedField> {
    if removed_fields.is_empty() || added_fields.is_empty() {
        return Vec::new();
    }

    struct MoveCandidate {
        old_path: String,
        new_path: String,
        confidence: f64,
        sample_matches: usize,
        promotes_unmapped: bool,
        same_leaf: bool,
    }

    let mut candidates: Vec<MoveCandidate> = Vec::new();

    for old_path in removed_fields {
        // Count paired samples where old_path is present with a non-empty value.
        let mut old_present = 0usize;
        let mut old_non_trivial_present = 0usize;
        for (p_opt, c_opt) in prior_samples.iter().zip(cand_samples.iter()) {
            let (Some(p_map), Some(_)) = (p_opt, c_opt) else {
                continue;
            };
            if let Some((_, old_val)) = p_map.get(old_path) {
                old_present += 1;
                if is_non_trivial_value(old_val) {
                    old_non_trivial_present += 1;
                }
            }
        }
        if old_present == 0 {
            continue;
        }

        for new_path in added_fields {
            let same_leaf = leaf_token(old_path).eq_ignore_ascii_case(leaf_token(new_path));
            let mut matches = 0usize;
            let mut non_trivial_matches = 0usize;

            for (p_opt, c_opt) in prior_samples.iter().zip(cand_samples.iter()) {
                let (Some(p_map), Some(c_map)) = (p_opt, c_opt) else {
                    continue;
                };
                if let (Some((_, old_val)), Some((_, new_val))) =
                    (p_map.get(old_path), c_map.get(new_path))
                {
                    if old_val == new_val && !old_val.is_empty() {
                        matches += 1;
                        if is_non_trivial_value(old_val) {
                            non_trivial_matches += 1;
                        }
                    }
                }
            }

            if matches == 0 {
                continue;
            }
            // Require non-trivial value agreement unless all values were trivial AND leaf names match.
            if non_trivial_matches == 0 && !(old_non_trivial_present == 0 && same_leaf) {
                continue;
            }

            let denom = if non_trivial_matches > 0 && old_non_trivial_present > 0 {
                old_non_trivial_present
            } else {
                old_present
            };
            let matched = if non_trivial_matches > 0 {
                non_trivial_matches
            } else {
                matches
            };
            let confidence = (matched as f64 / denom as f64).min(1.0);
            if confidence < MOVE_CONFIDENCE_THRESHOLD {
                continue;
            }

            let promotes_unmapped =
                old_path.starts_with("unmapped.") && !new_path.starts_with("unmapped.");

            candidates.push(MoveCandidate {
                old_path: old_path.clone(),
                new_path: new_path.clone(),
                confidence,
                sample_matches: matches,
                promotes_unmapped,
                same_leaf,
            });
        }
    }

    // Prioritize unmapped.* -> canonical OCSF moves, then confidence, sample matches, leaf match, and deterministic path order.
    candidates.sort_by(|a, b| {
        b.promotes_unmapped
            .cmp(&a.promotes_unmapped)
            .then_with(|| {
                b.confidence
                    .partial_cmp(&a.confidence)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| b.sample_matches.cmp(&a.sample_matches))
            .then_with(|| b.same_leaf.cmp(&a.same_leaf))
            .then_with(|| a.old_path.cmp(&b.old_path))
            .then_with(|| a.new_path.cmp(&b.new_path))
    });

    let mut used_old: HashSet<String> = HashSet::new();
    let mut used_new: HashSet<String> = HashSet::new();
    let mut moved: Vec<EtchMovedField> = Vec::new();

    for c in candidates {
        if used_old.contains(&c.old_path) || used_new.contains(&c.new_path) {
            continue;
        }
        used_old.insert(c.old_path.clone());
        used_new.insert(c.new_path.clone());
        moved.push(EtchMovedField {
            old_path: c.old_path,
            new_path: c.new_path,
            confidence: (c.confidence * 10_000.0).round() / 10_000.0,
            sample_matches: c.sample_matches,
        });
    }

    moved.sort_by(|a, b| {
        a.old_path
            .cmp(&b.old_path)
            .then_with(|| a.new_path.cmp(&b.new_path))
    });
    moved
}
