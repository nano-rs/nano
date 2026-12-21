// SPDX-License-Identifier: AGPL-3.0-or-later

//! Rex (regex extraction) post-processing
//!
//! This module provides regex-based field extraction and substitution:
//! - Extract mode: Extract named capture groups into new fields
//! - Sed mode: Apply regex replacement on field values

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use regex::{Captures, Regex, RegexBuilder};

use crate::query::RexMode;
use crate::search::SearchError;

use super::eval::{retained_json_value_bytes, EvalStringBudget, EVAL_ARRAY_ELEMENT_OVERHEAD};
use super::helpers::resolve_nested_value;

/// Maximum regex pattern byte length accepted by post-processing `rex`.
const MAX_REX_PATTERN_LEN: usize = 4_096;
/// Maximum number of compiled `rex` patterns retained in the global LRU cache.
const MAX_REX_CACHE_PATTERNS: usize = 64;
/// Bounded NFA size limit (`1 MiB`), matching `condition.rs`.
const REX_REGEX_SIZE_LIMIT: usize = 1 << 20;
/// Bounded DFA size limit (`1 MiB`), matching `condition.rs`.
const REX_REGEX_DFA_SIZE_LIMIT: usize = 1 << 20;
/// Maximum number of unnamed matches extracted per row into `rex_matches`.
pub(super) const MAX_REX_UNNAMED_MATCHES: usize = 1_024;

static REX_COMPILE_MISSES: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
pub(super) fn rex_regex_compile_miss_count() -> u64 {
    REX_COMPILE_MISSES.load(Ordering::Relaxed)
}

/// Compile a `rex` pattern with bounded NFA/DFA size limits (`1 MiB` each) behind a global
/// bounded LRU cache so multi-match waves (`max_match=0`) and repeated queries never recompile
/// the same regex from scratch.
pub(super) fn compile_rex_regex(pattern: &str) -> Result<Regex, SearchError> {
    if pattern.is_empty() {
        return Err(SearchError::SqlGenError(
            "Invalid rex pattern '': pattern cannot be empty".to_string(),
        ));
    }
    if pattern.len() > MAX_REX_PATTERN_LEN {
        let preview_end = pattern
            .char_indices()
            .take_while(|&(i, _)| i < 64)
            .last()
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        return Err(SearchError::SqlGenError(format!(
            "Invalid rex pattern '{}...': length {} exceeds safety limit of {}",
            &pattern[..preview_end],
            pattern.len(),
            MAX_REX_PATTERN_LEN
        )));
    }

    type Cache = VecDeque<(String, Result<Regex, String>)>;
    static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(VecDeque::new()));
    {
        let mut entries = cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(index) = entries.iter().position(|(k, _)| k == pattern) {
            let found = entries.remove(index).expect("index exists");
            let compiled = found.1.clone();
            entries.push_back(found);
            return compiled.map_err(SearchError::SqlGenError);
        }
    }

    REX_COMPILE_MISSES.fetch_add(1, Ordering::Relaxed);
    let compiled = RegexBuilder::new(pattern)
        .size_limit(REX_REGEX_SIZE_LIMIT)
        .dfa_size_limit(REX_REGEX_DFA_SIZE_LIMIT)
        .build()
        .map_err(|e| format!("Invalid rex pattern '{}': {}", pattern, e));

    let mut entries = cache.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(index) = entries.iter().position(|(k, _)| k == pattern) {
        entries.remove(index);
    } else if entries.len() >= MAX_REX_CACHE_PATTERNS {
        entries.pop_front();
    }
    entries.push_back((pattern.to_owned(), compiled.clone()));
    compiled.map_err(SearchError::SqlGenError)
}

/// Push `slice` into `out` only if the resulting length stays within `max_bytes`.
#[inline]
fn push_bounded(out: &mut String, slice: &str, max_bytes: usize) -> Result<(), SearchError> {
    let new_len = out.len().saturating_add(slice.len());
    if new_len > max_bytes {
        return Err(SearchError::ResourceLimit(format!(
            "rex mode=sed output ({new_len} bytes) exceeds memory budget of {max_bytes} bytes"
        )));
    }
    out.push_str(slice);
    Ok(())
}

/// Expand a `regex::Captures`-style replacement template (`$$`, `$0`, `$1`, `$name`, `${name}`)
/// into `out` while strictly bounding total bytes written to `<= max_bytes`.
fn bounded_expand(
    caps: &Captures<'_>,
    replacement: &str,
    out: &mut String,
    max_bytes: usize,
) -> Result<(), SearchError> {
    if !replacement.as_bytes().contains(&b'$') {
        return push_bounded(out, replacement, max_bytes);
    }
    let bytes = replacement.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(rel_dollar) = replacement[i..].find('$') else {
            push_bounded(out, &replacement[i..], max_bytes)?;
            break;
        };
        if rel_dollar > 0 {
            push_bounded(out, &replacement[i..i + rel_dollar], max_bytes)?;
        }
        i += rel_dollar + 1;
        if i >= bytes.len() {
            push_bounded(out, "$", max_bytes)?;
            break;
        }
        match bytes[i] {
            b'$' => {
                push_bounded(out, "$", max_bytes)?;
                i += 1;
            }
            b'{' => {
                if let Some(rel_close) = replacement[i + 1..].find('}') {
                    let name = &replacement[i + 1..i + 1 + rel_close];
                    let matched = name
                        .parse::<usize>()
                        .ok()
                        .and_then(|idx| caps.get(idx))
                        .or_else(|| caps.name(name));
                    if let Some(m) = matched {
                        push_bounded(out, m.as_str(), max_bytes)?;
                    }
                    i += 1 + rel_close + 1;
                } else {
                    push_bounded(out, "$", max_bytes)?;
                }
            }
            b if b.is_ascii_alphanumeric() || b == b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let name = &replacement[start..i];
                let matched = name
                    .parse::<usize>()
                    .ok()
                    .and_then(|idx| caps.get(idx))
                    .or_else(|| caps.name(name));
                if let Some(m) = matched {
                    push_bounded(out, m.as_str(), max_bytes)?;
                }
            }
            _ => {
                push_bounded(out, "$", max_bytes)?;
            }
        }
    }
    Ok(())
}

/// Apply `re.replace_all` with a hard pre-allocation byte ceiling so empty-match patterns
/// (`s/a*/<1KiB>/`) and backreference amplification (`s/.+/$0$0$0.../`) fail cleanly before
/// allocating past `max_bytes`.
fn bounded_regex_replace_all(
    re: &Regex,
    haystack: &str,
    replacement: &str,
    max_bytes: usize,
) -> Result<String, SearchError> {
    let mut out = String::with_capacity(haystack.len().min(max_bytes));
    let mut last_end = 0usize;
    for caps in re.captures_iter(haystack) {
        let m = caps.get(0).expect("capture group 0 always exists");
        if m.start() > last_end {
            push_bounded(&mut out, &haystack[last_end..m.start()], max_bytes)?;
        }
        bounded_expand(&caps, replacement, &mut out, max_bytes)?;
        last_end = m.end();
    }
    if last_end < haystack.len() {
        push_bounded(&mut out, &haystack[last_end..], max_bytes)?;
    }
    Ok(out)
}

/// Apply rex command as post-processing with the default stage [`EvalStringBudget`].
///
/// # Arguments
/// * `results` - The results to process
/// * `field` - Source field to extract from (defaults to "message")
/// * `pattern` - Regex pattern with named capture groups
/// * `mode` - Extract (default) or Sed mode
///
/// # Returns
/// * `Ok(Vec<serde_json::Value>)` - The processed results with extracted fields
/// * `Err(SearchError)` - If regex compilation fails or string/array memory budget is exceeded
#[allow(dead_code)]
pub(super) fn apply_rex_post_processing(
    results: Vec<serde_json::Value>,
    field: Option<&str>,
    pattern: &str,
    mode: &RexMode,
) -> Result<Vec<serde_json::Value>, SearchError> {
    let mut budget = EvalStringBudget::for_stage();
    apply_rex_post_processing_with_budget(results, field, pattern, mode, &mut budget)
}

/// Apply rex command as post-processing while charging a caller-owned [`EvalStringBudget`].
pub(super) fn apply_rex_post_processing_with_budget(
    mut results: Vec<serde_json::Value>,
    field: Option<&str>,
    pattern: &str,
    mode: &RexMode,
    budget: &mut EvalStringBudget,
) -> Result<Vec<serde_json::Value>, SearchError> {
    let source_field = field.unwrap_or("message");

    match mode {
        RexMode::Extract => {
            let re = compile_rex_regex(pattern)?;
            // NAN-4933: the regex engine's own group names, so both
            // `(?<name>…)` and Python's `(?P<name>…)` extract (the hand-rolled
            // scan knew only the first and silently left the rows unchanged).
            let group_names: Vec<String> = re.capture_names().flatten().map(str::to_string).collect();

            if group_names.is_empty() {
                // No named groups: the SQL path's `rex_matches` column
                // (`extractAll`: the first capturing group, else the match).
                for row in &mut results {
                    budget.begin_row();
                    if !row.is_object() {
                        continue;
                    }
                    let stage_before = budget.checkpoint_stage();
                    let matches: Vec<serde_json::Value> =
                        if let Some(text) = resolve_nested_value(row, source_field)
                            .as_deref()
                            .and_then(|v| v.as_str())
                        {
                            let mut collected = Vec::new();
                            let mut running_val_bytes = 0usize;
                            for c in re.captures_iter(text).take(MAX_REX_UNNAMED_MATCHES) {
                                let Some(m) = c.get(1).or_else(|| c.get(0)) else {
                                    continue;
                                };
                                let elem_bytes =
                                    m.as_str().len().saturating_add(EVAL_ARRAY_ELEMENT_OVERHEAD);
                                if !budget.charge_incremental(
                                    elem_bytes,
                                    &mut running_val_bytes,
                                    "rex extract",
                                ) {
                                    return Err(SearchError::ResourceLimit(
                                        budget
                                            .exceeded_error()
                                            .unwrap_or("rex extract exceeded memory budget")
                                            .to_string(),
                                    ));
                                }
                                collected.push(serde_json::Value::String(m.as_str().to_string()));
                            }
                            collected
                        } else {
                            Vec::new()
                        };
                    if let serde_json::Value::Object(obj) = row {
                        let next_val = serde_json::Value::Array(matches);
                        let new_bytes = retained_json_value_bytes(&next_val);
                        let old_bytes = obj
                            .insert("rex_matches".into(), next_val)
                            .as_ref()
                            .map_or(0, retained_json_value_bytes);
                        budget.commit_retained_delta(stage_before, old_bytes, new_bytes);
                    }
                }
                return Ok(results);
            }

            for row in &mut results {
                budget.begin_row();
                if !row.is_object() {
                    continue;
                }
                let stage_before = budget.checkpoint_stage();
                let extracted: Option<Vec<(String, String)>> =
                    resolve_nested_value(row, source_field)
                        .as_deref()
                        .and_then(|v| v.as_str())
                        .map(|source_value| {
                            // As the SQL `extractGroups(...)[i]`: '' when the
                            // pattern or the group does not match.
                            let captures = re.captures(source_value);
                            let mut pairs = Vec::with_capacity(group_names.len());
                            for name in &group_names {
                                let text = captures
                                    .as_ref()
                                    .and_then(|c| c.name(name.as_str()))
                                    .map_or("", |m| m.as_str());
                                if !budget.charge(text.len(), "rex extract") {
                                    return Err(SearchError::ResourceLimit(
                                        budget
                                            .exceeded_error()
                                            .unwrap_or("rex extract exceeded memory budget")
                                            .to_string(),
                                    ));
                                }
                                pairs.push((name.clone(), text.to_string()));
                            }
                            Ok(pairs)
                        })
                        .transpose()?;

                if let (Some(pairs), serde_json::Value::Object(obj)) = (extracted, row) {
                    let mut total_old = 0usize;
                    let mut total_new = 0usize;
                    for (name, text) in pairs {
                        total_new = total_new.saturating_add(text.len());
                        let old_bytes = obj
                            .insert(name, serde_json::Value::String(text))
                            .as_ref()
                            .map_or(0, retained_json_value_bytes);
                        total_old = total_old.saturating_add(old_bytes);
                    }
                    budget.commit_retained_delta(stage_before, total_old, total_new);
                }
            }
            Ok(results)
        }
        RexMode::Sed {
            pattern: sed_pattern,
            replacement,
        } => {
            let effective_pattern = if pattern.is_empty() {
                sed_pattern.as_str()
            } else {
                pattern
            };
            let re = compile_rex_regex(effective_pattern)?;

            for row in &mut results {
                budget.begin_row();
                let source_owned = resolve_nested_value(row, source_field)
                    .and_then(|v| v.as_str().map(str::to_string));
                if let (Some(source_value), serde_json::Value::Object(ref mut obj)) =
                    (source_owned, row)
                {
                    let source_value = source_value.as_str();
                    {
                        // Fast path: non-matching rows stay unmodified without allocating or
                        // consuming the stage memory budget on wide pass-through payloads.
                        if !re.is_match(source_value) {
                            continue;
                        }
                        let stage_before = budget.checkpoint_stage();
                        let old_len = source_value.len();
                        let max_allowed = budget
                            .max_value_bytes()
                            .min(budget.row_remaining())
                            .min(budget.stage_remaining());
                        let replaced = bounded_regex_replace_all(
                            &re,
                            source_value,
                            replacement.as_str(),
                            max_allowed,
                        )?;
                        let new_len = replaced.len();
                        if !budget.charge(new_len, "rex mode=sed") {
                            return Err(SearchError::ResourceLimit(
                                budget
                                    .exceeded_error()
                                    .unwrap_or("rex mode=sed exceeded memory budget")
                                    .to_string(),
                            ));
                        }
                        obj.insert(
                            source_field.to_string(),
                            serde_json::Value::String(replaced),
                        );
                        budget.commit_retained_delta(stage_before, old_len, new_len);
                    }
                }
            }
            Ok(results)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rex_sed_rejects_empty_pattern_empty_match_blowup_and_backref_amplification() {
        // 1. Empty pattern rejected cleanly as non-internal user error
        let err = apply_rex_post_processing(
            vec![serde_json::json!({ "message": "hello" })],
            None,
            "",
            &RexMode::Sed {
                pattern: String::new(),
                replacement: "X".repeat(1024),
            },
        )
        .expect_err("empty sed pattern must be rejected");
        assert!(!err.is_internal(), "empty pattern must be a user error: {err:?}");

        // 2. Empty-match blowup (`s/a*/<1KiB>/` on 4 KiB string -> >4 MiB) rejected at <= 1 MiB
        let err = apply_rex_post_processing(
            vec![serde_json::json!({ "message": "b".repeat(4 * 1024) })],
            None,
            "a*",
            &RexMode::Sed {
                pattern: "a*".to_string(),
                replacement: "X".repeat(1024),
            },
        )
        .expect_err("empty-match sed amplification must trip ResourceLimit");
        assert!(matches!(err, SearchError::ResourceLimit(_)), "{err:?}");

        // 3. Backreference amplification (`s/.+/$0$0$0$0$0$0$0$0$0$0/` on 200 KiB -> 2 MiB)
        let err = apply_rex_post_processing(
            vec![serde_json::json!({ "message": "Z".repeat(200 * 1024) })],
            None,
            ".+",
            &RexMode::Sed {
                pattern: ".+".to_string(),
                replacement: "$0$0$0$0$0$0$0$0$0$0".to_string(),
            },
        )
        .expect_err("backreference sed amplification must trip ResourceLimit");
        assert!(matches!(err, SearchError::ResourceLimit(_)), "{err:?}");

        // 4. Normal sed replacement with capture group references still works accurately
        let ok = apply_rex_post_processing(
            vec![serde_json::json!({ "message": "user=alice host=web01" })],
            None,
            r"user=(?P<u>\w+)",
            &RexMode::Sed {
                pattern: r"user=(?P<u>\w+)".to_string(),
                replacement: "user=[${u}_redacted]$$".to_string(),
            },
        )
        .expect("normal sed must succeed");
        assert_eq!(ok[0]["message"], serde_json::json!("user=[alice_redacted]$ host=web01"));

        // 5. Non-matching wide pass-through rows do not allocate or consume stage budget
        let mut tight = EvalStringBudget::new(1024 * 1024, 4 * 1024 * 1024, 16 * 1024);
        let passthrough_rows: Vec<serde_json::Value> = (0..10)
            .map(|_| serde_json::json!({ "message": "plain_log_".repeat(1024) }))
            .collect();
        let untouched = apply_rex_post_processing_with_budget(
            passthrough_rows,
            None,
            r"SECRET=\w+",
            &RexMode::Sed {
                pattern: r"SECRET=\w+".to_string(),
                replacement: "REDACTED".to_string(),
            },
            &mut tight,
        )
        .expect("non-matching sed rows must not consume stage budget");
        assert_eq!(untouched.len(), 10);
    }

    #[test]
    fn rex_unnamed_dot_is_bounded_by_count_and_stage_budget() {
        // Single 16 KiB row with unnamed `rex "."` is capped at MAX_REX_UNNAMED_MATCHES (1,024)
        let out = apply_rex_post_processing(
            vec![serde_json::json!({ "raw_data": "a".repeat(16 * 1024) })],
            Some("raw_data"),
            ".",
            &RexMode::Extract,
        )
        .expect("single bounded row succeeds");
        let matches = out[0]["rex_matches"].as_array().expect("rex_matches array");
        assert_eq!(matches.len(), MAX_REX_UNNAMED_MATCHES);

        // Tight stage budget across multiple rows rejects cleanly before unbounded growth
        let mut tight = EvalStringBudget::new(1024 * 1024, 4 * 1024 * 1024, 100 * 1024);
        let rows = vec![
            serde_json::json!({ "raw_data": "a".repeat(16 * 1024) }),
            serde_json::json!({ "raw_data": "a".repeat(16 * 1024) }),
            serde_json::json!({ "raw_data": "a".repeat(16 * 1024) }),
        ];
        let err = apply_rex_post_processing_with_budget(
            rows,
            Some("raw_data"),
            ".",
            &RexMode::Extract,
            &mut tight,
        )
        .expect_err("stage budget must stop unnamed rex multi-row growth");
        assert!(matches!(err, SearchError::ResourceLimit(_)), "{err:?}");
    }

    #[test]
    fn rex_regex_builder_size_limit_and_lru_cache_avoid_65x_recompile() {
        // 1. Oversized Unicode quantifier pattern rejected by 1 MiB RegexBuilder size_limit
        let huge_nfa = r"(?P<x>\p{L}{1000}\p{L}{1000})";
        let err = compile_rex_regex(huge_nfa)
            .expect_err("huge Unicode quantifier pattern must exceed 1 MiB NFA size_limit");
        assert!(!err.is_internal(), "size_limit error must be a user error: {err:?}");

        // 2. Repeated compilation of an identical unique pattern across 65 rounds compiles ONCE
        let unique_pat = r"(?P<cf1_cache_probe_tok>[a-z]{3}_[0-9]{4})";
        let before = rex_regex_compile_miss_count();
        for _ in 0..65 {
            let re = compile_rex_regex(unique_pat).expect("valid pattern");
            assert!(re.is_match("abc_1234"));
        }
        let after = rex_regex_compile_miss_count();
        assert!(
            after - before <= 1,
            "65 repeated rex compiles must hit LRU cache (misses delta = {})",
            after - before
        );
    }
}
