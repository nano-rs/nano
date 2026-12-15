// SPDX-License-Identifier: AGPL-3.0-or-later

//! Downstream impact scanner across all 5 query surfaces:
//! detection rules, hunts (enterprise), dashboards, saved searches, and reports.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use nanosiem_core::query::impact_analysis::{
    field_paths_match, normalize_impact_field_path, query_node_contradicts_parser_sources,
    query_node_matches_parser_scopes_with_breaking, QueryFieldRefs,
};
use nanosiem_core::query::{extract_query_field_refs, Dataset};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use super::types::{DraftImpactItem, EtchFieldDiff};
use crate::error::ApiError;
use crate::state::AppState;

/// Placeholder literal substituted for bare `$var_name` / `${var_name}` dashboard
/// template variables prior to nPL parsing (`R2-P2`).
pub(crate) const DASHBOARD_TEMPLATE_VAR_PLACEHOLDER: &str = "__var__";

/// Precomputed lookup sets derived from an [`EtchFieldDiff`] for fast surface scanning.
#[derive(Debug, Clone)]
pub(crate) struct DiffClassificationSets {
    pub breaking_fields: BTreeSet<String>,
    pub added_fields: BTreeSet<String>,
    pub tracked_diff_fields: BTreeSet<String>,
    pub all_old_class_uids: Vec<u32>,
    pub all_new_class_uids: Vec<u32>,
    pub breaking_old_class_uids: BTreeSet<u32>,
    pub recovery_new_class_uids: BTreeSet<u32>,
    pub has_dynamic_class_uid: bool,
    pub emitted_source_types: Vec<String>,
    pub source_hint: Option<String>,
    pub bound_log_source_slugs: Vec<String>,
}

impl DiffClassificationSets {
    pub fn from_diff(diff: &EtchFieldDiff) -> Self {
        let mut breaking_fields = BTreeSet::new();
        for f in &diff.removed_fields {
            let norm = normalize_impact_field_path(f);
            if !norm.is_empty() {
                breaking_fields.insert(norm);
            }
        }
        for m in &diff.moved_fields {
            let norm = normalize_impact_field_path(&m.old_path);
            if !norm.is_empty() {
                breaking_fields.insert(norm);
            }
        }
        for tc in &diff.type_changes {
            let norm = normalize_impact_field_path(&tc.path);
            if !norm.is_empty() {
                breaking_fields.insert(norm);
            }
        }

        let mut added_fields = BTreeSet::new();
        for f in &diff.added_fields {
            let norm = normalize_impact_field_path(f);
            if !norm.is_empty() {
                added_fields.insert(norm);
            }
        }

        let mut tracked_diff_fields = breaking_fields.clone();
        tracked_diff_fields.extend(added_fields.iter().cloned());

        // P0-1: Include the parser's FULL emitted class_uid set (from prior and
        // candidate outputs) unioned with class_uid_changes so class-scoped
        // queries without a source filter match even when no class flip occurred.
        let mut old_class_set: BTreeSet<u32> = diff.emitted_class_uids.iter().copied().collect();
        let mut new_class_set: BTreeSet<u32> = diff.emitted_class_uids.iter().copied().collect();
        let mut breaking_old_class_uids = BTreeSet::new();
        let mut recovery_new_class_uids = BTreeSet::new();

        for cc in &diff.class_uid_changes {
            old_class_set.insert(cc.old_class_uid);
            new_class_set.insert(cc.new_class_uid);
            if cc.is_base_event_recovery {
                recovery_new_class_uids.insert(cc.new_class_uid);
            } else {
                breaking_old_class_uids.insert(cc.old_class_uid);
            }
        }

        let emitted_source_types: Vec<String> = diff
            .emitted_source_types
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        Self {
            breaking_fields,
            added_fields,
            tracked_diff_fields,
            all_old_class_uids: old_class_set.into_iter().collect(),
            all_new_class_uids: new_class_set.into_iter().collect(),
            breaking_old_class_uids,
            recovery_new_class_uids,
            has_dynamic_class_uid: diff.has_dynamic_class_uid,
            emitted_source_types,
            source_hint: None,
            bound_log_source_slugs: Vec::new(),
        }
    }

    pub fn with_source_context(
        mut self,
        source_hint: Option<String>,
        bound_log_source_slugs: Vec<String>,
    ) -> Self {
        self.source_hint = source_hint
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.bound_log_source_slugs = bound_log_source_slugs;
        self
    }

    pub fn is_empty(&self) -> bool {
        self.tracked_diff_fields.is_empty()
            && self.breaking_old_class_uids.is_empty()
            && self.recovery_new_class_uids.is_empty()
    }
}

/// Outcome of classifying a single query (and optional auxiliary field list)
/// against a parser schema diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImpactClassification {
    pub severity: &'static str,
    pub affected_fields: Vec<String>,
    pub needs_review: bool,
    pub needs_review_reason: Option<&'static str>,
}

fn push_normalized_slug(slugs: &mut BTreeSet<String>, raw: &str) {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return;
    }
    if let Some(stem) = trimmed.strip_suffix("_ocsf") {
        if !stem.is_empty() {
            slugs.insert(stem.to_string());
        }
    }
    slugs.insert(trimmed);
}

/// Build the full deduplicated set of source slugs that a parser may stamp or
/// route on, combining `parser_source_type`, `diff.emitted_source_types`,
/// `source_hint`, and bound `log_sources` slugs (`match_values` / route keys).
pub(crate) fn build_parser_source_slugs(
    parser_source_type: &str,
    sets: &DiffClassificationSets,
    source_hint: Option<&str>,
    bound_log_source_slugs: &[String],
) -> Vec<String> {
    let mut slugs = BTreeSet::new();
    push_normalized_slug(&mut slugs, parser_source_type);
    for s in &sets.emitted_source_types {
        push_normalized_slug(&mut slugs, s);
    }
    if let Some(hint) = source_hint.or(sets.source_hint.as_deref()) {
        push_normalized_slug(&mut slugs, hint);
    }
    for s in &sets.bound_log_source_slugs {
        push_normalized_slug(&mut slugs, s);
    }
    for s in bound_log_source_slugs {
        push_normalized_slug(&mut slugs, s);
    }
    slugs.into_iter().collect()
}

/// Case-insensitive wildcard matcher (`*` matches any sequence) mirroring `impact_analysis`.
fn source_pattern_matches(pattern: &str, value: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    let val = value.trim().to_ascii_lowercase();
    if pat.is_empty() || val.is_empty() {
        return false;
    }
    if !pat.contains('*') {
        return pat == val;
    }
    let parts: Vec<&str> = pat.split('*').collect();
    let mut rest = val.as_str();
    let starts_wild = pat.starts_with('*');
    let ends_wild = pat.ends_with('*');
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 && !starts_wild {
            if let Some(after) = rest.strip_prefix(part) {
                rest = after;
            } else {
                return false;
            }
        } else if idx + 1 == parts.len() && !ends_wild {
            return rest.ends_with(part);
        } else if let Some(pos) = rest.find(part) {
            rest = &rest[pos + part.len()..];
        } else {
            return false;
        }
    }
    true
}

/// Check whether an explicit list of declared source types allows ANY slug in `parser_source_types`.
fn explicit_sources_allow(declared_sources: &[String], parser_source_types: &[String]) -> bool {
    let non_empty: Vec<&str> = declared_sources
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if non_empty.is_empty() || parser_source_types.is_empty() {
        return true;
    }
    parser_source_types.iter().any(|slug| {
        non_empty
            .iter()
            .any(|pat| source_pattern_matches(pat, slug))
    })
}

fn is_ident_boundary_char(c: char) -> bool {
    !(c.is_ascii_alphanumeric() || c == '_')
}

/// Boundary-aware substring check used for unparseable nPL and SQL fallback scanning.
pub(crate) fn raw_text_contains_token(haystack: &str, needle: &str, case_sensitive: bool) -> bool {
    if needle.is_empty() {
        return false;
    }
    let (h, n): (std::borrow::Cow<'_, str>, std::borrow::Cow<'_, str>) = if case_sensitive {
        (haystack.into(), needle.into())
    } else {
        (
            haystack.to_ascii_lowercase().into(),
            needle.to_ascii_lowercase().into(),
        )
    };
    let h_str = h.as_ref();
    let n_str = n.as_ref();
    let mut search_from = 0usize;
    while let Some(rel) = h_str[search_from..].find(n_str) {
        let start = search_from + rel;
        let end = start + n_str.len();
        let before_ok = h_str[..start]
            .chars()
            .next_back()
            .is_none_or(is_ident_boundary_char);
        let after_ok = h_str[end..].chars().next().is_none_or(is_ident_boundary_char);
        if before_ok && after_ok {
            return true;
        }
        let step = h_str[start..]
            .chars()
            .next()
            .map(char::len_utf8)
            .unwrap_or(1);
        search_from = start + step;
    }
    false
}

/// Check whether raw query or SQL text references a field path (including
/// ClickHouse JSON extraction forms like `unmapped."SrcZone"` or `JSONExtract(..., 'SrcZone')`).
fn raw_text_references_field(raw_text: &str, field: &str) -> bool {
    let norm = normalize_impact_field_path(field);
    if norm.is_empty() {
        return false;
    }
    let is_unmapped = norm.starts_with("unmapped.");
    if raw_text_contains_token(raw_text, &norm, is_unmapped) {
        return true;
    }
    if let Some(rest) = norm.strip_prefix("unmapped.") {
        // Legacy `ext.<rest>` spelling.
        if raw_text_contains_token(raw_text, &format!("ext.{rest}"), true) {
            return true;
        }
        // SQL ClickHouse forms: `unmapped."Key"` / `unmapped.'Key'` / `JSONExtract(unmapped, 'Key')`.
        let lower_raw = raw_text.to_ascii_lowercase();
        if lower_raw.contains("unmapped") {
            let quoted_seg = rest
                .split('.')
                .map(|s| format!("\"{s}\""))
                .collect::<Vec<_>>()
                .join(".");
            if raw_text.contains(&format!("unmapped.{quoted_seg}")) {
                return true;
            }
            if let Some(leaf) = rest.rsplit('.').next() {
                if raw_text.contains(&format!("'{leaf}'")) || raw_text.contains(&format!("\"{leaf}\""))
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Check whether raw query or SQL text filters on a breaking `class_uid` literal.
fn raw_text_references_breaking_class(raw_text: &str, breaking_classes: &BTreeSet<u32>) -> bool {
    if breaking_classes.is_empty() || !raw_text_contains_token(raw_text, "class_uid", false) {
        return false;
    }
    breaking_classes
        .iter()
        .any(|uid| raw_text_contains_token(raw_text, &uid.to_string(), true))
}

/// Returns `true` when an nPL query targets the `logs` dataset (either default or `dataset=logs`).
pub(crate) fn query_targets_logs_dataset(query: &str) -> bool {
    let trimmed = query.trim_start();
    if let Some(rest) = trimmed
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case("dataset="))
        .map(|_| &trimmed[8..])
    {
        let name_len = rest
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(rest.len());
        let name = &rest[..name_len];
        if let Some(ds) = Dataset::from_selector_strict(name) {
            return ds == Dataset::Logs;
        }
    }
    true
}

/// Substitute bare dashboard template variables (`$var_name` and `${var_name}`)
/// outside quoted string literals, comments, and regex literals with the safe
/// quoted placeholder `"__var__"` so `parse_query` can statically analyze
/// dashboard panels without failing on template syntax (`R2-P2`).
pub(crate) fn substitute_dashboard_template_vars(query: &str) -> String {
    if !query.contains('$') {
        return query.to_string();
    }

    let mut out = String::with_capacity(query.len() + 16);
    let mut i = 0usize;
    let len = query.len();
    let mut prev_ws_or_start = true;
    let mut after_eq_op = false;

    while i < len {
        let rem = &query[i..];
        let ch = rem.chars().next().unwrap();

        if ch.is_whitespace() {
            out.push(ch);
            i += ch.len_utf8();
            prev_ws_or_start = true;
            continue;
        }

        // Line / block comments.
        if ch == '/' && prev_ws_or_start {
            if rem.starts_with("//") {
                let end = rem.find(['\n', '\r']).unwrap_or(rem.len());
                out.push_str(&rem[..end]);
                i += end;
                prev_ws_or_start = false;
                continue;
            }
            if rem.starts_with("/*") {
                let end = rem[2..]
                    .find("*/")
                    .map(|idx| 2 + idx + 2)
                    .unwrap_or(rem.len());
                out.push_str(&rem[..end]);
                i += end;
                prev_ws_or_start = false;
                continue;
            }
        }

        // Quoted string literals (nPL literal-backslash semantics).
        if ch == '"' || ch == '\'' {
            let end = rem[1..]
                .find(ch)
                .map(|idx| 1 + idx + 1)
                .unwrap_or(rem.len());
            out.push_str(&rem[..end]);
            i += end;
            prev_ws_or_start = false;
            after_eq_op = false;
            continue;
        }

        // Regex literals following `=`, `==`, `!=`, `=~`, `!~`.
        if ch == '/' && after_eq_op && !rem.starts_with("//") && !rem.starts_with("/*") {
            let mut chars = rem[1..].char_indices();
            let mut regex_end = None;
            while let Some((idx, c)) = chars.next() {
                match c {
                    '\\' => {
                        if chars.next().is_none() {
                            break;
                        }
                    }
                    '\n' | '\r' => break,
                    '/' => {
                        regex_end = Some(1 + idx + 1);
                        break;
                    }
                    _ => {}
                }
            }
            if let Some(end) = regex_end {
                out.push_str(&rem[..end]);
                i += end;
                prev_ws_or_start = false;
                after_eq_op = false;
                continue;
            }
        }

        // Bare `$var_name` or `${var_name}` template variable.
        if ch == '$' {
            let after_dollar = &rem[1..];
            if let Some(after_brace) = after_dollar.strip_prefix('{') {
                let mut chars = after_brace.chars();
                if let Some(first) = chars.next() {
                    if first.is_ascii_alphabetic() || first == '_' {
                        let name_len = 1 + after_brace[1..]
                            .bytes()
                            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                            .count();
                        if after_brace[name_len..].starts_with('}') {
                            out.push('"');
                            out.push_str(DASHBOARD_TEMPLATE_VAR_PLACEHOLDER);
                            out.push('"');
                            i += 1 + 1 + name_len + 1;
                            prev_ws_or_start = false;
                            after_eq_op = false;
                            continue;
                        }
                    }
                }
            } else if let Some(first) = after_dollar.chars().next() {
                if first.is_ascii_alphabetic() || first == '_' {
                    let name_len = 1 + after_dollar[1..]
                        .bytes()
                        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                        .count();
                    out.push('"');
                    out.push_str(DASHBOARD_TEMPLATE_VAR_PLACEHOLDER);
                    out.push('"');
                    i += 1 + name_len;
                    prev_ws_or_start = false;
                    after_eq_op = false;
                    continue;
                }
            }
        }

        if rem.starts_with("==")
            || rem.starts_with("!=")
            || rem.starts_with("=~")
            || rem.starts_with("!~")
        {
            out.push_str(&rem[..2]);
            i += 2;
            prev_ws_or_start = false;
            after_eq_op = true;
            continue;
        }
        if ch == '=' {
            out.push('=');
            i += 1;
            prev_ws_or_start = false;
            after_eq_op = true;
            continue;
        }

        out.push(ch);
        i += ch.len_utf8();
        prev_ws_or_start = false;
        after_eq_op = false;
    }

    out
}

fn contains_dashboard_template_var_token(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            let next = bytes.get(i + 1).copied();
            if next.is_some_and(|b| b.is_ascii_alphabetic() || b == b'_') {
                return true;
            }
            if next == Some(b'{')
                && bytes
                    .get(i + 2)
                    .copied()
                    .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Remove the synthetic `__var__` placeholder AND quoted `$var` / `${var}`
/// dashboard template tokens from `source_types` / `excluded_source_types` so
/// dashboard queries like `source_type=$env` or `metadata.log_source="$source"`
/// are treated as dynamically unscoped rather than scoped to a literal slug.
fn strip_template_var_source_placeholders(refs: &mut QueryFieldRefs) {
    refs.source_types.retain(|s| {
        s != DASHBOARD_TEMPLATE_VAR_PLACEHOLDER && !contains_dashboard_template_var_token(s)
    });
    refs.excluded_source_types.retain(|s| {
        s != DASHBOARD_TEMPLATE_VAR_PLACEHOLDER && !contains_dashboard_template_var_token(s)
    });
    for sub in &mut refs.subsearches {
        strip_template_var_source_placeholders(sub);
    }
}

fn collect_scoped_node_hits(
    node: &QueryFieldRefs,
    extra_fields: &BTreeSet<String>,
    parser_slugs: &[String],
    sets: &DiffClassificationSets,
    breaking_hits: &mut BTreeSet<String>,
    beneficial_hits: &mut BTreeSet<String>,
) {
    let contradicts_sources = query_node_contradicts_parser_sources(node, parser_slugs);
    let extra_hits_breaking = !contradicts_sources
        && extra_fields.iter().any(|ef| {
            sets.breaking_fields
                .iter()
                .any(|bf| field_paths_match(ef, bf))
        });
    let class_uids_exhaustive = !sets.has_dynamic_class_uid;

    let node_in_scope = query_node_matches_parser_scopes_with_breaking(
        node,
        parser_slugs,
        &sets.all_old_class_uids,
        &sets.all_new_class_uids,
        &sets.breaking_fields,
        &sets.tracked_diff_fields,
        class_uids_exhaustive,
    ) || extra_hits_breaking
        || (node.source_types.is_empty()
            && !contradicts_sources
            && (node.class_scope_unconstrained
                || node.class_uids.is_empty()
                || !class_uids_exhaustive
                || (sets.all_old_class_uids.is_empty() && sets.all_new_class_uids.is_empty())
                || node.class_uids.iter().any(|uid| {
                    sets.all_old_class_uids.contains(uid) || sets.all_new_class_uids.contains(uid)
                }))
            && extra_fields.iter().any(|ef| {
                sets.tracked_diff_fields
                    .iter()
                    .any(|tf| field_paths_match(ef, tf))
            }));

    if node_in_scope {
        let mut combined_fields: BTreeSet<String> = node.referenced_fields.clone();
        combined_fields.extend(extra_fields.iter().cloned());

        for bf in &sets.breaking_fields {
            if combined_fields.iter().any(|rf| field_paths_match(rf, bf)) {
                breaking_hits.insert(bf.clone());
            }
        }
        if node
            .class_uids
            .iter()
            .any(|uid| sets.breaking_old_class_uids.contains(uid))
        {
            breaking_hits.insert("class_uid".to_string());
        }

        for af in &sets.added_fields {
            if combined_fields.iter().any(|rf| field_paths_match(rf, af)) {
                beneficial_hits.insert(af.clone());
            }
        }
        if node
            .class_uids
            .iter()
            .any(|uid| sets.recovery_new_class_uids.contains(uid))
        {
            beneficial_hits.insert("class_uid".to_string());
        }
    }

    // Evaluate each nested log-dataset subsearch with its own independent scope (P1-9).
    let empty_extra = BTreeSet::new();
    for sub in &node.subsearches {
        collect_scoped_node_hits(
            sub,
            &empty_extra,
            parser_slugs,
            sets,
            breaking_hits,
            beneficial_hits,
        );
    }
}

/// Classify a single nPL query (plus optional auxiliary fields like hunt `required_fields`
/// or `scorer.field`) against a parser's `source_type` and diff.
pub(crate) fn classify_query_impact(
    query: &str,
    extra_fields: &[String],
    declared_sources: &[String],
    parser_source_type: &str,
    sets: &DiffClassificationSets,
) -> Option<ImpactClassification> {
    classify_query_impact_inner(
        query,
        extra_fields,
        declared_sources,
        parser_source_type,
        sets,
        false,
    )
}

/// Classify a dashboard panel nPL query, substituting bare `$var_name` /
/// `${var_name}` template variables before parsing (`R2-P2`).
pub(crate) fn classify_dashboard_query_impact(
    query: &str,
    extra_fields: &[String],
    declared_sources: &[String],
    parser_source_type: &str,
    sets: &DiffClassificationSets,
) -> Option<ImpactClassification> {
    classify_query_impact_inner(
        query,
        extra_fields,
        declared_sources,
        parser_source_type,
        sets,
        true,
    )
}

fn classify_query_impact_inner(
    query: &str,
    extra_fields: &[String],
    declared_sources: &[String],
    parser_source_type: &str,
    sets: &DiffClassificationSets,
    substitute_template_vars: bool,
) -> Option<ImpactClassification> {
    if sets.is_empty() || !query_targets_logs_dataset(query) {
        return None;
    }
    let parser_slugs = build_parser_source_slugs(parser_source_type, sets, None, &[]);
    if !explicit_sources_allow(declared_sources, &parser_slugs) {
        return None;
    }

    let mut refs = if substitute_template_vars {
        let substituted = substitute_dashboard_template_vars(query);
        let mut r = extract_query_field_refs(&substituted);
        strip_template_var_source_placeholders(&mut r);
        r
    } else {
        extract_query_field_refs(query)
    };
    let _ = &mut refs;

    let mut normalized_extra: BTreeSet<String> = BTreeSet::new();
    for f in extra_fields {
        let norm = normalize_impact_field_path(f);
        if !norm.is_empty() {
            normalized_extra.insert(norm);
        }
    }

    // P1-8 / R2-P2: Never silently drop unparseable queries, AND only count an
    // unparseable item toward forcing `StageForReview` (`needs_review = true`)
    // when its raw text hits a tracked breaking field, breaking `class_uid`,
    // parser slug, or explicitly bound declared source!
    if !refs.parsed_ok {
        let mut breaking_hits = BTreeSet::new();
        for bf in &sets.breaking_fields {
            if raw_text_references_field(query, bf)
                || normalized_extra.iter().any(|ef| field_paths_match(ef, bf))
            {
                breaking_hits.insert(bf.clone());
            }
        }
        if raw_text_references_breaking_class(query, &sets.breaking_old_class_uids) {
            breaking_hits.insert("class_uid".to_string());
        }
        let mentions_slug = parser_slugs
            .iter()
            .any(|slug| raw_text_contains_token(query, slug, false));
        let explicit_source_matched = declared_sources.iter().any(|s| !s.trim().is_empty());

        if !breaking_hits.is_empty() || mentions_slug || explicit_source_matched {
            if breaking_hits.is_empty() {
                breaking_hits.insert("<unparseable_query>".to_string());
            }
            return Some(ImpactClassification {
                severity: "breaking",
                affected_fields: breaking_hits.into_iter().collect(),
                needs_review: true,
                needs_review_reason: Some("query_parse_failed"),
            });
        }
        return Some(ImpactClassification {
            severity: "informational",
            affected_fields: vec!["<unparseable_query>".to_string()],
            needs_review: false,
            needs_review_reason: Some("query_parse_failed"),
        });
    }

    let mut breaking_hits = BTreeSet::new();
    let mut beneficial_hits = BTreeSet::new();
    collect_scoped_node_hits(
        &refs,
        &normalized_extra,
        &parser_slugs,
        sets,
        &mut breaking_hits,
        &mut beneficial_hits,
    );

    // 1. Breaking check takes strict precedence.
    if !breaking_hits.is_empty() {
        return Some(ImpactClassification {
            severity: "breaking",
            affected_fields: breaking_hits.into_iter().collect(),
            needs_review: false,
            needs_review_reason: None,
        });
    }

    // 2. Beneficial check (newly populated field or Base Event 0 -> X recovery).
    if !beneficial_hits.is_empty() {
        return Some(ImpactClassification {
            severity: "beneficial",
            affected_fields: beneficial_hits.into_iter().collect(),
            needs_review: false,
            needs_review_reason: None,
        });
    }

    None
}

/// Classify a SQL-mode dashboard panel or SQL hunt pivot (P1-8 / P2).
/// Flags `breaking` + `needs_review = true` whenever the SQL text or auxiliary
/// fields reference any removed/moved/type-changed field or breaking `class_uid`.
pub(crate) fn classify_sql_query_impact(
    sql_query: &str,
    extra_fields: &[String],
    declared_sources: &[String],
    parser_source_type: &str,
    sets: &DiffClassificationSets,
) -> Option<ImpactClassification> {
    if sets.is_empty() || sql_query.trim().is_empty() {
        return None;
    }
    let parser_slugs = build_parser_source_slugs(parser_source_type, sets, None, &[]);
    if !explicit_sources_allow(declared_sources, &parser_slugs) {
        return None;
    }

    let normalized_extra: BTreeSet<String> = extra_fields
        .iter()
        .map(|f| normalize_impact_field_path(f))
        .filter(|f| !f.is_empty())
        .collect();

    let mut breaking_hits = BTreeSet::new();
    for bf in &sets.breaking_fields {
        if raw_text_references_field(sql_query, bf)
            || normalized_extra.iter().any(|ef| field_paths_match(ef, bf))
        {
            breaking_hits.insert(bf.clone());
        }
    }
    if raw_text_references_breaking_class(sql_query, &sets.breaking_old_class_uids) {
        breaking_hits.insert("class_uid".to_string());
    }

    if !breaking_hits.is_empty() {
        return Some(ImpactClassification {
            severity: "breaking",
            affected_fields: breaking_hits.into_iter().collect(),
            needs_review: true,
            needs_review_reason: Some("sql_query"),
        });
    }
    None
}

/// Classify a hunt-level `required_fields` list directly (without a query string).
#[cfg(any(feature = "enterprise", test))]
pub(crate) fn classify_required_fields_impact(
    required_fields: &[String],
    declared_sources: &[String],
    parser_source_type: &str,
    sets: &DiffClassificationSets,
) -> Option<ImpactClassification> {
    if sets.is_empty() || required_fields.is_empty() {
        return None;
    }
    let parser_slugs = build_parser_source_slugs(parser_source_type, sets, None, &[]);
    if !explicit_sources_allow(declared_sources, &parser_slugs) {
        return None;
    }
    let normalized: BTreeSet<String> = required_fields
        .iter()
        .map(|f| normalize_impact_field_path(f))
        .filter(|f| !f.is_empty())
        .collect();

    let breaking_hits: Vec<String> = sets
        .breaking_fields
        .iter()
        .filter(|bf| normalized.iter().any(|nf| field_paths_match(nf, bf)))
        .cloned()
        .collect();
    if !breaking_hits.is_empty() {
        return Some(ImpactClassification {
            severity: "breaking",
            affected_fields: breaking_hits,
            needs_review: false,
            needs_review_reason: None,
        });
    }

    let beneficial_hits: Vec<String> = sets
        .added_fields
        .iter()
        .filter(|af| normalized.iter().any(|nf| field_paths_match(nf, af)))
        .cloned()
        .collect();
    if !beneficial_hits.is_empty() {
        return Some(ImpactClassification {
            severity: "beneficial",
            affected_fields: beneficial_hits,
            needs_review: false,
            needs_review_reason: None,
        });
    }

    None
}

fn is_pg_undefined_table(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|d| d.code())
        .as_deref()
        == Some("42P01")
}

fn is_pg_undefined_column(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|d| d.code())
        .as_deref()
        == Some("42703")
}

/// Generic transport names on `log_sources.source_type` that must never be
/// treated as vendor-specific parser slugs.
const GENERIC_TRANSPORT_SOURCE_TYPES: &[&str] = &[
    "routed",
    "file",
    "syslog",
    "http",
    "kafka",
    "aws_s3",
    "azure_blob",
    "splunk_hec",
    "hec",
    "otlp",
    "tcp",
    "udp",
    "webhook",
    "unknown",
    "generic",
    "default",
    "raw",
];

fn is_generic_transport_slug(slug: &str) -> bool {
    let lower = slug.trim().to_ascii_lowercase();
    lower.is_empty() || GENERIC_TRANSPORT_SOURCE_TYPES.contains(&lower.as_str())
}

/// Collect `source_hint` and bound `log_sources` slugs (`match_values`, route
/// keys, names, non-transport `source_type`) from PostgreSQL so queries scoped
/// to any alias routed to this parser are matched (`R2-P2`).
async fn resolve_bound_parser_source_slugs(
    pool: &PgPool,
    tenant_id: &str,
    parser_name: Option<&str>,
    source_type: &str,
    source_hint: Option<&str>,
    sets: &DiffClassificationSets,
) -> (Option<String>, Vec<String>) {
    let mut resolved_hint = source_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let mut bound_slugs: BTreeSet<String> = BTreeSet::new();

    if let Some(pname) = parser_name.map(str::trim).filter(|s| !s.is_empty()) {
        push_normalized_slug(&mut bound_slugs, pname);

        // 1. Follow `forged_parsers.log_source_id -> log_sources` and `forged_parsers.source_hint`.
        let fp_res = sqlx::query(
            r#"
            SELECT fp.source_hint,
                   ls.name AS ls_name,
                   ls.source_type AS ls_source_type,
                   ls.match_values AS ls_match_values
            FROM forged_parsers fp
            LEFT JOIN log_sources ls ON ls.id = fp.log_source_id
            WHERE fp.tenant_id = $1
              AND LOWER(fp.name) = LOWER($2)
            LIMIT 1
            "#,
        )
        .bind(tenant_id)
        .bind(pname)
        .fetch_optional(pool)
        .await;

        if let Ok(Some(row)) = fp_res {
            if let Ok(Some(fp_hint)) = row.try_get::<Option<String>, _>("source_hint") {
                let trimmed = fp_hint.trim();
                if !trimmed.is_empty() {
                    if resolved_hint.is_none() {
                        resolved_hint = Some(trimmed.to_string());
                    }
                    push_normalized_slug(&mut bound_slugs, trimmed);
                }
            }
            let ls_name: Option<String> = row.try_get("ls_name").ok().flatten();
            let ls_source_type: Option<String> = row.try_get("ls_source_type").ok().flatten();
            let ls_match_values: Option<Vec<String>> =
                row.try_get("ls_match_values").ok().flatten();
            if let Some(ref vals) = ls_match_values {
                for v in vals {
                    push_normalized_slug(&mut bound_slugs, v);
                }
            }
            if let Some(ref name) = ls_name {
                let rk = nanosiem_core::ingest_tokens::route_key(
                    ls_match_values.as_deref(),
                    name,
                );
                if !is_generic_transport_slug(&rk) {
                    push_normalized_slug(&mut bound_slugs, &rk);
                }
                if !is_generic_transport_slug(name) {
                    push_normalized_slug(&mut bound_slugs, name);
                }
            }
            if let Some(ref st) = ls_source_type {
                if !is_generic_transport_slug(st) {
                    push_normalized_slug(&mut bound_slugs, st);
                }
            }
        }
    }

    // 2. Discover any additional `log_sources` aliases matching our non-generic seed keys.
    let mut seed_keys: BTreeSet<String> = BTreeSet::new();
    for raw in build_parser_source_slugs(
        source_type,
        sets,
        resolved_hint.as_deref(),
        &bound_slugs.iter().cloned().collect::<Vec<_>>(),
    ) {
        if !is_generic_transport_slug(&raw) {
            seed_keys.insert(raw);
        }
    }

    if !seed_keys.is_empty() {
        let seed_vec: Vec<String> = seed_keys.into_iter().collect();
        let ls_rows = sqlx::query(
            r#"
            SELECT name, source_type, match_values
            FROM log_sources
            WHERE COALESCE(kind, 'log') <> 'enrichment'
              AND (
                  LOWER(name) = ANY($1)
                  OR (LOWER(source_type) = ANY($1))
                  OR EXISTS (
                      SELECT 1
                      FROM unnest(COALESCE(match_values, ARRAY[]::text[])) AS mv
                      WHERE LOWER(mv) = ANY($1)
                  )
              )
            LIMIT 25
            "#,
        )
        .bind(&seed_vec)
        .fetch_all(pool)
        .await;

        if let Ok(rows) = ls_rows {
            for row in rows {
                let ls_name: String = row.try_get("name").unwrap_or_default();
                let ls_source_type: String = row.try_get("source_type").unwrap_or_default();
                let ls_match_values: Option<Vec<String>> =
                    row.try_get("match_values").ok().flatten();
                if let Some(ref vals) = ls_match_values {
                    for v in vals {
                        if !is_generic_transport_slug(v) {
                            push_normalized_slug(&mut bound_slugs, v);
                        }
                    }
                }
                if !ls_name.trim().is_empty() {
                    let rk = nanosiem_core::ingest_tokens::route_key(
                        ls_match_values.as_deref(),
                        &ls_name,
                    );
                    if !is_generic_transport_slug(&rk) {
                        push_normalized_slug(&mut bound_slugs, &rk);
                    }
                }
                if !is_generic_transport_slug(&ls_source_type) {
                    push_normalized_slug(&mut bound_slugs, &ls_source_type);
                }
            }
        }
    }

    (resolved_hint, bound_slugs.into_iter().collect())
}

/// Scan all 5 downstream content surfaces in PostgreSQL for queries affected by
/// a parser schema diff on `source_type`.
pub async fn scan_downstream_impact(
    state: &AppState,
    tenant_id: &str,
    source_type: &str,
    diff: &EtchFieldDiff,
) -> Result<Vec<DraftImpactItem>, ApiError> {
    scan_downstream_impact_with_context(state, tenant_id, None, source_type, None, diff).await
}

/// Scan all 5 downstream content surfaces in PostgreSQL, incorporating optional
/// `parser_name`, `source_hint`, and bound `log_sources` slugs (`R2-P2`).
pub(crate) async fn scan_downstream_impact_with_context(
    state: &AppState,
    tenant_id: &str,
    parser_name: Option<&str>,
    source_type: &str,
    source_hint: Option<&str>,
    diff: &EtchFieldDiff,
) -> Result<Vec<DraftImpactItem>, ApiError> {
    let base_sets = DiffClassificationSets::from_diff(diff);
    if base_sets.is_empty() {
        return Ok(Vec::new());
    }
    let (resolved_hint, bound_slugs) = resolve_bound_parser_source_slugs(
        &state.pool,
        tenant_id,
        parser_name,
        source_type,
        source_hint,
        &base_sets,
    )
    .await;
    let sets = base_sets.with_source_context(resolved_hint, bound_slugs);

    let mut items = Vec::new();
    scan_detection_rules(state, source_type, &sets, &mut items).await?;

    #[cfg(feature = "enterprise")]
    scan_hunts(state, source_type, &sets, &mut items).await?;

    scan_dashboards(state, source_type, &sets, &mut items).await?;
    scan_saved_searches(state, source_type, &sets, &mut items).await?;
    scan_reports(state, tenant_id, source_type, &sets, &mut items).await?;

    Ok(items)
}

async fn scan_detection_rules(
    state: &AppState,
    source_type: &str,
    sets: &DiffClassificationSets,
    out: &mut Vec<DraftImpactItem>,
) -> Result<(), ApiError> {
    let rows = match sqlx::query(
        r#"
        SELECT id, name, query, detection_mode, updated_at
        FROM detection_rules
        WHERE archived = false
          AND COALESCE(dataset, 'logs') = 'logs'
        ORDER BY name ASC
        "#,
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) if is_pg_undefined_table(&e) => return Ok(()),
        Err(e) => {
            return Err(ApiError::DatabaseError(format!(
                "failed scanning detection_rules for parser impact: {e}"
            )))
        }
    };

    for row in rows {
        let id: Uuid = row.get("id");
        let name: String = row.get("name");
        let query: String = row.get("query");
        let detection_mode: String = row.get("detection_mode");
        let updated_at: Option<DateTime<Utc>> = row.try_get("updated_at").ok().flatten();

        if let Some(hit) = classify_query_impact(&query, &[], &[], source_type, sets) {
            out.push(DraftImpactItem {
                object_type: "detection_rule".to_string(),
                object_id: id,
                sub_object_id: String::new(),
                object_name: name,
                owner_id: None,
                impact_severity: hit.severity.to_string(),
                affected_fields: hit.affected_fields,
                original_query: query,
                original_meta_json: Some(json!({
                    "detection_mode": detection_mode,
                    "updated_at": updated_at,
                    "needs_review": hit.needs_review,
                    "needs_review_reason": hit.needs_review_reason,
                })),
                needs_review: hit.needs_review,
            });
        }
    }

    Ok(())
}

#[cfg(any(feature = "enterprise", test))]
fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Build a `needs_review = true` [`DraftImpactItem`] for a hunt whose `pivots`
/// JSON failed deserialization when the hunt's declared sources allow this
/// parser (`R2-P2`).
#[cfg(any(feature = "enterprise", test))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_malformed_hunt_pivots_draft(
    playbook_id: Uuid,
    title: &str,
    owner_id: Option<Uuid>,
    required_source_types: &[String],
    pivots_json: &Value,
    parse_error: &str,
    edited_at: Option<DateTime<Utc>>,
    source_type: &str,
    sets: &DiffClassificationSets,
) -> Option<DraftImpactItem> {
    let parser_slugs = build_parser_source_slugs(source_type, sets, None, &[]);
    if !explicit_sources_allow(required_source_types, &parser_slugs) {
        return None;
    }
    let raw_json = serde_json::to_string(pivots_json).unwrap_or_default();
    let mut affected = BTreeSet::new();
    for bf in &sets.breaking_fields {
        if raw_text_references_field(&raw_json, bf) {
            affected.insert(bf.clone());
        }
    }
    if raw_text_references_breaking_class(&raw_json, &sets.breaking_old_class_uids) {
        affected.insert("class_uid".to_string());
    }
    if affected.is_empty() {
        affected.insert("<malformed_hunt_pivots>".to_string());
    }
    Some(DraftImpactItem {
        object_type: "hunt".to_string(),
        object_id: playbook_id,
        sub_object_id: "pivots".to_string(),
        object_name: format!("{title} / pivots"),
        owner_id,
        impact_severity: "breaking".to_string(),
        affected_fields: affected.into_iter().collect(),
        original_query: truncate_utf8_prefix(&raw_json, 4096),
        original_meta_json: Some(json!({
            "kind": "malformed_pivots",
            "parse_error": parse_error,
            "edited_at": edited_at,
            "needs_review": true,
            "needs_review_reason": "malformed_hunt_pivots",
        })),
        needs_review: true,
    })
}

/// Deserialize a hunt's `pivots` JSON column, returning `Ok(pivots)` when empty
/// or valid, or `Err(Some(DraftImpactItem))` with `needs_review = true` when
/// the JSON is malformed and the hunt's declared sources allow this parser (`R2-P2`).
#[cfg(feature = "enterprise")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_hunt_pivots_or_flag_malformed(
    playbook_id: Uuid,
    title: &str,
    owner_id: Option<Uuid>,
    required_source_types: &[String],
    pivots_json: Value,
    edited_at: Option<DateTime<Utc>>,
    source_type: &str,
    sets: &DiffClassificationSets,
) -> Result<Vec<nanosiem_core::hunts::playbook::HuntPivot>, Option<DraftImpactItem>> {
    if pivots_json.is_null() || pivots_json.as_array().is_some_and(Vec::is_empty) {
        return Ok(Vec::new());
    }
    match serde_json::from_value::<Vec<nanosiem_core::hunts::playbook::HuntPivot>>(
        pivots_json.clone(),
    ) {
        Ok(pivots) => Ok(pivots),
        Err(err) => Err(build_malformed_hunt_pivots_draft(
            playbook_id,
            title,
            owner_id,
            required_source_types,
            &pivots_json,
            &err.to_string(),
            edited_at,
            source_type,
            sets,
        )),
    }
}

#[cfg(feature = "enterprise")]
async fn scan_hunts(
    state: &AppState,
    source_type: &str,
    sets: &DiffClassificationSets,
    out: &mut Vec<DraftImpactItem>,
) -> Result<(), ApiError> {
    use nanosiem_core::hunts::playbook::PivotDataset;

    let rows = match sqlx::query(
        r#"
        SELECT p.id AS playbook_id,
               p.title,
               p.created_by,
               h.sweep_query,
               h.required_source_types,
               h.required_fields,
               h.pivots,
               h.edited_at
        FROM hunt_specs h
        JOIN playbooks p ON p.id = h.playbook_id AND p.kind = 'hunt'
        WHERE p.status <> 'archived'
        ORDER BY p.title ASC
        "#,
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) if is_pg_undefined_table(&e) || is_pg_undefined_column(&e) => return Ok(()),
        Err(e) => {
            return Err(ApiError::DatabaseError(format!(
                "failed scanning hunts for parser impact: {e}"
            )))
        }
    };

    for row in rows {
        let playbook_id: Uuid = row.get("playbook_id");
        let title: String = row.get("title");
        let owner_id: Option<Uuid> = row.try_get("created_by").ok().flatten();
        let sweep_query: String = row.try_get("sweep_query").unwrap_or_default();
        let required_source_types: Vec<String> =
            row.try_get("required_source_types").unwrap_or_default();
        let required_fields: Vec<String> = row.try_get("required_fields").unwrap_or_default();
        let pivots_json: Value = row.try_get("pivots").unwrap_or_else(|_| Value::Array(vec![]));
        let edited_at: Option<DateTime<Utc>> = row.try_get("edited_at").ok().flatten();

        // 1. Hunt-level required_fields check.
        if let Some(hit) = classify_required_fields_impact(
            &required_fields,
            &required_source_types,
            source_type,
            sets,
        ) {
            out.push(DraftImpactItem {
                object_type: "hunt".to_string(),
                object_id: playbook_id,
                sub_object_id: "required_fields".to_string(),
                object_name: format!("{title} / required_fields"),
                owner_id,
                impact_severity: hit.severity.to_string(),
                affected_fields: hit.affected_fields,
                original_query: required_fields.join(", "),
                original_meta_json: Some(json!({
                    "kind": "hunt_required_fields",
                    "required_fields": required_fields,
                    "edited_at": edited_at,
                })),
                needs_review: hit.needs_review,
            });
        }

        // 2. Structured pivots (v2) or legacy sweep_query (v1).
        // R2-P2: Never silently swallow malformed `pivots` JSON; emit a `needs_review` item!
        let pivots = match parse_hunt_pivots_or_flag_malformed(
            playbook_id,
            &title,
            owner_id,
            &required_source_types,
            pivots_json,
            edited_at,
            source_type,
            sets,
        ) {
            Ok(p) => p,
            Err(Some(item)) => {
                out.push(item);
                Vec::new()
            }
            Err(None) => Vec::new(),
        };
        if !pivots.is_empty() {
            for pivot in pivots {
                if pivot.dataset != PivotDataset::Events {
                    continue;
                }
                let effective_sources: &[String] = if !pivot.sources.is_empty() {
                    &pivot.sources
                } else {
                    &required_source_types
                };
                let mut extra_fields = pivot.required_fields.clone();
                if let Some(ref scorer) = pivot.scorer {
                    if !scorer.field.trim().is_empty() {
                        extra_fields.push(scorer.field.clone());
                    }
                }
                let hit_opt = if pivot.is_sql() {
                    classify_sql_query_impact(
                        &pivot.query,
                        &extra_fields,
                        effective_sources,
                        source_type,
                        sets,
                    )
                } else {
                    classify_query_impact(
                        &pivot.query,
                        &extra_fields,
                        effective_sources,
                        source_type,
                        sets,
                    )
                };
                if let Some(hit) = hit_opt {
                    out.push(DraftImpactItem {
                        object_type: "hunt".to_string(),
                        object_id: playbook_id,
                        sub_object_id: pivot.name.clone(),
                        object_name: format!("{title} / {}", pivot.name),
                        owner_id,
                        impact_severity: hit.severity.to_string(),
                        affected_fields: hit.affected_fields,
                        original_query: pivot.query.clone(),
                        original_meta_json: Some(json!({
                            "kind": "pivot",
                            "pivot_name": pivot.name,
                            "is_sql": pivot.is_sql(),
                            "scorer_field": pivot.scorer.as_ref().map(|s| &s.field),
                            "required_fields": pivot.required_fields,
                            "edited_at": edited_at,
                            "needs_review": hit.needs_review,
                            "needs_review_reason": hit.needs_review_reason,
                        })),
                        needs_review: hit.needs_review,
                    });
                }
            }
        } else if !sweep_query.trim().is_empty() {
            if let Some(hit) = classify_query_impact(
                &sweep_query,
                &[],
                &required_source_types,
                source_type,
                sets,
            ) {
                out.push(DraftImpactItem {
                    object_type: "hunt".to_string(),
                    object_id: playbook_id,
                    sub_object_id: "sweep".to_string(),
                    object_name: format!("{title} / sweep"),
                    owner_id,
                    impact_severity: hit.severity.to_string(),
                    affected_fields: hit.affected_fields,
                    original_query: sweep_query,
                    original_meta_json: Some(json!({
                        "kind": "sweep",
                        "edited_at": edited_at,
                        "needs_review": hit.needs_review,
                        "needs_review_reason": hit.needs_review_reason,
                    })),
                    needs_review: hit.needs_review,
                });
            }
        }
    }

    Ok(())
}

async fn scan_dashboards(
    state: &AppState,
    source_type: &str,
    sets: &DiffClassificationSets,
    out: &mut Vec<DraftImpactItem>,
) -> Result<(), ApiError> {
    let rows = match sqlx::query(
        r#"
        SELECT id, name, panels, owner_id, updated_at
        FROM dashboards
        ORDER BY name ASC
        "#,
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) if is_pg_undefined_table(&e) => return Ok(()),
        Err(e) => {
            return Err(ApiError::DatabaseError(format!(
                "failed scanning dashboards for parser impact: {e}"
            )))
        }
    };

    for row in rows {
        let id: Uuid = row.get("id");
        let name: String = row.get("name");
        let panels: Value = row.get("panels");
        let owner_id: Option<Uuid> = row.try_get("owner_id").ok().flatten();
        let updated_at: Option<DateTime<Utc>> = row.try_get("updated_at").ok().flatten();

        let Some(arr) = panels.as_array() else {
            continue;
        };

        for panel in arr {
            let Some(obj) = panel.as_object() else {
                continue;
            };
            let query_mode = obj
                .get("queryMode")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let is_sql = query_mode.eq_ignore_ascii_case("sql");
            let viz_type = obj
                .get("visualizationType")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if viz_type.eq_ignore_ascii_case("obs_metric") {
                continue;
            }
            let Some(query) = obj
                .get("query")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let Some(panel_id) = obj
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let panel_title = obj
                .get("title")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(panel_id);

            let hit_opt = if is_sql {
                classify_sql_query_impact(query, &[], &[], source_type, sets)
            } else {
                classify_dashboard_query_impact(query, &[], &[], source_type, sets)
            };
            if let Some(hit) = hit_opt {
                out.push(DraftImpactItem {
                    object_type: "dashboard".to_string(),
                    object_id: id,
                    sub_object_id: panel_id.to_string(),
                    object_name: format!("{name} / {panel_title}"),
                    owner_id,
                    impact_severity: hit.severity.to_string(),
                    affected_fields: hit.affected_fields,
                    original_query: query.to_string(),
                    original_meta_json: Some(json!({
                        "panel_id": panel_id,
                        "is_sql": is_sql,
                        "updated_at": updated_at,
                        "needs_review": hit.needs_review,
                        "needs_review_reason": hit.needs_review_reason,
                    })),
                    needs_review: hit.needs_review,
                });
            }
        }
    }

    Ok(())
}

async fn scan_saved_searches(
    state: &AppState,
    source_type: &str,
    sets: &DiffClassificationSets,
    out: &mut Vec<DraftImpactItem>,
) -> Result<(), ApiError> {
    let rows = match sqlx::query(
        r#"
        SELECT id, name, query, user_id, updated_at
        FROM saved_searches
        ORDER BY name ASC
        "#,
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) if is_pg_undefined_table(&e) => return Ok(()),
        Err(e) => {
            return Err(ApiError::DatabaseError(format!(
                "failed scanning saved_searches for parser impact: {e}"
            )))
        }
    };

    for row in rows {
        let id: Uuid = row.get("id");
        let name: String = row.get("name");
        let query: String = row.get("query");
        let user_id: Option<Uuid> = row.try_get("user_id").ok().flatten();
        let updated_at: Option<DateTime<Utc>> = row.try_get("updated_at").ok().flatten();

        if let Some(hit) = classify_query_impact(&query, &[], &[], source_type, sets) {
            out.push(DraftImpactItem {
                object_type: "saved_search".to_string(),
                object_id: id,
                sub_object_id: String::new(),
                object_name: name,
                owner_id: user_id,
                impact_severity: hit.severity.to_string(),
                affected_fields: hit.affected_fields,
                original_query: query,
                original_meta_json: Some(json!({
                    "updated_at": updated_at,
                    "needs_review": hit.needs_review,
                    "needs_review_reason": hit.needs_review_reason,
                })),
                needs_review: hit.needs_review,
            });
        }
    }

    Ok(())
}

async fn scan_reports(
    state: &AppState,
    tenant_id: &str,
    source_type: &str,
    sets: &DiffClassificationSets,
    out: &mut Vec<DraftImpactItem>,
) -> Result<(), ApiError> {
    let rows_res = sqlx::query(
        r#"
        SELECT id, name, source_query, owner_id, updated_at
        FROM report_definitions
        WHERE source_type = 'search'
          AND source_query IS NOT NULL
          AND (tenant_id = $1 OR (tenant_id IS NULL AND $1 = 'default'))
        ORDER BY name ASC
        "#,
    )
    .bind(tenant_id)
    .fetch_all(&state.pool)
    .await;

    let rows = match rows_res {
        Ok(r) => r,
        Err(e) if is_pg_undefined_table(&e) => return Ok(()),
        Err(e) if is_pg_undefined_column(&e) => {
            // Pre-migration-422 fallback (no tenant_id column yet).
            sqlx::query(
                r#"
                SELECT id, name, source_query, owner_id, updated_at
                FROM report_definitions
                WHERE source_type = 'search'
                  AND source_query IS NOT NULL
                ORDER BY name ASC
                "#,
            )
            .fetch_all(&state.pool)
            .await
            .map_err(|err| {
                ApiError::DatabaseError(format!(
                    "failed scanning report_definitions for parser impact: {err}"
                ))
            })?
        }
        Err(e) => {
            return Err(ApiError::DatabaseError(format!(
                "failed scanning report_definitions for parser impact: {e}"
            )))
        }
    };

    for row in rows {
        let id: Uuid = row.get("id");
        let name: String = row.get("name");
        let Some(query) = row.try_get::<Option<String>, _>("source_query").ok().flatten() else {
            continue;
        };
        if query.trim().is_empty() {
            continue;
        }
        let owner_id: Option<Uuid> = row.try_get("owner_id").ok().flatten();
        let updated_at: Option<DateTime<Utc>> = row.try_get("updated_at").ok().flatten();

        if let Some(hit) = classify_query_impact(&query, &[], &[], source_type, sets) {
            out.push(DraftImpactItem {
                object_type: "report".to_string(),
                object_id: id,
                sub_object_id: String::new(),
                object_name: name,
                owner_id,
                impact_severity: hit.severity.to_string(),
                affected_fields: hit.affected_fields,
                original_query: query,
                original_meta_json: Some(json!({
                    "updated_at": updated_at,
                    "needs_review": hit.needs_review,
                    "needs_review_reason": hit.needs_review_reason,
                })),
                needs_review: hit.needs_review,
            });
        }
    }

    Ok(())
}
