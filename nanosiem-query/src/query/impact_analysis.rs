// SPDX-License-Identifier: AGPL-3.0-or-later

//! AST-based parser impact analysis and deterministic nPL rewriting.
//!
//! Used by `nano/etch` parser change proposals to determine which saved
//! queries (detection rules, hunts, dashboards, saved searches, reports) are
//! affected by a parser schema diff and to deterministically rewrite safe
//! field/class migrations before promoting the parser revision.

use std::collections::{BTreeSet, HashSet};

use serde::{Deserialize, Serialize};

use crate::schema::{FieldResolution, OcsfProfile, SchemaProfile};

use super::ast::{
    Aggregation, BinaryOperator, Command, Comparator, EvalExpression, Query, RexMode,
    RiskScoreExpr, SearchExpr, Value,
};
use super::clickhouse_sql_gen::otel::Dataset;
use super::parser::parse_query;
use super::validation::{collect_command_output_fields, collect_derived_fields};

/// Normalize a field path for impact analysis:
/// - Trims whitespace.
/// - Maps legacy `ext.*` to `unmapped.*` and lowercases ONLY the `unmapped.` prefix,
///   preserving exact key casing inside `unmapped.*` (since JSON keys in ClickHouse /
///   NanoStore `unmapped` are case-sensitive).
/// - Lowercases canonical OCSF / non-unmapped paths.
pub fn normalize_impact_field_path(field: &str) -> String {
    let trimmed = field.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.len() > 9
        && trimmed
            .get(..9)
            .is_some_and(|p| p.eq_ignore_ascii_case("unmapped."))
    {
        return format!("unmapped.{}", &trimmed[9..]);
    }
    if trimmed.len() > 4
        && trimmed
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case("ext."))
    {
        return format!("unmapped.{}", &trimmed[4..]);
    }
    trimmed.to_ascii_lowercase()
}

fn is_dot_prefix(prefix: &str, candidate: &str) -> bool {
    candidate.len() > prefix.len()
        && candidate.as_bytes()[prefix.len()] == b'.'
        && candidate.starts_with(prefix)
}

/// Return whether two field paths match for impact analysis:
/// - Exact match (case-sensitive under `unmapped.*`, case-insensitive for canonical OCSF).
/// - Trailing wildcard prefix (`process.*` matches `process.name` and vice versa).
/// - Bidirectional dot-boundary hierarchy match (`unmapped.vendor` matches
///   `unmapped.vendor.sub_field` and vice versa, without matching `unmapped.vendor2`).
pub fn field_paths_match(a: &str, b: &str) -> bool {
    let na = normalize_impact_field_path(a);
    let nb = normalize_impact_field_path(b);
    if na.is_empty() || nb.is_empty() {
        return false;
    }
    let a_pat = na.strip_suffix(".*").unwrap_or(&na);
    let b_pat = nb.strip_suffix(".*").unwrap_or(&nb);
    if a_pat.is_empty() || b_pat.is_empty() {
        return false;
    }
    if a_pat == b_pat {
        return true;
    }
    is_dot_prefix(a_pat, b_pat) || is_dot_prefix(b_pat, a_pat)
}

/// Extracted field, scope, and output-shape metadata for an nPL query AST.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryFieldRefs {
    /// All non-meta, non-pipeline-derived field paths referenced by this query
    /// scope (preserving `unmapped.*` key casing, resolving UDM/OCSF aliases
    /// via `OcsfProfile::resolve`, and keeping trailing `.*` wildcard paths).
    /// Fields referenced *before* being overwritten/assigned by a later pipeline
    /// command are retained.
    pub referenced_fields: BTreeSet<String>,
    /// Positive literal matches on `source_type` / `metadata.log_source`
    /// (`=`, `IN (...)`) that constrain EVERY disjunction branch of this query
    /// scope, lowercased. Empty when unscoped (including when `source_type=...`
    /// only appears inside a non-exhaustive `OR` branch).
    pub source_types: BTreeSet<String>,
    /// Negated literal matches on `source_type` / `metadata.log_source`
    /// (`!=`, `NOT IN (...)`, `NOT source_type=...`), lowercased.
    pub excluded_source_types: BTreeSet<String>,
    /// Positive literal matches on `class_uid` (`=`, `IN (...)`) referenced
    /// anywhere in this query scope.
    pub class_uids: BTreeSet<u32>,
    /// `true` when `class_uid` filters do NOT constrain every disjunction branch
    /// of this query scope (e.g. `class_uid=4001 OR status_id=2`), so `class_uids`
    /// must not narrow parser scope matching.
    #[serde(default)]
    pub class_scope_unconstrained: bool,
    /// Nested log-dataset subsearches (`IN [...]`, `| append [...]`,
    /// `| join [...]`), evaluated with their own isolated scope so a subsearch's
    /// `source_type` / `class_uid` filter never leaks into the outer query.
    #[serde(default)]
    pub subsearches: Vec<QueryFieldRefs>,
    /// Projected column names from trailing `table` / `fields` / `stats ... by ...`
    /// / `timechart` / `top` / `rare` / `return` stages (used to verify
    /// output-shape preservation across rewrites).
    pub output_columns: Vec<String>,
    /// Whether the query parsed cleanly via [`parse_query`].
    pub parsed_ok: bool,
}

impl QueryFieldRefs {
    /// Collect all referenced fields across this query and all nested log-dataset subsearches.
    pub fn all_referenced_fields(&self) -> BTreeSet<String> {
        let mut out = self.referenced_fields.clone();
        for sub in &self.subsearches {
            out.extend(sub.all_referenced_fields());
        }
        out
    }

    /// Collect all referenced `class_uid` literals across this query and all nested log-dataset subsearches.
    pub fn all_class_uids(&self) -> BTreeSet<u32> {
        let mut out = self.class_uids.clone();
        for sub in &self.subsearches {
            out.extend(sub.all_class_uids());
        }
        out
    }
}

/// Split an optional leading `dataset=<name>` directive (and trailing whitespace)
/// from an nPL query, matching the search/dashboard handler selector grammar.
fn split_leading_dataset_prefix(query: &str) -> (&str, &str) {
    let ws_len = query.len() - query.trim_start().len();
    let trimmed = &query[ws_len..];
    let Some(rest) = trimmed
        .get(..8)
        .filter(|prefix| prefix.eq_ignore_ascii_case("dataset="))
        .map(|_| &trimmed[8..])
    else {
        return ("", query);
    };
    let name_len = rest
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(rest.len());
    let (name, tail) = rest.split_at(name_len);
    if !(tail.is_empty() || tail.starts_with(char::is_whitespace) || tail.starts_with('|')) {
        return ("", query);
    }
    if Dataset::from_selector_strict(name).is_none() {
        return ("", query);
    }
    let tail_ws = tail.len() - tail.trim_start().len();
    let split_at = ws_len + 8 + name_len + tail_ws;
    (&query[..split_at], &query[split_at..])
}

/// Extract referenced fields, source-type/class scope predicates, and projected
/// output columns from an nPL query string.
pub fn extract_query_field_refs(query: &str) -> QueryFieldRefs {
    let (prefix, body) = split_leading_dataset_prefix(query);
    let parse_input = if body.trim().is_empty() && !prefix.is_empty() {
        "*"
    } else {
        body
    };

    let Ok(ast) = parse_query(parse_input) else {
        return QueryFieldRefs::default();
    };

    extract_ast_field_refs(&ast, false)
}

fn extract_ast_field_refs(ast: &Query, in_subsearch: bool) -> QueryFieldRefs {
    let mut refs = QueryFieldRefs {
        parsed_ok: true,
        ..QueryFieldRefs::default()
    };
    let mut derived = HashSet::new();
    let scope = walk_query(ast, &mut derived, &mut refs, in_subsearch);
    match scope.sources {
        ScopeConstraint::Only(sources) => refs.source_types = sources,
        ScopeConstraint::Unconstrained => refs.source_types.clear(),
    }
    refs.class_scope_unconstrained =
        !refs.class_uids.is_empty() && matches!(scope.classes, ScopeConstraint::Unconstrained);
    refs
}

/// Return whether a single query scope node has a source filter that explicitly
/// contradicts EVERY source slug in `parser_source_types` (either via positive
/// `source_type` not matching any slug, or via `excluded_source_types` excluding
/// every slug).
pub fn query_node_contradicts_parser_sources(
    refs: &QueryFieldRefs,
    parser_source_types: &[String],
) -> bool {
    let norm_sources: Vec<String> = parser_source_types
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    // Explicit exclusions take precedence ONLY when every source slug the
    // parser can stamp is excluded by this query node.
    if !norm_sources.is_empty()
        && !refs.excluded_source_types.is_empty()
        && norm_sources.iter().all(|st| {
            refs.excluded_source_types
                .iter()
                .any(|pat| wildcard_match_ci(pat, st))
        })
    {
        return true;
    }

    // Positive source_type constraint narrows matching strictly to those patterns.
    if !refs.source_types.is_empty() {
        if norm_sources.is_empty() {
            return true;
        }
        return !norm_sources.iter().any(|st| {
            refs.source_types
                .iter()
                .any(|pat| wildcard_match_ci(pat, st))
        });
    }

    false
}

/// Return whether a single query scope node (WITHOUT recursing into nested
/// subsearches) falls within the blast radius of a parser change matching
/// any of `parser_source_types`, with fail-safe breaking-field inclusion (`R2-P1-2`):
///
/// - Any contradicting `source_type` / `metadata.log_source` filter always excludes.
/// - Any matching positive `source_type` filter always includes.
/// - Without a contradicting source filter, if the query references ANY breaking
///   (`removed` / `moved` / `type_changed`) field, it is ALWAYS treated as in-scope
///   even if its `class_uid` was not seen in the bounded diff sample set.
/// - Sampled `old_class_uids` / `new_class_uids` narrowing is ONLY used for
///   non-breaking / added-field matching when `class_uids_exhaustive` is `true`.
pub fn query_node_matches_parser_scopes_with_breaking(
    refs: &QueryFieldRefs,
    parser_source_types: &[String],
    old_class_uids: &[u32],
    new_class_uids: &[u32],
    breaking_fields: &BTreeSet<String>,
    tracked_diff_fields: &BTreeSet<String>,
    class_uids_exhaustive: bool,
) -> bool {
    if !refs.parsed_ok {
        return false;
    }

    if query_node_contradicts_parser_sources(refs, parser_source_types) {
        return false;
    }

    // Positive source_type constraint matched at least one parser source slug.
    if !refs.source_types.is_empty() {
        return true;
    }

    // R2-P1-2: NEVER let sampled `emitted_class_uids` exclude a query node that
    // has NO contradicting source filter AND intersects a breaking field!
    if breaking_fields.iter().any(|bf| {
        refs.referenced_fields
            .iter()
            .any(|rf| field_paths_match(rf, bf))
    }) {
        return true;
    }

    // Without an explicit source_type filter, check class_uid scope next ONLY
    // for non-breaking / added-field matching when class_uid constrains every
    // disjunction branch AND the parser's emitted class_uids are known (non-empty).
    // If emitted class_uids are unknown/empty or dynamic (`!class_uids_exhaustive`),
    // fall through to tracked-field intersection instead of excluding.
    if !refs.class_scope_unconstrained && !refs.class_uids.is_empty() {
        if !old_class_uids.is_empty() || !new_class_uids.is_empty() {
            if refs
                .class_uids
                .iter()
                .any(|uid| old_class_uids.contains(uid) || new_class_uids.contains(uid))
            {
                return true;
            }
            if class_uids_exhaustive {
                return false;
            }
        }
    }

    // Unscoped query (or parser emitted class_uids unknown/dynamic): match when it
    // references at least one tracked diff field (prefix/alias aware).
    tracked_diff_fields.iter().any(|field| {
        refs.referenced_fields
            .iter()
            .any(|rf| field_paths_match(rf, field))
    })
}

/// Return whether a single query scope node (WITHOUT recursing into nested
/// subsearches) falls within the blast radius of a parser change matching
/// any of `parser_source_types`.
pub fn query_node_matches_parser_scopes(
    refs: &QueryFieldRefs,
    parser_source_types: &[String],
    old_class_uids: &[u32],
    new_class_uids: &[u32],
    tracked_diff_fields: &BTreeSet<String>,
) -> bool {
    static EMPTY_BREAKING: std::sync::LazyLock<BTreeSet<String>> =
        std::sync::LazyLock::new(BTreeSet::new);
    query_node_matches_parser_scopes_with_breaking(
        refs,
        parser_source_types,
        old_class_uids,
        new_class_uids,
        &EMPTY_BREAKING,
        tracked_diff_fields,
        true,
    )
}

/// Return whether a query OR any of its nested log-dataset subsearches fall
/// within the blast radius of a parser change matching any slug in
/// `parser_source_types`.
pub fn query_matches_parser_scopes(
    refs: &QueryFieldRefs,
    parser_source_types: &[String],
    old_class_uids: &[u32],
    new_class_uids: &[u32],
    tracked_diff_fields: &BTreeSet<String>,
) -> bool {
    if !refs.parsed_ok {
        return false;
    }
    if query_node_matches_parser_scopes(
        refs,
        parser_source_types,
        old_class_uids,
        new_class_uids,
        tracked_diff_fields,
    ) {
        return true;
    }
    refs.subsearches.iter().any(|sub| {
        query_matches_parser_scopes(
            sub,
            parser_source_types,
            old_class_uids,
            new_class_uids,
            tracked_diff_fields,
        )
    })
}

/// Return whether a query's extracted scope and field references fall within
/// the blast radius of a parser change for `parser_source_type`.
pub fn query_matches_parser_scope(
    refs: &QueryFieldRefs,
    parser_source_type: &str,
    old_class_uids: &[u32],
    new_class_uids: &[u32],
    tracked_diff_fields: &BTreeSet<String>,
) -> bool {
    let sources = if parser_source_type.trim().is_empty() {
        Vec::new()
    } else {
        vec![parser_source_type.to_string()]
    };
    query_matches_parser_scopes(
        refs,
        &sources,
        old_class_uids,
        new_class_uids,
        tracked_diff_fields,
    )
}

/// Deterministically rewrite field paths and/or `class_uid` predicates in an
/// nPL query string.
///
/// Performs boundary-safe, token-aware replacement while skipping comments,
/// quoted string literals (`"..."` / `'...'`), and regex literals (`/.../`),
/// preserving any leading `dataset=<name>` directive, and matching longer field
/// paths before shorter prefixes so `unmapped.foo.bar` is never half-replaced
/// by `unmapped.foo`.
///
/// The rewritten query is verified by re-parsing via [`parse_query`] and
/// confirming via [`extract_query_field_refs`] that replaced `old` paths no
/// longer appear as referenced fields (unless also introduced as a rename
/// target) AND that every applied non-meta target path appears in
/// `referenced_fields`. Returns `None` if nothing changed, the original or
/// rewritten query fails to parse, or a targeted field could not be cleanly
/// rewritten.
pub fn deterministic_rewrite_npl(
    query: &str,
    field_renames: &[(String, String)],
    class_uid_remap: Option<(u32, u32)>,
) -> Option<String> {
    let orig_refs = extract_query_field_refs(query);
    if !orig_refs.parsed_ok {
        return None;
    }
    let orig_all_fields = orig_refs.all_referenced_fields();
    let orig_all_classes = orig_refs.all_class_uids();

    // Normalize, filter to fields actually referenced as non-derived base fields,
    // deduplicate, and sort longest-old-path first. Preserve exact key casing
    // for `unmapped.*` so case-only `unmapped.SrcZone -> unmapped.src_zone`
    // renames are preserved and case-sensitive.
    let mut active_renames: Vec<(String, String)> = Vec::new();
    let mut seen_olds: HashSet<String> = HashSet::new();
    let mut candidates: Vec<(String, String)> = field_renames
        .iter()
        .filter_map(|(old, new)| {
            let old_norm = normalize_impact_field_path(old);
            let new_norm = normalize_impact_field_path(new);
            if old_norm.is_empty() || new_norm.is_empty() || old_norm == new_norm {
                return None;
            }
            Some((old_norm, new_norm))
        })
        .collect();
    candidates.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));

    for (old, new) in candidates {
        if orig_all_fields.contains(&old) && seen_olds.insert(old.clone()) {
            active_renames.push((old, new));
        }
    }

    let active_class_uid_remap = class_uid_remap
        .filter(|(old_uid, new_uid)| old_uid != new_uid && orig_all_classes.contains(old_uid));

    if active_renames.is_empty() && active_class_uid_remap.is_none() {
        return None;
    }

    let (dataset_prefix, body) = split_leading_dataset_prefix(query);
    let (rewritten_body, changed, applied_news) =
        rewrite_body_tokens(body, &active_renames, active_class_uid_remap);

    if !changed {
        return None;
    }

    let rewritten = format!("{dataset_prefix}{rewritten_body}");
    if rewritten == query {
        return None;
    }

    // Mandatory verification: rewritten body must parse cleanly via `parse_query`.
    let verify_input = if rewritten_body.trim().is_empty() && !dataset_prefix.is_empty() {
        "*"
    } else {
        rewritten_body.as_str()
    };
    if parse_query(verify_input).is_err() {
        return None;
    }

    // Mandatory verification:
    // 1. No replaced `old` field path may still appear in `new_refs.all_referenced_fields()`
    //    (unless also introduced as a rename target).
    // 2. Every applied non-meta target field path MUST actually appear in
    //    `new_refs.all_referenced_fields()` (P1-11).
    // 3. Any remapped `class_uid` must be updated cleanly.
    let new_refs = extract_query_field_refs(&rewritten);
    if !new_refs.parsed_ok {
        return None;
    }
    let new_all_fields = new_refs.all_referenced_fields();
    let new_all_classes = new_refs.all_class_uids();

    for (old, _) in &active_renames {
        if !applied_news.contains(old) && new_all_fields.contains(old) {
            return None;
        }
    }

    for target in &applied_news {
        let target_lower = target.to_ascii_lowercase();
        if !is_meta_field(&target_lower)
            && !new_all_fields.iter().any(|rf| field_paths_match(rf, target))
        {
            return None;
        }
    }

    if let Some((old_uid, new_uid)) = active_class_uid_remap {
        if new_all_classes.contains(&old_uid) || !new_all_classes.contains(&new_uid) {
            return None;
        }
    }

    Some(rewritten)
}

// ============================================================================
// AST walking & scope/field/output extraction
// ============================================================================

#[derive(Debug, Clone)]
enum ScopeConstraint<T: Ord> {
    Unconstrained,
    Only(BTreeSet<T>),
}

impl<T: Ord> ScopeConstraint<T> {
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unconstrained, x) | (x, Self::Unconstrained) => x,
            (Self::Only(mut a), Self::Only(b)) => {
                a.extend(b);
                Self::Only(a)
            }
        }
    }

    fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::Only(mut a), Self::Only(b)) => {
                a.extend(b);
                Self::Only(a)
            }
            _ => Self::Unconstrained,
        }
    }
}

#[derive(Debug, Clone)]
struct ExprScope {
    sources: ScopeConstraint<String>,
    classes: ScopeConstraint<u32>,
}

impl ExprScope {
    fn unconstrained() -> Self {
        Self {
            sources: ScopeConstraint::Unconstrained,
            classes: ScopeConstraint::Unconstrained,
        }
    }

    fn and(self, other: Self) -> Self {
        Self {
            sources: self.sources.and(other.sources),
            classes: self.classes.and(other.classes),
        }
    }

    fn or(self, other: Self) -> Self {
        Self {
            sources: self.sources.or(other.sources),
            classes: self.classes.or(other.classes),
        }
    }
}

fn is_meta_field(field_lower: &str) -> bool {
    matches!(
        field_lower,
        "timestamp"
            | "time"
            | "_time"
            | "id"
            | "message"
            | "source_type"
            | "sourcetype"
            | "metadata.log_source"
            | "class_uid"
            | "dataset"
    )
}

fn is_source_type_field(field_lower: &str) -> bool {
    matches!(
        field_lower,
        "source_type" | "sourcetype" | "metadata.log_source"
    )
}

fn is_class_uid_field(field_lower: &str) -> bool {
    field_lower == "class_uid"
}

fn extract_quoted_ocsf_cols(expr_sql: &str) -> Vec<String> {
    let mut cols = Vec::new();
    let mut chars = expr_sql.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' {
            let mut ident = String::new();
            for ch in chars.by_ref() {
                if ch == '"' {
                    break;
                }
                ident.push(ch);
            }
            if !ident.is_empty() && !cols.contains(&ident) {
                cols.push(ident);
            }
        }
    }
    cols
}

fn record_field(field: &str, derived: &HashSet<String>, refs: &mut QueryFieldRefs) {
    let trimmed = field.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return;
    }
    // Preserve trailing wildcard projections such as `table process.*` or
    // `fields unmapped.vendor.*` so prefix matching detects impact on child fields.
    if let Some(prefix) = trimmed.strip_suffix(".*") {
        if prefix.is_empty() || prefix.contains('*') {
            return;
        }
        let norm_prefix = normalize_impact_field_path(prefix);
        let prefix_lower = norm_prefix.to_ascii_lowercase();
        if norm_prefix.is_empty() || is_meta_field(&prefix_lower) || derived.contains(&prefix_lower)
        {
            return;
        }
        refs.referenced_fields.insert(format!("{norm_prefix}.*"));
        return;
    }
    if trimmed.contains('*') {
        return;
    }

    let norm = normalize_impact_field_path(trimmed);
    let norm_lower = norm.to_ascii_lowercase();
    if norm.is_empty() || is_meta_field(&norm_lower) || derived.contains(&norm_lower) {
        return;
    }

    // Preserve exact key casing for `unmapped.*` (including legacy `ext.*` mapped above).
    if norm.starts_with("unmapped.") {
        refs.referenced_fields.insert(norm);
        return;
    }

    // Resolve UDM / OCSF aliases via `OcsfProfile::resolve` so e.g. `src_ip`
    // matches when `src_endpoint.ip` is removed, and class-split aliases like
    // `user` / `process_name` map to both underlying OCSF paths.
    let profile = OcsfProfile::default();
    let mut inserted_alias = false;

    if let Some(split_sql) = profile.class_split_value_sql(&norm_lower) {
        for col in extract_quoted_ocsf_cols(&split_sql) {
            let col_lower = col.to_ascii_lowercase();
            if !col_lower.is_empty() && !is_meta_field(&col_lower) && !derived.contains(&col_lower)
            {
                refs.referenced_fields.insert(col_lower);
                inserted_alias = true;
            }
        }
    }

    match profile.resolve(&norm_lower) {
        FieldResolution::ExplicitColumn(col) => {
            let col_lower = col.to_ascii_lowercase();
            if !col_lower.is_empty() && !is_meta_field(&col_lower) && !derived.contains(&col_lower)
            {
                refs.referenced_fields.insert(col_lower);
                inserted_alias = true;
            }
        }
        FieldResolution::JsonPath { col, path } if col == "event" => {
            let joined = path
                .iter()
                .filter(|seg| seg.as_str() != super::JSON_ARRAY_SEGMENT)
                .cloned()
                .collect::<Vec<_>>()
                .join(".")
                .to_ascii_lowercase();
            if !joined.is_empty() && !is_meta_field(&joined) && !derived.contains(&joined) {
                refs.referenced_fields.insert(joined);
                inserted_alias = true;
            }
        }
        _ => {}
    }

    if !inserted_alias {
        refs.referenced_fields.insert(norm);
    }
}

fn parse_u32_value(val: &Value) -> Option<u32> {
    match val {
        Value::Number(n) if n.is_finite() && *n >= 0.0 && n.fract() == 0.0 && *n <= u32::MAX as f64 => {
            Some(*n as u32)
        }
        Value::String(s) => s.trim().parse::<u32>().ok(),
        _ => None,
    }
}

fn record_scope_filter(
    field: &str,
    op: Comparator,
    value: &Value,
    negated: bool,
    under_or: bool,
    allow_exclusions: bool,
    refs: &mut QueryFieldRefs,
) -> ExprScope {
    let norm = field.trim().to_ascii_lowercase();
    if is_source_type_field(&norm) {
        let Value::String(s) = value else {
            return ExprScope::unconstrained();
        };
        let val_norm = s.trim().to_ascii_lowercase();
        if val_norm.is_empty() {
            return ExprScope::unconstrained();
        }
        let is_positive = (!negated && op == Comparator::Eq) || (negated && op == Comparator::Ne);
        let is_negative = (!negated && op == Comparator::Ne) || (negated && op == Comparator::Eq);
        if is_positive {
            let mut set = BTreeSet::new();
            set.insert(val_norm);
            return ExprScope {
                sources: ScopeConstraint::Only(set),
                classes: ScopeConstraint::Unconstrained,
            };
        } else if is_negative && !under_or && allow_exclusions {
            refs.excluded_source_types.insert(val_norm);
        }
    } else if is_class_uid_field(&norm) {
        let is_positive = (!negated && op == Comparator::Eq) || (negated && op == Comparator::Ne);
        if is_positive {
            if let Some(uid) = parse_u32_value(value) {
                refs.class_uids.insert(uid);
                let mut set = BTreeSet::new();
                set.insert(uid);
                return ExprScope {
                    sources: ScopeConstraint::Unconstrained,
                    classes: ScopeConstraint::Only(set),
                };
            }
        }
    }
    ExprScope::unconstrained()
}

fn record_scope_in_list(
    field: &str,
    values: &[Value],
    list_negated: bool,
    negated: bool,
    under_or: bool,
    allow_exclusions: bool,
    refs: &mut QueryFieldRefs,
) -> ExprScope {
    let norm = field.trim().to_ascii_lowercase();
    let effective_neg = negated ^ list_negated;
    if is_source_type_field(&norm) {
        let mut positive_set = BTreeSet::new();
        for v in values {
            if let Value::String(s) = v {
                let val_norm = s.trim().to_ascii_lowercase();
                if val_norm.is_empty() {
                    continue;
                }
                if !effective_neg {
                    positive_set.insert(val_norm);
                } else if !under_or && allow_exclusions {
                    refs.excluded_source_types.insert(val_norm);
                }
            }
        }
        if !positive_set.is_empty() {
            return ExprScope {
                sources: ScopeConstraint::Only(positive_set),
                classes: ScopeConstraint::Unconstrained,
            };
        }
    } else if is_class_uid_field(&norm) && !effective_neg {
        let mut uid_set = BTreeSet::new();
        for v in values {
            if let Some(uid) = parse_u32_value(v) {
                refs.class_uids.insert(uid);
                uid_set.insert(uid);
            }
        }
        if !uid_set.is_empty() {
            return ExprScope {
                sources: ScopeConstraint::Unconstrained,
                classes: ScopeConstraint::Only(uid_set),
            };
        }
    }
    ExprScope::unconstrained()
}

fn walk_query(
    query: &Query,
    derived: &mut HashSet<String>,
    refs: &mut QueryFieldRefs,
    in_subsearch: bool,
) -> ExprScope {
    match query {
        Query::Search(expr) => walk_search_expr(expr, derived, refs, false, false, true),
        Query::Piped { source, command } => {
            let mut scope = walk_query(source, derived, refs, in_subsearch);
            let cmd_scope = walk_command(command, derived, refs, in_subsearch);
            scope = scope.and(cmd_scope);
            if !in_subsearch {
                update_output_columns(command, &mut refs.output_columns);
            }
            register_command_derived_fields(command, derived);
            scope
        }
    }
}

fn walk_search_expr(
    expr: &SearchExpr,
    derived: &HashSet<String>,
    refs: &mut QueryFieldRefs,
    negated: bool,
    under_or: bool,
    allow_exclusions: bool,
) -> ExprScope {
    match expr {
        SearchExpr::Keyword(_)
        | SearchExpr::LiteralComparison { .. }
        | SearchExpr::IocMatch { .. } => ExprScope::unconstrained(),
        SearchExpr::FieldFilter { field, op, value } => {
            let scope =
                record_scope_filter(field, *op, value, negated, under_or, allow_exclusions, refs);
            record_field(field, derived, refs);
            scope
        }
        SearchExpr::FunctionFilter { function, .. } => {
            walk_eval_expr(function, derived, refs, allow_exclusions);
            ExprScope::unconstrained()
        }
        SearchExpr::FieldFunctionFilter {
            field, function, ..
        } => {
            record_field(field, derived, refs);
            walk_eval_expr(function, derived, refs, allow_exclusions);
            ExprScope::unconstrained()
        }
        SearchExpr::InList {
            field,
            values,
            negated: list_neg,
        } => {
            let scope = record_scope_in_list(
                field,
                values,
                *list_neg,
                negated,
                under_or,
                allow_exclusions,
                refs,
            );
            record_field(field, derived, refs);
            scope
        }
        SearchExpr::And(left, right) => {
            // De Morgan: NOT (A AND B) == (NOT A) OR (NOT B).
            let next_under_or = under_or || negated;
            let ls = walk_search_expr(left, derived, refs, negated, next_under_or, allow_exclusions);
            let rs =
                walk_search_expr(right, derived, refs, negated, next_under_or, allow_exclusions);
            if negated {
                ls.or(rs)
            } else {
                ls.and(rs)
            }
        }
        SearchExpr::Or(left, right) => {
            // De Morgan: NOT (A OR B) == (NOT A) AND (NOT B).
            let next_under_or = if negated { under_or } else { true };
            let ls = walk_search_expr(left, derived, refs, negated, next_under_or, allow_exclusions);
            let rs =
                walk_search_expr(right, derived, refs, negated, next_under_or, allow_exclusions);
            if negated {
                ls.and(rs)
            } else {
                ls.or(rs)
            }
        }
        SearchExpr::Not(inner) => {
            walk_search_expr(inner, derived, refs, !negated, under_or, allow_exclusions)
        }
        SearchExpr::Group(inner) => {
            walk_search_expr(inner, derived, refs, negated, under_or, allow_exclusions)
        }
        SearchExpr::BooleanFunction(function) => {
            walk_eval_expr(function, derived, refs, allow_exclusions);
            ExprScope::unconstrained()
        }
        SearchExpr::EvalPredicate(expression) => {
            let scope =
                inspect_eval_predicate_scope(expression, negated, under_or, allow_exclusions, refs);
            walk_eval_expr(expression, derived, refs, allow_exclusions);
            scope
        }
        SearchExpr::InSubsearch {
            field,
            subsearch,
            subsearch_dataset,
            ..
        } => {
            record_field(field, derived, refs);
            if subsearch_dataset.is_none() || *subsearch_dataset == Some(Dataset::Logs) {
                let sub_refs = extract_ast_field_refs(subsearch, true);
                refs.subsearches.push(sub_refs);
            }
            ExprScope::unconstrained()
        }
    }
}

/// Extract literal `source_type` / `class_uid` predicates that were parsed as
/// `SearchExpr::EvalPredicate` (for example inside `| where`).
fn inspect_eval_predicate_scope(
    expr: &EvalExpression,
    negated: bool,
    under_or: bool,
    allow_exclusions: bool,
    refs: &mut QueryFieldRefs,
) -> ExprScope {
    match expr {
        EvalExpression::BinaryOp { left, op, right } => match op {
            BinaryOperator::And => {
                let next_under_or = under_or || negated;
                let ls = inspect_eval_predicate_scope(
                    left,
                    negated,
                    next_under_or,
                    allow_exclusions,
                    refs,
                );
                let rs = inspect_eval_predicate_scope(
                    right,
                    negated,
                    next_under_or,
                    allow_exclusions,
                    refs,
                );
                if negated {
                    ls.or(rs)
                } else {
                    ls.and(rs)
                }
            }
            BinaryOperator::Or => {
                let next_under_or = if negated { under_or } else { true };
                let ls = inspect_eval_predicate_scope(
                    left,
                    negated,
                    next_under_or,
                    allow_exclusions,
                    refs,
                );
                let rs = inspect_eval_predicate_scope(
                    right,
                    negated,
                    next_under_or,
                    allow_exclusions,
                    refs,
                );
                if negated {
                    ls.and(rs)
                } else {
                    ls.or(rs)
                }
            }
            BinaryOperator::Eq | BinaryOperator::Ne => {
                let cmp = if *op == BinaryOperator::Eq {
                    Comparator::Eq
                } else {
                    Comparator::Ne
                };
                match (left.as_ref(), right.as_ref()) {
                    (EvalExpression::Field(field), EvalExpression::Literal(val))
                    | (EvalExpression::Literal(val), EvalExpression::Field(field)) => {
                        record_scope_filter(
                            field,
                            cmp,
                            val,
                            negated,
                            under_or,
                            allow_exclusions,
                            refs,
                        )
                    }
                    _ => ExprScope::unconstrained(),
                }
            }
            _ => ExprScope::unconstrained(),
        },
        EvalExpression::FunctionCall { name, args }
            if name.eq_ignore_ascii_case("not") && args.len() == 1 =>
        {
            inspect_eval_predicate_scope(&args[0], !negated, under_or, allow_exclusions, refs)
        }
        _ => ExprScope::unconstrained(),
    }
}

fn walk_eval_expr(
    expr: &EvalExpression,
    derived: &HashSet<String>,
    refs: &mut QueryFieldRefs,
    allow_exclusions: bool,
) {
    match expr {
        EvalExpression::Field(field) => {
            record_field(field, derived, refs);
        }
        EvalExpression::Literal(_) => {}
        EvalExpression::BinaryOp { left, right, .. } => {
            walk_eval_expr(left, derived, refs, allow_exclusions);
            walk_eval_expr(right, derived, refs, allow_exclusions);
        }
        EvalExpression::FunctionCall { args, .. } => {
            if let Some(search) = super::searchmatch_search_expr(expr) {
                let _ = walk_search_expr(&search, derived, refs, false, false, false);
                return;
            }
            for arg in args {
                walk_eval_expr(arg, derived, refs, allow_exclusions);
            }
        }
    }
}

fn walk_aggregation(
    agg: &Aggregation,
    derived: &HashSet<String>,
    refs: &mut QueryFieldRefs,
    allow_exclusions: bool,
) {
    if let Some(field) = &agg.field {
        record_field(field, derived, refs);
    }
    if let Some(cond) = &agg.condition {
        walk_eval_expr(cond, derived, refs, allow_exclusions);
    }
    if let Some(expr) = &agg.field_expr {
        walk_eval_expr(expr, derived, refs, allow_exclusions);
    }
}

fn extract_paren_inner(expr: &str) -> Option<&str> {
    let open = expr.find('(')?;
    let close = expr.rfind(')')?;
    if close <= open {
        return None;
    }
    Some(expr[open + 1..close].trim())
}

fn walk_command(
    cmd: &Command,
    derived: &mut HashSet<String>,
    refs: &mut QueryFieldRefs,
    _in_subsearch: bool,
) -> ExprScope {
    let allow_exclusions = true;
    match cmd {
        Command::Stats {
            aggregations,
            group_by,
        }
        | Command::Chart {
            aggregations,
            group_by,
        }
        | Command::StreamStats {
            aggregations,
            group_by,
            ..
        }
        | Command::EventStats {
            aggregations,
            group_by,
        } => {
            for agg in aggregations {
                walk_aggregation(agg, derived, refs, allow_exclusions);
            }
            if let Some(group_fields) = group_by {
                for field in group_fields {
                    record_field(field, derived, refs);
                }
            }
            ExprScope::unconstrained()
        }
        Command::Timechart {
            aggregations,
            split_by,
            ..
        } => {
            for agg in aggregations {
                walk_aggregation(agg, derived, refs, allow_exclusions);
            }
            for field in split_by {
                record_field(field, derived, refs);
            }
            ExprScope::unconstrained()
        }
        Command::Where { condition } => {
            walk_search_expr(condition, derived, refs, false, false, allow_exclusions)
        }
        Command::Sort { fields, .. } => {
            for sf in fields {
                if sf.field.contains('(') {
                    if let Some(inner) = extract_paren_inner(&sf.field) {
                        record_field(inner, derived, refs);
                    }
                } else {
                    record_field(&sf.field, derived, refs);
                }
            }
            ExprScope::unconstrained()
        }
        Command::Table { fields } => {
            for tf in fields {
                record_field(&tf.name, derived, refs);
            }
            ExprScope::unconstrained()
        }
        Command::Fields { fields, .. } => {
            for f in fields {
                record_field(f, derived, refs);
            }
            ExprScope::unconstrained()
        }
        Command::Rename { mappings } => {
            for m in mappings {
                record_field(&m.from, derived, refs);
            }
            ExprScope::unconstrained()
        }
        Command::Lookup {
            event_field,
            key_field,
            ..
        } => {
            let ef = Command::lookup_event_field(event_field, key_field);
            record_field(&ef, derived, refs);
            ExprScope::unconstrained()
        }
        Command::Eval { assignments } => {
            // Assignments are sequential: evaluate each RHS before inserting
            // its LHS into `derived` so a field referenced before overwrite is
            // captured, while subsequent assignments see earlier LHS targets.
            for assignment in assignments {
                walk_eval_expr(&assignment.expression, derived, refs, allow_exclusions);
                derived.insert(assignment.field.trim().to_ascii_lowercase());
            }
            ExprScope::unconstrained()
        }
        Command::Dedup { fields, .. } => {
            for f in fields {
                record_field(f, derived, refs);
            }
            ExprScope::unconstrained()
        }
        Command::Bin { field, .. } => {
            if let Some(f) = field {
                record_field(f, derived, refs);
            }
            ExprScope::unconstrained()
        }
        Command::Rex { field, .. } => {
            if let Some(f) = field {
                record_field(f, derived, refs);
            }
            ExprScope::unconstrained()
        }
        Command::Top {
            field, by_fields, ..
        }
        | Command::Rare {
            field, by_fields, ..
        } => {
            record_field(field, derived, refs);
            for by in by_fields {
                record_field(by, derived, refs);
            }
            ExprScope::unconstrained()
        }
        Command::Transaction {
            fields,
            startswith,
            endswith,
            ..
        } => {
            for f in fields {
                record_field(f, derived, refs);
            }
            if let Some(expr) = startswith {
                let _ = walk_search_expr(expr, derived, refs, false, false, false);
            }
            if let Some(expr) = endswith {
                let _ = walk_search_expr(expr, derived, refs, false, false, false);
            }
            ExprScope::unconstrained()
        }
        Command::Fillnull { fields, .. } => {
            if let Some(fs) = fields {
                for f in fs {
                    record_field(f, derived, refs);
                }
            }
            ExprScope::unconstrained()
        }
        Command::Mvexpand { field, .. } => {
            record_field(field, derived, refs);
            ExprScope::unconstrained()
        }
        Command::Spath { input, .. } => {
            if let Some(f) = input {
                record_field(f, derived, refs);
            }
            ExprScope::unconstrained()
        }
        Command::Append { subsearch, .. } => {
            let sub_refs = extract_ast_field_refs(subsearch, true);
            refs.subsearches.push(sub_refs);
            derived.extend(collect_derived_fields(subsearch));
            ExprScope::unconstrained()
        }
        Command::Join {
            fields,
            subsearch,
            subsearch_dataset,
            ..
        } => {
            for f in fields {
                record_field(f, derived, refs);
            }
            if subsearch_dataset.is_none() || *subsearch_dataset == Some(Dataset::Logs) {
                let sub_refs = extract_ast_field_refs(subsearch, true);
                refs.subsearches.push(sub_refs);
            }
            derived.extend(collect_derived_fields(subsearch));
            ExprScope::unconstrained()
        }
        Command::Return { fields, .. } => {
            for f in fields {
                record_field(f, derived, refs);
            }
            ExprScope::unconstrained()
        }
        Command::Risk {
            score,
            entity_field,
            factor,
            ..
        } => {
            if let Some(f) = entity_field {
                record_field(f, derived, refs);
            }
            if let RiskScoreExpr::Dynamic(expr) = score {
                walk_eval_expr(expr, derived, refs, allow_exclusions);
            }
            if let Some(expr) = factor {
                walk_eval_expr(expr, derived, refs, allow_exclusions);
            }
            ExprScope::unconstrained()
        }
        Command::Sequence {
            group_by,
            conditions,
            capture_fields,
            ..
        } => {
            for f in group_by {
                record_field(f, derived, refs);
            }
            for f in capture_fields {
                record_field(f, derived, refs);
            }
            for cond in conditions {
                let _ = walk_search_expr(cond, derived, refs, false, false, false);
            }
            ExprScope::unconstrained()
        }
        Command::Funnel {
            group_by, steps, ..
        } => {
            for f in group_by {
                record_field(f, derived, refs);
            }
            for (_, cond) in steps {
                let _ = walk_search_expr(cond, derived, refs, false, false, false);
            }
            ExprScope::unconstrained()
        }
        Command::Anomaly {
            field, by_fields, ..
        } => {
            if field.contains('(') {
                if let Some(inner) = extract_paren_inner(field) {
                    record_field(inner, derived, refs);
                }
            } else {
                record_field(field, derived, refs);
            }
            for by in by_fields {
                record_field(by, derived, refs);
            }
            ExprScope::unconstrained()
        }
        Command::InputLookup { url, key_field, .. } => {
            if let Some(k) = key_field {
                record_field(k, derived, refs);
            }
            for placeholder in &url.fields {
                record_field(placeholder, derived, refs);
            }
            ExprScope::unconstrained()
        }
        Command::Tree {
            parent_field,
            child_field,
            label_field,
            detail_field,
            prevalence_field,
            ..
        } => {
            record_field(parent_field, derived, refs);
            record_field(child_field, derived, refs);
            record_field(label_field, derived, refs);
            if let Some(f) = detail_field {
                record_field(f, derived, refs);
            }
            if let Some(f) = prevalence_field {
                record_field(f, derived, refs);
            }
            ExprScope::unconstrained()
        }
        Command::ResolveIdentity { field, .. } => {
            record_field(field, derived, refs);
            ExprScope::unconstrained()
        }
        Command::Asset {
            identifier_field, ..
        } => {
            if let Some(f) = identifier_field {
                record_field(f, derived, refs);
            }
            ExprScope::unconstrained()
        }
        Command::Lateral { entity_field, .. } => {
            if let Some(f) = entity_field {
                record_field(f, derived, refs);
            }
            ExprScope::unconstrained()
        }
        Command::Baseline { dims, .. } => {
            if let Some(ds) = dims {
                for d in ds {
                    record_field(d, derived, refs);
                }
            }
            ExprScope::unconstrained()
        }
        Command::Head { .. }
        | Command::Tail { .. }
        | Command::Format { .. }
        | Command::Prevalence { .. }
        | Command::Sample { .. }
        | Command::Reverse
        | Command::Cloud { .. }
        | Command::Ai { .. }
        | Command::Output { .. }
        | Command::Services
        | Command::Service { .. }
        | Command::Trace { .. }
        | Command::Metric { .. }
        | Command::Retro { .. } => ExprScope::unconstrained(),
    }
}

fn register_command_derived_fields(cmd: &Command, derived: &mut HashSet<String>) {
    collect_command_output_fields(cmd, derived);
    match cmd {
        Command::Mvexpand { field, .. } => {
            derived.insert(format!("{}_expanded", field.trim().to_ascii_lowercase()));
        }
        Command::Spath {
            output: None,
            path: Some(_),
            ..
        } => {
            derived.insert("spath_result".to_string());
        }
        Command::Rex {
            pattern,
            mode: RexMode::Extract,
            ..
        } => {
            if !pattern.contains("(?<") && !pattern.contains("(?P<") {
                derived.insert("rex_matches".to_string());
            }
        }
        Command::Stats { aggregations, .. }
        | Command::Chart { aggregations, .. }
        | Command::Timechart { aggregations, .. } => {
            let mut disambiguated = aggregations.clone();
            Aggregation::disambiguate_default_aliases(&mut disambiguated);
            for agg in disambiguated {
                derived.insert(agg.output_alias().to_ascii_lowercase());
            }
        }
        _ => {}
    }
}

fn push_unique_col(cols: &mut Vec<String>, name: &str) {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return;
    }
    if !cols.iter().any(|c| c.eq_ignore_ascii_case(trimmed)) {
        cols.push(trimmed.to_string());
    }
}

fn update_output_columns(cmd: &Command, output_columns: &mut Vec<String>) {
    match cmd {
        Command::Table { fields } => {
            output_columns.clear();
            for tf in fields {
                let col = tf.alias.as_deref().unwrap_or(&tf.name);
                push_unique_col(output_columns, col);
            }
        }
        Command::Fields { fields, keep } => {
            if *keep {
                output_columns.clear();
                for f in fields {
                    push_unique_col(output_columns, f);
                }
            } else if !output_columns.is_empty() {
                output_columns.retain(|col| !fields.iter().any(|f| f.eq_ignore_ascii_case(col)));
            }
        }
        Command::Stats {
            aggregations,
            group_by,
        }
        | Command::Chart {
            aggregations,
            group_by,
        } => {
            output_columns.clear();
            if let Some(gb) = group_by {
                for f in gb {
                    push_unique_col(output_columns, f);
                }
            }
            let mut disambiguated = aggregations.clone();
            Aggregation::disambiguate_default_aliases(&mut disambiguated);
            for agg in disambiguated {
                push_unique_col(output_columns, &agg.output_alias());
            }
        }
        Command::Timechart {
            aggregations,
            split_by,
            ..
        } => {
            output_columns.clear();
            push_unique_col(output_columns, "time_bucket");
            for f in split_by {
                push_unique_col(output_columns, f);
            }
            let mut disambiguated = aggregations.clone();
            Aggregation::disambiguate_default_aliases(&mut disambiguated);
            for agg in disambiguated {
                push_unique_col(output_columns, &agg.output_alias());
            }
        }
        Command::Top {
            field,
            by_fields,
            show_count,
            show_percent,
            ..
        }
        | Command::Rare {
            field,
            by_fields,
            show_count,
            show_percent,
            ..
        } => {
            output_columns.clear();
            for by in by_fields {
                push_unique_col(output_columns, by);
            }
            push_unique_col(output_columns, field);
            if *show_count {
                push_unique_col(output_columns, "count");
            }
            if *show_percent {
                push_unique_col(output_columns, "percent");
            }
        }
        Command::Rename { mappings } if !output_columns.is_empty() => {
            for m in mappings {
                for col in output_columns.iter_mut() {
                    if col.eq_ignore_ascii_case(m.from.trim()) {
                        *col = m.to.trim().to_string();
                    }
                }
            }
        }
        Command::Eval { assignments } if !output_columns.is_empty() => {
            for a in assignments {
                push_unique_col(output_columns, &a.field);
            }
        }
        Command::Return { fields, .. } => {
            output_columns.clear();
            for f in fields {
                push_unique_col(output_columns, f);
            }
        }
        _ => {}
    }
}

// ============================================================================
// Wildcard matcher (linear-time, ReDoS-free)
// ============================================================================

fn wildcard_match_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.trim().to_ascii_lowercase().chars().collect();
    let t: Vec<char> = text.trim().to_ascii_lowercase().chars().collect();
    if t.is_empty() {
        return p.is_empty();
    }
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

// ============================================================================
// Token-aware deterministic nPL rewriter
// ============================================================================

fn is_unquoted_value_char_local(c: char) -> bool {
    c.is_alphanumeric()
        || matches!(
            c,
            '_' | '-' | '.' | '*' | '?' | '/' | ':' | '@' | '\\' | '+'
        )
}

fn escaped_segment_len_local(s: &str) -> usize {
    let mut len = 0;
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c.is_alphanumeric() || c == '_' {
            len = i + c.len_utf8();
        } else if c == '~' && matches!(chars.peek(), Some((_, '0' | '1'))) {
            chars.next();
            len = i + 2;
        } else {
            break;
        }
    }
    len
}

fn unmapped_segment_len_local(s: &str) -> usize {
    let mut len = escaped_segment_len_local(s);
    while len > 0 {
        let rest = &s[len..];
        let mut chars = rest.chars();
        match (chars.next(), chars.next()) {
            (Some('/' | '-'), Some(c))
                if (c.is_alphabetic() || c == '_') && !rest[1..].starts_with("unmapped.") =>
            {
                let more = escaped_segment_len_local(&rest[1..]);
                if more == 0 {
                    break;
                }
                len += 1 + more;
            }
            _ => break,
        }
    }
    len
}

fn scan_glued_quoted_unmapped_len(after_dot: &str) -> Option<usize> {
    let mut chars = after_dot.char_indices();
    if chars.next()?.1 != '"' {
        return None;
    }
    let mut has_content = false;
    while let Some((idx, c)) = chars.next() {
        match c {
            '"' => {
                if !has_content {
                    return None;
                }
                return Some(idx + 1);
            }
            '\\' => {
                chars.next()?;
                has_content = true;
            }
            _ => {
                has_content = true;
            }
        }
    }
    None
}

/// Scan a full nPL field identifier token starting at `s` (mirroring
/// `parser::values::field_name`). Assumes `s` begins with an ASCII letter or `_`.
fn scan_field_token_len(s: &str) -> usize {
    let mut len = escaped_segment_len_local(s);
    if len == 0 {
        return 0;
    }

    loop {
        let rest = &s[len..];
        if !rest.starts_with('.') {
            break;
        }
        let after_dot = &rest[1..];
        let prefix = &s[..len];
        let is_unmapped = prefix.eq_ignore_ascii_case("unmapped")
            || (prefix.len() > 9
                && prefix
                    .get(..9)
                    .is_some_and(|p| p.eq_ignore_ascii_case("unmapped.")));

        if is_unmapped && after_dot.starts_with('"') {
            if let Some(qlen) = scan_glued_quoted_unmapped_len(after_dot) {
                let rest_after = &after_dot[qlen..];
                let rest_trimmed = rest_after.trim_start();
                let followed_by_concat = rest_trimmed.starts_with('.')
                    && (!prefix.eq_ignore_ascii_case("unmapped")
                        || !rest_after.starts_with('.')
                        || rest_after[1..].trim_start().starts_with('"')
                        || rest_after[1..].trim_start().starts_with('\'')
                        || rest_after[1..].starts_with("unmapped."));
                if !followed_by_concat {
                    len += 1 + qlen;
                    continue;
                }
            }
            break;
        }

        let trimmed = after_dot.trim_start();
        if trimmed.starts_with('"') || trimmed.starts_with('\'') {
            break;
        }

        let seg_len = if is_unmapped {
            unmapped_segment_len_local(after_dot)
        } else {
            escaped_segment_len_local(after_dot)
        };
        if seg_len > 0 {
            len += 1 + seg_len;
        } else {
            break;
        }
    }

    len
}

fn starts_with_bare_command(body: &str) -> bool {
    let trimmed = body.trim_start();
    if trimmed.starts_with('|') {
        return true;
    }
    let word_len = trimmed
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(trimmed.len());
    if word_len == 0 {
        return false;
    }
    let word = &trimmed[..word_len];
    let after = &trimmed[word_len..];
    if !after.is_empty() && !after.starts_with(char::is_whitespace) {
        return false;
    }
    matches!(
        word.to_ascii_lowercase().as_str(),
        "stats"
            | "chart"
            | "streamstats"
            | "eventstats"
            | "timechart"
            | "where"
            | "sort"
            | "head"
            | "tail"
            | "table"
            | "fields"
            | "rename"
            | "lookup"
            | "eval"
            | "dedup"
            | "bin"
            | "rex"
            | "top"
            | "rare"
            | "transaction"
            | "fillnull"
            | "mvexpand"
            | "spath"
            | "append"
            | "join"
            | "format"
            | "return"
            | "risk"
            | "prevalence"
            | "sample"
            | "reverse"
            | "sequence"
            | "funnel"
            | "anomaly"
            | "inputlookup"
            | "tree"
            | "resolve_identity"
            | "asset"
            | "cloud"
            | "lateral"
            | "ai"
            | "output"
            | "baseline"
    )
}

fn scan_regex_literal_len(rem: &str) -> Option<usize> {
    if !rem.starts_with('/') || rem.starts_with("//") || rem.starts_with("/*") {
        return None;
    }
    let mut chars = rem[1..].char_indices();
    while let Some((idx, c)) = chars.next() {
        match c {
            '\\' => {
                chars.next()?;
            }
            '\n' | '\r' => return None,
            '/' => {
                let end = 1 + idx + 1;
                let next_ok = rem[end..]
                    .chars()
                    .next()
                    .is_none_or(|nc| nc.is_whitespace() || matches!(nc, ')' | '|' | ',' | ']' | ';'));
                if next_ok {
                    return Some(end);
                }
                return None;
            }
            _ => {}
        }
    }
    None
}

/// Rewrite `class_uid = <old>`, `class_uid == <old>`, `class_uid = "<old>"`,
/// or `class_uid IN (<old>, ...)` starting at `rem` (which begins with `class_uid`).
fn try_rewrite_class_uid_clause(
    rem: &str,
    tok_len: usize,
    old_uid: u32,
    new_uid: u32,
) -> Option<(String, usize, bool)> {
    let old_str = old_uid.to_string();
    let new_str = new_uid.to_string();
    let after_tok = &rem[tok_len..];
    let ws1_len = after_tok.len() - after_tok.trim_start().len();
    let op_start = &after_tok[ws1_len..];

    // Form 1: `class_uid = <val>` or `class_uid == <val>` (not `=~`).
    let eq_op_len = if op_start.starts_with("==") {
        Some(2)
    } else if op_start.starts_with('=') && !op_start.starts_with("=~") {
        Some(1)
    } else {
        None
    };

    if let Some(op_len) = eq_op_len {
        let after_op = &op_start[op_len..];
        let ws2_len = after_op.len() - after_op.trim_start().len();
        let val_start = &after_op[ws2_len..];
        let prefix_len = tok_len + ws1_len + op_len + ws2_len;

        if let Some((quoted_repl, val_consumed)) =
            match_uid_token(val_start, &old_str, &new_str)
        {
            let mut out = String::with_capacity(prefix_len + quoted_repl.len());
            out.push_str(&rem[..prefix_len]);
            out.push_str(&quoted_repl);
            return Some((out, prefix_len + val_consumed, true));
        }
        return None;
    }

    // Form 2: `class_uid IN (...)` or `class_uid IN [...]`.
    if op_start
        .get(..2)
        .is_some_and(|p| p.eq_ignore_ascii_case("in"))
        && op_start[2..]
            .chars()
            .next()
            .is_some_and(|c| c.is_whitespace() || c == '(' || c == '[')
    {
        let after_in = &op_start[2..];
        let ws2_len = after_in.len() - after_in.trim_start().len();
        let list_start = &after_in[ws2_len..];
        let (open_ch, close_ch) = match list_start.chars().next() {
            Some('(') => ('(', ')'),
            Some('[') => ('[', ']'),
            _ => return None,
        };
        let list_open_offset = tok_len + ws1_len + 2 + ws2_len;
        let inner = &rem[list_open_offset + 1..];

        // Do not rewrite subsearches `[search ...]` or `[dataset=...]`.
        if open_ch == '[' {
            let trimmed_inner = inner.trim_start();
            if trimmed_inner
                .get(..6)
                .is_some_and(|h| h.eq_ignore_ascii_case("search"))
                || trimmed_inner
                    .get(..8)
                    .is_some_and(|h| h.eq_ignore_ascii_case("dataset="))
                || trimmed_inner.contains('|')
            {
                return None;
            }
        }

        let mut out = String::new();
        out.push_str(&rem[..=list_open_offset]);
        let mut pos = 0usize;
        let mut list_changed = false;
        let mut found_close = false;

        while pos < inner.len() {
            let s = &inner[pos..];
            let ch = s.chars().next().unwrap();
            if ch == close_ch {
                out.push(ch);
                pos += ch.len_utf8();
                found_close = true;
                break;
            }
            if ch.is_whitespace() || ch == ',' {
                out.push(ch);
                pos += ch.len_utf8();
                continue;
            }
            if let Some((repl, consumed)) = match_uid_token(s, &old_str, &new_str) {
                out.push_str(&repl);
                pos += consumed;
                list_changed = true;
                continue;
            }
            if ch == '"' || ch == '\'' {
                let end = s[1..]
                    .find(ch)
                    .map(|idx| 1 + idx + 1)
                    .unwrap_or(s.len());
                out.push_str(&s[..end]);
                pos += end;
                continue;
            }
            // Consume any other non-delimiter token verbatim.
            let tok_end = s
                .find(|c: char| c.is_whitespace() || c == ',' || c == close_ch)
                .unwrap_or(s.len());
            let advance = tok_end.max(ch.len_utf8());
            out.push_str(&s[..advance]);
            pos += advance;
        }

        if found_close {
            return Some((out, list_open_offset + 1 + pos, list_changed));
        }
    }

    None
}

fn match_uid_token(s: &str, old_str: &str, new_str: &str) -> Option<(String, usize)> {
    // Quoted `"<old>"` or `'<old>'`.
    for quote in ['"', '\''] {
        if let Some(rest) = s.strip_prefix(quote) {
            if let Some(after_val) = rest.strip_prefix(old_str) {
                if after_val.starts_with(quote) {
                    return Some((format!("{quote}{new_str}{quote}"), old_str.len() + 2));
                }
            }
            return None;
        }
    }
    // Unquoted `<old>` followed by a clean boundary.
    if let Some(after_val) = s.strip_prefix(old_str) {
        let boundary_ok = after_val
            .chars()
            .next()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_' || c == '.'));
        if boundary_ok {
            return Some((new_str.to_string(), old_str.len()));
        }
    }
    None
}

fn rewrite_body_tokens(
    body: &str,
    active_renames: &[(String, String)],
    active_class_uid_remap: Option<(u32, u32)>,
) -> (String, bool, HashSet<String>) {
    let mut out = String::with_capacity(body.len());
    let mut changed = false;
    let mut applied_news: HashSet<String> = HashSet::new();

    let mut in_pipe_stack: Vec<bool> = vec![starts_with_bare_command(body)];
    let mut after_base_comparator = false;
    let mut after_eq_op = false;
    let mut prev_word_was_not = false;
    let mut prev_char_ws_or_start = true;

    let mut i = 0usize;
    let len = body.len();

    while i < len {
        let rem = &body[i..];
        let c = rem.chars().next().unwrap();

        // 1. Whitespace.
        if c.is_whitespace() {
            out.push(c);
            i += c.len_utf8();
            prev_char_ws_or_start = true;
            continue;
        }

        // 2. Comments (`//...` or `/*...*/` at whitespace/start boundary).
        if c == '/' && prev_char_ws_or_start {
            if rem.starts_with("//") {
                let end = rem.find(['\n', '\r']).unwrap_or(rem.len());
                out.push_str(&rem[..end]);
                i += end;
                prev_char_ws_or_start = false;
                continue;
            }
            if rem.starts_with("/*") {
                let end = rem[2..]
                    .find("*/")
                    .map(|idx| 2 + idx + 2)
                    .unwrap_or(rem.len());
                out.push_str(&rem[..end]);
                i += end;
                prev_char_ws_or_start = false;
                continue;
            }
        }

        // 3. Quoted string literals (`"..."` / `'...'`, nPL literal-backslash semantics).
        if c == '"' || c == '\'' {
            let end = rem[1..]
                .find(c)
                .map(|idx| 1 + idx + 1)
                .unwrap_or(rem.len());
            out.push_str(&rem[..end]);
            i += end;
            after_base_comparator = false;
            after_eq_op = false;
            prev_word_was_not = false;
            prev_char_ws_or_start = false;
            continue;
        }

        // 4. Regex literals immediately following `=` / `==` / `!=`.
        if c == '/' && after_eq_op {
            if let Some(rlen) = scan_regex_literal_len(rem) {
                out.push_str(&rem[..rlen]);
                i += rlen;
                after_base_comparator = false;
                after_eq_op = false;
                prev_word_was_not = false;
                prev_char_ws_or_start = false;
                continue;
            }
        }

        // 5. Unquoted filter value right after a base-search comparator
        //    (e.g. `message=unmapped.foo`, `earliest=-24h`, `file.path=/var/log/syslog`).
        //    A function call (`field = lower(other_field)`) resets the flag so its
        //    arguments are still rewritten.
        if after_base_comparator {
            if c.is_ascii_alphabetic() || c == '_' {
                let id_len = scan_field_token_len(rem);
                if id_len > 0 && rem[id_len..].starts_with('(') {
                    out.push_str(&rem[..id_len]);
                    i += id_len;
                    after_base_comparator = false;
                    after_eq_op = false;
                    prev_word_was_not = false;
                    prev_char_ws_or_start = false;
                    continue;
                }
            }
            if is_unquoted_value_char_local(c) {
                let vlen = rem
                    .find(|ch: char| !is_unquoted_value_char_local(ch))
                    .unwrap_or(rem.len());
                out.push_str(&rem[..vlen]);
                i += vlen;
                after_base_comparator = false;
                after_eq_op = false;
                prev_word_was_not = false;
                prev_char_ws_or_start = false;
                continue;
            }
        }

        // 6. Pipe and subsearch brackets.
        if c == '|' {
            if rem.starts_with("||") {
                out.push_str("||");
                i += 2;
            } else {
                out.push('|');
                i += 1;
                if let Some(top) = in_pipe_stack.last_mut() {
                    *top = true;
                }
            }
            after_base_comparator = false;
            after_eq_op = false;
            prev_word_was_not = false;
            prev_char_ws_or_start = false;
            continue;
        }
        if c == '[' {
            out.push('[');
            i += 1;
            in_pipe_stack.push(false);
            after_base_comparator = false;
            after_eq_op = false;
            prev_word_was_not = false;
            prev_char_ws_or_start = false;
            continue;
        }
        if c == ']' {
            out.push(']');
            i += 1;
            if in_pipe_stack.len() > 1 {
                in_pipe_stack.pop();
            }
            after_base_comparator = false;
            after_eq_op = false;
            prev_word_was_not = false;
            prev_char_ws_or_start = false;
            continue;
        }

        // 7. Comparison operators.
        let op_str = if rem.starts_with("==") {
            Some("==")
        } else if rem.starts_with("!=") {
            Some("!=")
        } else if rem.starts_with("<=") {
            Some("<=")
        } else if rem.starts_with(">=") {
            Some(">=")
        } else if rem.starts_with("=~") {
            Some("=~")
        } else if rem.starts_with("!~") {
            Some("!~")
        } else if matches!(c, '=' | '<' | '>') {
            Some(&rem[..1])
        } else {
            None
        };
        if let Some(op) = op_str {
            out.push_str(op);
            i += op.len();
            after_eq_op = matches!(op, "=" | "==" | "!=");
            after_base_comparator = !*in_pipe_stack.last().unwrap_or(&false);
            prev_word_was_not = false;
            prev_char_ws_or_start = false;
            continue;
        }

        // 8. Field identifier or keyword token.
        if c.is_ascii_alphabetic() || c == '_' {
            let tok_len = scan_field_token_len(rem);
            let tok = &rem[..tok_len];
            let followed_by_lparen = rem[tok_len..].starts_with('(');

            if !followed_by_lparen && !prev_word_was_not && tok.eq_ignore_ascii_case("class_uid") {
                if let Some((old_uid, new_uid)) = active_class_uid_remap {
                    if let Some((repl, consumed, did_change)) =
                        try_rewrite_class_uid_clause(rem, tok_len, old_uid, new_uid)
                    {
                        out.push_str(&repl);
                        i += consumed;
                        if did_change {
                            changed = true;
                        }
                        after_base_comparator = false;
                        after_eq_op = false;
                        prev_word_was_not = false;
                        prev_char_ws_or_start = false;
                        continue;
                    }
                }
            }

            if !followed_by_lparen {
                let tok_norm = normalize_impact_field_path(tok);
                if let Some((_, new_name)) = active_renames
                    .iter()
                    .find(|(old_name, _)| tok_norm == *old_name)
                {
                    out.push_str(new_name);
                    changed = true;
                    applied_news.insert(new_name.clone());
                } else {
                    out.push_str(tok);
                }
            } else {
                out.push_str(tok);
            }

            let in_pipe = *in_pipe_stack.last().unwrap_or(&false);
            after_base_comparator = !in_pipe
                && !followed_by_lparen
                && (tok.eq_ignore_ascii_case("contains")
                    || tok.eq_ignore_ascii_case("like")
                    || tok.eq_ignore_ascii_case("startswith")
                    || tok.eq_ignore_ascii_case("endswith"));
            prev_word_was_not = !followed_by_lparen && tok.eq_ignore_ascii_case("not");
            after_eq_op = false;
            prev_char_ws_or_start = false;
            i += tok_len;
            continue;
        }

        // 9. Any other character (punctuation, digits, operators).
        out.push(c);
        i += c.len_utf8();
        after_base_comparator = false;
        after_eq_op = false;
        prev_word_was_not = false;
        prev_char_ws_or_start = false;
    }

    (out, changed, applied_news)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn u32_set(items: &[u32]) -> BTreeSet<u32> {
        items.iter().copied().collect()
    }

    #[test]
    fn extracts_fields_scope_and_output_columns_from_piped_query() {
        let q = r#"dataset=logs source_type="FortiGate" class_uid=4001 unmapped.src_zone="trust" | eval total_bytes = traffic.bytes_in + traffic.bytes_out | where total_bytes > 1000 | stats sum(total_bytes) as grand_total, dc(unmapped.app_id) as apps by src_endpoint.ip, unmapped.src_zone | sort -grand_total | head 25"#;
        let refs = extract_query_field_refs(q);

        assert!(refs.parsed_ok);
        assert_eq!(refs.source_types, set(&["fortigate"]));
        assert!(refs.excluded_source_types.is_empty());
        assert_eq!(refs.class_uids, u32_set(&[4001]));
        assert_eq!(
            refs.referenced_fields,
            set(&[
                "src_endpoint.ip",
                "traffic.bytes_in",
                "traffic.bytes_out",
                "unmapped.app_id",
                "unmapped.src_zone",
            ])
        );
        // Derived aliases (`total_bytes`, `grand_total`, `apps`) and meta fields
        // (`source_type`, `class_uid`, `dataset`) must NOT appear in `referenced_fields`.
        assert!(!refs.referenced_fields.contains("total_bytes"));
        assert!(!refs.referenced_fields.contains("grand_total"));
        assert!(!refs.referenced_fields.contains("apps"));
        assert!(!refs.referenced_fields.contains("source_type"));
        assert!(!refs.referenced_fields.contains("class_uid"));
        assert_eq!(
            refs.output_columns,
            vec!["src_endpoint.ip", "unmapped.src_zone", "grand_total", "apps"]
        );
    }

    #[test]
    fn keeps_field_referenced_before_pipeline_reassignment() {
        let q = r#"metadata.log_source="acme_vpn" unmapped.score > 50 | eval unmapped.score = unmapped.score * 2 | where unmapped.score > 150"#;
        let refs = extract_query_field_refs(q);

        assert!(refs.parsed_ok);
        assert_eq!(refs.source_types, set(&["acme_vpn"]));
        assert!(refs.referenced_fields.contains("unmapped.score"));

        // Conversely, a field created purely by `eval` and only referenced after
        // must NOT appear in `referenced_fields`.
        let q2 = r#"metadata.log_source="acme_vpn" | eval derived_score = traffic.bytes_in * 2 | where derived_score > 100"#;
        let refs2 = extract_query_field_refs(q2);
        assert!(refs2.parsed_ok);
        assert!(refs2.referenced_fields.contains("traffic.bytes_in"));
        assert!(!refs2.referenced_fields.contains("derived_score"));
    }

    #[test]
    fn handles_negated_and_disjunctive_source_types_and_class_in_lists() {
        let q = r#"NOT source_type="audit" source_type!="internal" class_uid IN (3002, 3003) user.name="alice""#;
        let refs = extract_query_field_refs(q);

        assert!(refs.parsed_ok);
        assert!(refs.source_types.is_empty());
        assert_eq!(refs.excluded_source_types, set(&["audit", "internal"]));
        assert_eq!(refs.class_uids, u32_set(&[3002, 3003]));
        assert_eq!(refs.referenced_fields, set(&["user.name"]));

        // Disjunction of positive source_types collects both.
        let q_or = r#"(source_type=fortigate OR metadata.log_source="paloalto") unmapped.zone="dmz""#;
        let refs_or = extract_query_field_refs(q_or);
        assert_eq!(refs_or.source_types, set(&["fortigate", "paloalto"]));
        assert!(refs_or.excluded_source_types.is_empty());

        // `NOT (A AND B)` is `NOT A OR NOT B`, which must NOT exclude `fortigate`.
        let q_demorgan = r#"NOT (source_type="fortigate" AND status_id=1) unmapped.zone="dmz""#;
        let refs_dm = extract_query_field_refs(q_demorgan);
        assert!(refs_dm.excluded_source_types.is_empty());

        // `NOT (A OR B)` is `NOT A AND NOT B`, which excludes both.
        let q_nor = r#"NOT (source_type="fortigate" OR source_type="paloalto") unmapped.zone="dmz""#;
        let refs_nor = extract_query_field_refs(q_nor);
        assert_eq!(refs_nor.excluded_source_types, set(&["fortigate", "paloalto"]));
    }

    #[test]
    fn extracts_fields_across_advanced_commands_and_subsearches() {
        let q = r#"source_type=okta | rex field=unmapped.raw_msg "(?<extracted_user>\w+)" | rename unmapped.client_ip as client_ip | lookup geo client_ip OUTPUT country | where searchmatch("unmapped.risk_tag=high") | stats count(eval(unmapped.mfa_ok=true)) as ok_cnt, sum(unmapped.a + unmapped.b) as ab by extracted_user, country | table extracted_user as actor, ok_cnt, ab"#;
        let refs = extract_query_field_refs(q);

        assert!(refs.parsed_ok);
        assert_eq!(
            refs.referenced_fields,
            set(&[
                "unmapped.a",
                "unmapped.b",
                "unmapped.client_ip",
                "unmapped.mfa_ok",
                "unmapped.raw_msg",
                "unmapped.risk_tag",
            ])
        );
        assert!(!refs.referenced_fields.contains("extracted_user"));
        assert!(!refs.referenced_fields.contains("client_ip"));
        assert!(!refs.referenced_fields.contains("country"));
        assert!(!refs.referenced_fields.contains("ok_cnt"));
        assert_eq!(refs.output_columns, vec!["actor", "ok_cnt", "ab"]);
    }

    #[test]
    fn extracts_subsearch_fields_and_ignores_non_log_subsearch_fields() {
        let q = r#"class_uid=1007 device.hostname IN [source_type=fortigate unmapped.host_tag="corp" | return unmapped.host_tag] | join trace_id [dataset=spans service_name=checkout | stats avg(duration_ns) as avg_lat by trace_id] | where avg_lat > 500"#;
        let refs = extract_query_field_refs(q);

        assert!(refs.parsed_ok);
        // P1-9: subsearch `source_type=fortigate` MUST NOT leak into the outer query's scope!
        assert!(
            refs.source_types.is_empty(),
            "subsearch source_type must stay isolated from outer query scope"
        );
        assert_eq!(refs.class_uids, u32_set(&[1007]));
        assert!(refs.referenced_fields.contains("device.hostname"));
        assert!(refs.referenced_fields.contains("trace_id"));
        assert!(!refs.referenced_fields.contains("unmapped.host_tag"));

        // Subsearch scope & fields are tracked independently in `subsearches`.
        assert_eq!(refs.subsearches.len(), 1);
        assert_eq!(refs.subsearches[0].source_types, set(&["fortigate"]));
        assert!(refs.subsearches[0]
            .referenced_fields
            .contains("unmapped.host_tag"));
        assert!(refs.all_referenced_fields().contains("unmapped.host_tag"));

        // Spans subsearch fields and its derived alias must not leak into logs refs.
        assert!(!refs.all_referenced_fields().contains("service_name"));
        assert!(!refs.all_referenced_fields().contains("duration_ns"));
        assert!(!refs.all_referenced_fields().contains("avg_lat"));
    }

    #[test]
    fn extracts_timechart_and_fields_output_columns() {
        let tc = extract_query_field_refs(
            r#"source_type=nginx | timechart span=1h count() as hits by http_response.code"#,
        );
        assert!(tc.parsed_ok);
        assert_eq!(tc.output_columns, vec!["time_bucket", "http_response.code", "hits"]);

        let f_keep = extract_query_field_refs(
            r#"source_type=nginx | fields timestamp, unmapped.upstream, http_response.code"#,
        );
        assert_eq!(
            f_keep.output_columns,
            vec!["timestamp", "unmapped.upstream", "http_response.code"]
        );

        let f_drop = extract_query_field_refs(
            r#"source_type=nginx | table src_endpoint.ip, unmapped.tmp, status_id | fields - unmapped.tmp"#,
        );
        assert_eq!(f_drop.output_columns, vec!["src_endpoint.ip", "status_id"]);
    }

    #[test]
    fn handles_unparseable_query_gracefully() {
        let refs = extract_query_field_refs("source_type=acme | stats (((((");
        assert!(!refs.parsed_ok);
        assert!(refs.referenced_fields.is_empty());
        assert!(!query_matches_parser_scope(
            &refs,
            "acme",
            &[4001],
            &[4001],
            &set(&["unmapped.foo"])
        ));
    }

    #[test]
    fn scope_matching_rules_respect_exclusions_wildcards_classes_and_diff_fields() {
        let diff_fields = set(&["unmapped.src_zone", "unmapped.rule_id"]);

        // 1. Positive exact & case-insensitive match.
        let r_exact = extract_query_field_refs(r#"source_type="FortiGate" | stats count()"#);
        assert!(query_matches_parser_scope(&r_exact, "fortigate", &[4001], &[4001], &diff_fields));
        assert!(!query_matches_parser_scope(&r_exact, "paloalto", &[4001], &[4001], &diff_fields));

        // 2. Wildcard source_type match.
        let r_wild = extract_query_field_refs(r#"source_type="forti*" unmapped.src_zone="dmz""#);
        assert!(query_matches_parser_scope(&r_wild, "fortigate", &[4001], &[4001], &diff_fields));
        assert!(!query_matches_parser_scope(&r_wild, "paloalto", &[4001], &[4001], &diff_fields));

        // 3. Excluded source_type returns false even if diff field matches.
        let r_excl = extract_query_field_refs(r#"source_type!="fortigate" unmapped.src_zone="dmz""#);
        assert!(!query_matches_parser_scope(&r_excl, "fortigate", &[4001], &[4001], &diff_fields));
        assert!(query_matches_parser_scope(&r_excl, "paloalto", &[4001], &[4001], &diff_fields));

        // 4. No source_type, class_uid matches old or new class.
        let r_cls = extract_query_field_refs(r#"class_uid=4001 src_endpoint.ip="10.0.0.1""#);
        assert!(query_matches_parser_scope(&r_cls, "fortigate", &[4001], &[4003], &diff_fields));
        assert!(!query_matches_parser_scope(&r_cls, "fortigate", &[3002], &[3003], &diff_fields));

        let r_cls_new = extract_query_field_refs(r#"class_uid=4003 | stats count()"#);
        assert!(query_matches_parser_scope(&r_cls_new, "fortigate", &[4001], &[4003], &diff_fields));

        // 5. Completely unscoped query: matches ONLY if referencing a tracked diff field.
        let r_generic = extract_query_field_refs(r#"* | stats count() by device.hostname"#);
        assert!(!query_matches_parser_scope(
            &r_generic,
            "fortigate",
            &[4001],
            &[4001],
            &diff_fields
        ));

        let r_unscoped_hit = extract_query_field_refs(r#"unmapped.src_zone="dmz" | stats count()"#);
        assert!(query_matches_parser_scope(
            &r_unscoped_hit,
            "fortigate",
            &[4001],
            &[4001],
            &diff_fields
        ));
    }

    #[test]
    fn deterministic_rewrite_handles_longest_prefix_quotes_comments_dataset_and_class_uid() {
        let q = concat!(
            "dataset=logs ",
            "// preserve unmapped.foo comment\n",
            r#"source_type=acme class_uid=4001 unmapped.foo="unmapped.foo" unmapped.foo.bar='unmapped.foo.bar' message=unmapped.foo | "#,
            r#"eval ratio = unmapped.foo.bar / 2 | stats count() by unmapped.foo, unmapped.foo.bar | table unmapped.foo as f, unmapped.foo.bar"#
        );
        let renames = vec![
            ("unmapped.foo".to_string(), "user.name".to_string()),
            ("unmapped.foo.bar".to_string(), "traffic.bytes_in".to_string()),
        ];

        let rewritten = deterministic_rewrite_npl(q, &renames, Some((4001, 4003)))
            .expect("rewrite should succeed");

        assert!(rewritten.starts_with("dataset=logs // preserve unmapped.foo comment\n"));
        assert!(rewritten.contains("class_uid=4003"));
        assert!(rewritten.contains(r#"user.name="unmapped.foo""#));
        assert!(rewritten.contains(r#"traffic.bytes_in='unmapped.foo.bar'"#));
        assert!(rewritten.contains("message=unmapped.foo"));
        assert!(rewritten.contains("eval ratio = traffic.bytes_in / 2"));
        assert!(rewritten.contains("by user.name, traffic.bytes_in"));
        assert!(rewritten.contains("table user.name as f, traffic.bytes_in"));

        let after_refs = extract_query_field_refs(&rewritten);
        assert!(after_refs.parsed_ok);
        assert_eq!(after_refs.class_uids, u32_set(&[4003]));
        assert!(!after_refs.referenced_fields.contains("unmapped.foo"));
        assert!(!after_refs.referenced_fields.contains("unmapped.foo.bar"));
        assert!(after_refs.referenced_fields.contains("user.name"));
        assert!(after_refs.referenced_fields.contains("traffic.bytes_in"));
    }

    #[test]
    fn deterministic_rewrite_does_not_half_replace_longer_path() {
        let q = r#"source_type=acme unmapped.foo="a" unmapped.foo.bar="b""#;
        let renames = vec![("unmapped.foo".to_string(), "user.name".to_string())];

        let rewritten = deterministic_rewrite_npl(q, &renames, None).expect("rewrite should succeed");
        assert_eq!(
            rewritten,
            r#"source_type=acme user.name="a" unmapped.foo.bar="b""#
        );

        // If ONLY `unmapped.foo.bar` is in the query, renaming `unmapped.foo` changes nothing -> None.
        let q_only_child = r#"source_type=acme unmapped.foo.bar="b""#;
        assert_eq!(deterministic_rewrite_npl(q_only_child, &renames, None), None);
    }

    #[test]
    fn deterministic_rewrite_handles_class_uid_in_list_and_ignores_negated_class_uid() {
        let q = r#"source_type=acme class_uid IN (4001, 4002) | stats count()"#;
        let rewritten =
            deterministic_rewrite_npl(q, &[], Some((4001, 4003))).expect("should rewrite IN list");
        assert_eq!(
            rewritten,
            r#"source_type=acme class_uid IN (4003, 4002) | stats count()"#
        );

        // Negated class_uid must NOT be rewritten.
        let q_neg = r#"source_type=acme class_uid!=4001 | stats count()"#;
        assert_eq!(deterministic_rewrite_npl(q_neg, &[], Some((4001, 4003))), None);

        // Prefix collision (`40010` vs `4001`) must NOT be touched.
        let q_other = r#"source_type=acme class_uid=40010 | stats count()"#;
        assert_eq!(deterministic_rewrite_npl(q_other, &[], Some((4001, 4003))), None);
    }

    #[test]
    fn deterministic_rewrite_skips_regex_literals_and_returns_none_when_incomplete() {
        // Regex literal containing the old field text stays untouched.
        let q_re = r#"source_type=acme unmapped.path=/unmapped\.path\/v1/ | table unmapped.path"#;
        let renames = vec![("unmapped.path".to_string(), "file.path".to_string())];
        let rewritten =
            deterministic_rewrite_npl(q_re, &renames, None).expect("should rewrite around regex");
        assert_eq!(
            rewritten,
            r#"source_type=acme file.path=/unmapped\.path\/v1/ | table file.path"#
        );

        // If `old` lives inside `searchmatch("...")`, skipping quotes leaves it in the AST,
        // so the post-rewrite verification MUST fail closed and return `None`.
        let q_sm = r#"source_type=acme | where searchmatch("unmapped.path=foo")"#;
        assert_eq!(deterministic_rewrite_npl(q_sm, &renames, None), None);

        // Empty rename list & no class remap -> None.
        assert_eq!(deterministic_rewrite_npl(q_re, &[], None), None);
    }

    #[test]
    fn deterministic_rewrite_handles_sort_rex_subsearch_and_function_args() {
        let q = r#"source_type=acme lower(unmapped.user)="admin" id IN [source_type=acme unmapped.user="root" | return id] | rex field=unmapped.user "(?<u_part>\w+)" | sort -unmapped.user"#;
        let renames = vec![("unmapped.user".to_string(), "user.name".to_string())];
        let rewritten = deterministic_rewrite_npl(q, &renames, None).expect("should rewrite all positions");
        assert_eq!(
            rewritten,
            r#"source_type=acme lower(user.name)="admin" id IN [source_type=acme user.name="root" | return id] | rex field=user.name "(?<u_part>\w+)" | sort -user.name"#
        );
    }

    #[test]
    fn deterministic_rewrite_ignores_derived_alias_collision() {
        // `status` is created purely by `eval`, never read as a base field.
        let q = r#"source_type=acme | eval status = "ok" | where status = "ok""#;
        let renames = vec![("status".to_string(), "status_id".to_string())];
        assert_eq!(deterministic_rewrite_npl(q, &renames, None), None);
    }

    #[test]
    fn deterministic_rewrite_handles_chained_renames_single_pass() {
        let q = r#"source_type=acme unmapped.a="1" unmapped.b="2" | table unmapped.a, unmapped.b"#;
        let renames = vec![
            ("unmapped.a".to_string(), "unmapped.b".to_string()),
            ("unmapped.b".to_string(), "user.name".to_string()),
        ];
        let rewritten =
            deterministic_rewrite_npl(q, &renames, None).expect("single-pass chain should succeed");
        assert_eq!(
            rewritten,
            r#"source_type=acme unmapped.b="1" user.name="2" | table unmapped.b, user.name"#
        );
    }

    #[test]
    fn deterministic_rewrite_handles_hyphenated_and_escaped_unmapped_and_glued_quotes() {
        let q = r#"source_type=k8s unmapped.x-forwarded-for="1.2.3.4" unmapped.a~1b="x" unmapped.foo."bar.baz"="z""#;
        let renames = vec![
            ("unmapped.x-forwarded-for".to_string(), "src_endpoint.ip".to_string()),
            ("unmapped.a~1b".to_string(), "file.name".to_string()),
            ("unmapped.foo".to_string(), "user.name".to_string()),
        ];
        let rewritten =
            deterministic_rewrite_npl(q, &renames, None).expect("should rewrite special unmapped keys");
        assert_eq!(
            rewritten,
            r#"source_type=k8s src_endpoint.ip="1.2.3.4" file.name="x" unmapped.foo."bar.baz"="z""#
        );
    }

    #[test]
    fn deterministic_rewrite_handles_dataset_pipe_where_class_uid_time_modifiers_and_invalid_target() {
        let q = r#"dataset=logs | where class_uid == "4001" AND unmapped.zone == "dmz" | stats count() by unmapped.zone"#;
        let renames = vec![("unmapped.zone".to_string(), "src_endpoint.zone".to_string())];
        let rewritten = deterministic_rewrite_npl(q, &renames, Some((4001, 4003)))
            .expect("should rewrite dataset-piped query and quoted class_uid");
        assert_eq!(
            rewritten,
            r#"dataset=logs | where class_uid == "4003" AND src_endpoint.zone == "dmz" | stats count() by src_endpoint.zone"#
        );

        let q_tm = r#"source_type=acme earliest=-24h latest=now unmapped.zone="dmz""#;
        let rewritten_tm =
            deterministic_rewrite_npl(q_tm, &renames, None).expect("should preserve time modifiers");
        assert_eq!(
            rewritten_tm,
            r#"source_type=acme earliest=-24h latest=now src_endpoint.zone="dmz""#
        );

        // Invalid syntax in replacement target must fail re-parse and return None.
        let bad_renames = vec![("unmapped.zone".to_string(), "bad field (((".to_string())];
        assert_eq!(deterministic_rewrite_npl(q_tm, &bad_renames, None), None);
    }

    #[test]
    fn extracts_fields_from_security_and_analytics_commands_and_preserves_output_shape_updates() {
        // Sequential eval assignments: `a` derived before `b` uses it.
        let q_eval = r#"source_type=acme | eval a = unmapped.x, b = a + unmapped.y | where b > 10 | stats count() as hits by unmapped.z | rename unmapped.z as zone | eval pct = hits * 100"#;
        let refs_eval = extract_query_field_refs(q_eval);
        assert!(refs_eval.parsed_ok);
        assert_eq!(
            refs_eval.referenced_fields,
            set(&["unmapped.x", "unmapped.y", "unmapped.z"])
        );
        assert_eq!(refs_eval.output_columns, vec!["zone", "hits", "pct"]);

        // Security / analytics commands: transaction, anomaly, tree, risk, mvexpand, spath, top.
        let q_sec = r#"source_type=acme | mvexpand unmapped.tags | spath input=unmapped.payload path=a.b | risk score=unmapped.sev entity=unmapped.actor | top limit=5 unmapped.tags_expanded by unmapped.actor"#;
        let refs_sec = extract_query_field_refs(q_sec);
        assert!(refs_sec.parsed_ok);
        assert_eq!(
            refs_sec.referenced_fields,
            set(&["unmapped.actor", "unmapped.payload", "unmapped.sev", "unmapped.tags"])
        );
        assert!(!refs_sec.referenced_fields.contains("unmapped.tags_expanded"));
        assert_eq!(
            refs_sec.output_columns,
            vec!["unmapped.actor", "unmapped.tags_expanded", "count", "percent"]
        );

        let q_tree = r#"source_type=edr | tree parent=unmapped.ppid child=unmapped.pid label=unmapped.proc detail=unmapped.cmd"#;
        let refs_tree = extract_query_field_refs(q_tree);
        assert!(refs_tree.parsed_ok);
        assert_eq!(
            refs_tree.referenced_fields,
            set(&["unmapped.cmd", "unmapped.pid", "unmapped.ppid", "unmapped.proc"])
        );

        let q_anom = r#"source_type=fw | anomaly sum(unmapped.bytes) by unmapped.host threshold=3 | where is_anomaly=true"#;
        let refs_anom = extract_query_field_refs(q_anom);
        assert!(refs_anom.parsed_ok);
        assert_eq!(refs_anom.referenced_fields, set(&["unmapped.bytes", "unmapped.host"]));
        assert!(!refs_anom.referenced_fields.contains("is_anomaly"));
    }

    #[test]
    fn p0_1_class_scoped_query_falls_through_when_emitted_classes_unknown_and_matches_emitted() {
        let q = r#"class_uid=3002 status_id=2 unmapped.auth_method="x""#;
        let refs = extract_query_field_refs(q);
        assert!(refs.parsed_ok);
        assert_eq!(refs.class_uids, u32_set(&[3002]));
        assert!(!refs.class_scope_unconstrained);

        let diff_fields = set(&["unmapped.auth_method"]);
        // When parser emitted class_uids are unknown/empty, MUST fall through to
        // tracked-field intersection instead of returning false!
        assert!(query_matches_parser_scope(
            &refs,
            "okta_system",
            &[],
            &[],
            &diff_fields
        ));
        // When parser emits class_uid 3002 with NO class flip, MUST match!
        assert!(query_matches_parser_scope(
            &refs,
            "okta_system",
            &[3002],
            &[3002],
            &diff_fields
        ));
        // When parser ONLY emits a different class (4001), class_uid=3002 does not match.
        assert!(!query_matches_parser_scope(
            &refs,
            "okta_system",
            &[4001],
            &[4001],
            &diff_fields
        ));
    }

    #[test]
    fn p1_9_or_branch_scope_unscopes_query_and_multi_slug_matches() {
        // Non-exhaustive OR branch must leave source_types EMPTY (unscoped), not narrowed to aws!
        let q_or = r#"metadata.log_source="aws_cloudtrail" OR unmapped.auth_method="x""#;
        let refs_or = extract_query_field_refs(q_or);
        assert!(refs_or.parsed_ok);
        assert!(
            refs_or.source_types.is_empty(),
            "OR with unconstrained branch must not narrow source_types"
        );
        assert!(query_matches_parser_scope(
            &refs_or,
            "okta_system",
            &[3002],
            &[3002],
            &set(&["unmapped.auth_method"])
        ));

        // Non-exhaustive OR branch on class_uid marks class_scope_unconstrained = true,
        // while still keeping class_uid=4001 in refs.class_uids for class-flip detection.
        let q_cls_or = r#"class_uid=4001 OR unmapped.auth_method="x""#;
        let refs_cls_or = extract_query_field_refs(q_cls_or);
        assert!(refs_cls_or.class_scope_unconstrained);
        assert_eq!(refs_cls_or.class_uids, u32_set(&[4001]));
        assert!(query_matches_parser_scope(
            &refs_cls_or,
            "okta_system",
            &[3002],
            &[3002],
            &set(&["unmapped.auth_method"])
        ));

        // Full parser slug set matching (parser_name + match_values + emitted metadata.log_source).
        let q_slug = r#"metadata.log_source="pan_traffic" unmapped.rule_id="42""#;
        let refs_slug = extract_query_field_refs(q_slug);
        let slugs = vec![
            "palo_alto_firewall_ocsf".to_string(),
            "palo_alto_firewall".to_string(),
            "pan_traffic".to_string(),
        ];
        assert!(query_matches_parser_scopes(
            &refs_slug,
            &slugs,
            &[4001],
            &[4001],
            &set(&["unmapped.rule_id"])
        ));
        // Exclusion of only ONE slug must not exclude a parser that also emits another slug.
        let q_excl_one = r#"metadata.log_source!="palo_alto_firewall" unmapped.rule_id="42""#;
        let refs_excl_one = extract_query_field_refs(q_excl_one);
        assert!(query_matches_parser_scopes(
            &refs_excl_one,
            &slugs,
            &[4001],
            &[4001],
            &set(&["unmapped.rule_id"])
        ));
    }

    #[test]
    fn p1_11_resolves_ocsf_aliases_matches_prefixes_and_preserves_unmapped_case() {
        // 1. UDM alias `src_ip` resolves via OcsfProfile::resolve to `src_endpoint.ip`.
        let q_alias = r#"metadata.log_source="fw" src_ip="10.0.0.1""#;
        let refs_alias = extract_query_field_refs(q_alias);
        assert!(refs_alias.parsed_ok);
        assert!(refs_alias.referenced_fields.contains("src_endpoint.ip"));

        // 2. Wildcard `table process.*` is NOT dropped and prefix-matches `process.name`.
        let q_wild = r#"metadata.log_source="sysmon" | table process.*, device.hostname"#;
        let refs_wild = extract_query_field_refs(q_wild);
        assert!(refs_wild.parsed_ok);
        assert!(refs_wild.referenced_fields.contains("process.*"));
        assert!(field_paths_match("process.*", "process.name"));
        assert!(field_paths_match("unmapped.vendor", "unmapped.vendor.sub_field"));
        assert!(field_paths_match("unmapped.vendor.sub_field", "unmapped.vendor"));
        assert!(!field_paths_match("unmapped.vendor", "unmapped.vendor2"));

        // 3. `unmapped.*` preserves original key casing in both extraction and rewrite.
        let q_case = r#"metadata.log_source="fw" unmapped.SrcZone="dmz" | stats count() by unmapped.SrcZone"#;
        let refs_case = extract_query_field_refs(q_case);
        assert!(refs_case.referenced_fields.contains("unmapped.SrcZone"));
        assert!(!refs_case.referenced_fields.contains("unmapped.srczone"));

        let renames = vec![("unmapped.SrcZone".to_string(), "unmapped.src_zone".to_string())];
        let rewritten =
            deterministic_rewrite_npl(q_case, &renames, None).expect("case-only unmapped rename");
        assert_eq!(
            rewritten,
            r#"metadata.log_source="fw" unmapped.src_zone="dmz" | stats count() by unmapped.src_zone"#
        );

        // Wrong case must NOT rewrite `unmapped.SrcZone`.
        let wrong_case = vec![("unmapped.srczone".to_string(), "src_endpoint.zone".to_string())];
        assert_eq!(deterministic_rewrite_npl(q_case, &wrong_case, None), None);
    }

    #[test]
    fn r2_p1_1_unicode_fields_never_panic_during_normalization_extraction_or_rewrite() {
        // `abcé` is 5 bytes with `é` spanning bytes 3..5 (byte 4 is NOT a char boundary).
        // `unmàpped.x` has multibyte `à` inside the first 9 bytes; `abcdefghé.x` has `é` spanning bytes 8..10.
        assert_eq!(normalize_impact_field_path("abcé"), "abcé");
        assert_eq!(normalize_impact_field_path("unmàpped.x"), "unmàpped.x");
        assert_eq!(normalize_impact_field_path("abcdefghé.x"), "abcdefghé.x");

        // Scanning queries containing Unicode fields must never panic.
        let refs_abce = extract_query_field_refs("abcé=1");
        let _ = refs_abce.all_referenced_fields();
        let refs_unm = extract_query_field_refs("unmàpped.x=1");
        let _ = refs_unm.all_referenced_fields();
        let refs_wide = extract_query_field_refs(r#"abcdefghé.foo="bar" unmapped.RuleName="x""#);
        assert!(refs_wide.parsed_ok);
        assert!(refs_wide.referenced_fields.contains("unmapped.RuleName"));

        // Deterministic rewriter must also handle Unicode tokens & class_uid edge cases without panicking.
        let renames = vec![("unmapped.RuleName".to_string(), "rule.name".to_string())];
        let rewritten = deterministic_rewrite_npl(
            r#"abcé=1 unmàpped.x=1 abcdefghé.foo="bar" unmapped.RuleName="x""#,
            &renames,
            Some((4001, 4003)),
        );
        if let Some(rw) = rewritten {
            assert!(rw.contains("rule.name"));
        }

        // Non-ASCII 3-byte char right after `class_uid` must never panic on `..2` check.
        let _ = try_rewrite_class_uid_clause("class_uid 中", "class_uid".len(), 4001, 4003);
        let _ = scan_field_token_len("abcdefghé.foo");
    }

    #[test]
    fn r2_p1_2_sampled_class_narrowing_never_excludes_breaking_field_query() {
        let q = r#"class_uid=4003 unmapped.RuleName="x""#;
        let refs = extract_query_field_refs(q);
        assert!(refs.parsed_ok);
        assert_eq!(refs.class_uids, u32_set(&[4003]));

        let breaking = set(&["unmapped.RuleName"]);
        let tracked = set(&["unmapped.RuleName", "dns.query.hostname"]);
        let sources = vec!["sysmon_ocsf".to_string(), "sysmon".to_string()];

        // Even when sampled emitted classes only contain 1007, a query with NO
        // contradicting source filter referencing breaking `unmapped.RuleName` MUST match!
        assert!(query_node_matches_parser_scopes_with_breaking(
            &refs,
            &sources,
            &[1007],
            &[1007],
            &breaking,
            &tracked,
            true,
        ));

        // Contradicting source filter MUST still exclude even when referencing a breaking field.
        let q_other_src = r#"metadata.log_source="aws_cloudtrail" class_uid=4003 unmapped.RuleName="x""#;
        let refs_other_src = extract_query_field_refs(q_other_src);
        assert!(!query_node_matches_parser_scopes_with_breaking(
            &refs_other_src,
            &sources,
            &[1007],
            &[1007],
            &breaking,
            &tracked,
            true,
        ));

        // Non-breaking added field query on a different class IS narrowed when classes are exhaustive,
        // and falls through when classes are dynamic (`class_uids_exhaustive == false`).
        let q_added = r#"class_uid=4003 dns.query.hostname="evil.example""#;
        let refs_added = extract_query_field_refs(q_added);
        assert!(!query_node_matches_parser_scopes_with_breaking(
            &refs_added,
            &sources,
            &[1007],
            &[1007],
            &breaking,
            &tracked,
            true,
        ));
        assert!(query_node_matches_parser_scopes_with_breaking(
            &refs_added,
            &sources,
            &[1007],
            &[1007],
            &breaking,
            &tracked,
            false,
        ));
    }
}
