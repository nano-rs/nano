// SPDX-License-Identifier: AGPL-3.0-or-later

//! Deterministic In-Memory Canary Attack Fixture Replay Engine (`NAN-6444`).
//!
//! Evaluates a detection rule's nPL query against its attached synthetic OCSF 1.10
//! positive attack fixtures ([`CanaryEventFixture`]) purely in memory with zero
//! database or network calls.
//!
//! ## Safety & DoS Invariants (Fail Closed)
//! - Queries exceeding `64 KiB`, empty queries, or syntactically invalid queries fail
//!   every canary fixture (`fired = false`).
//! - Queries exceeding `64` regex/glob/LIKE/wildcard-keyword predicates, or wildcard
//!   keywords exceeding `256` bytes, fail closed before evaluating any fixture.
//! - All glob and wildcard-keyword regexes are pre-compiled once per call with bounded
//!   `RegexBuilder` NFA/DFA limits (`1 MiB`) and cached in a per-call `HashMap`.
//! - Queries containing constructs that cannot be faithfully verified on a single
//!   in-memory event (e.g., `IN [subsearch]`, `ioc=...`, `searchmatch(...)`, `| stats`,
//!   `| lookup`, `| prevalence`, `| join`, `| transaction`, `| sequence`, unsupported
//!   eval functions, invalid/oversized regexes or LIKE patterns) fail closed (`fired = false`)
//!   with an explicit reason.
//! - Top-level `AND` chains are flattened iteratively and evaluated in a single O(N) pass
//!   with short-circuiting; recursive tree walks are stacker-guarded.
//! - Handles full search predicates (`=`, `!=`, `<`, `<=`, `>`, `>=`, `CONTAINS`,
//!   `NOT CONTAINS`, `STARTSWITH`, `ENDSWITH`, `LIKE`, `NOT LIKE`, regex `=/.../`,
//!   `IN (...)`, `NOT IN (...)`, IP literals & CIDR), `AND NOT (...)`, glob wildcards
//!   (`*`, `?`), ASCII case-insensitivity, dotted OCSF 1.10 paths (nested or flattened),
//!   and single-event pipeline stages (`| where`, `| eval` with `EvalStringBudget`,
//!   `| rename`, `| fillnull`, `| fields`, `| table`, `| sort`, `| head`, `| tail`,
//!   `| dedup`, `| risk`).

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::models::detection_rule::CanaryEventFixture;
use crate::query::clickhouse_sql_gen::wildcard_keyword_regex_pattern;
use crate::query::{
    parse_query, strip_comments, Command, Comparator, EvalExpression, Query, SearchExpr, Value,
};
use crate::schema::{FieldResolution, OcsfProfile, SchemaProfile};
use crate::search::post_processing::condition::{
    compile_predicate_regex, evaluate_condition_tri, sql_like_to_regex_pattern,
    validate_post_stage_condition, validate_post_stage_expression,
};
use crate::search::post_processing::eval::{
    evaluate_eval_expression_with_budget, is_valid_cidr, json_scalar_string,
    retained_json_value_bytes, sql_not, EvalStringBudget,
};
use crate::search::post_processing::helpers::{
    get_nested_value, resolve_nested_value, resolve_nested_value_from_map,
};

/// Canonical `SafetyCheck::check_name` used across tuning safety validation and UI proof strips.
pub const CANARY_SAFETY_CHECK_NAME: &str = "Canary Attack Preservation";

/// Maximum nPL query byte length accepted by in-memory canary replay (64 KiB, fail-closed).
pub const MAX_CANARY_QUERY_BYTES: usize = 64 * 1024;

/// Maximum combined regex, glob, `LIKE`/`NOT LIKE`, and wildcard-keyword predicates per query.
pub const MAX_CANARY_REGEX_PREDICATES: usize = 64;

/// Maximum byte length of a single wildcard keyword (`*`/`?`) in canary replay.
pub const MAX_CANARY_WILDCARD_KEYWORD_BYTES: usize = 256;

/// Outcome for a single replayed canary attack fixture.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct CanaryReplayItem {
    /// Optional fixture identifier copied from [`CanaryEventFixture::id`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Short human-readable fixture label copied from [`CanaryEventFixture::name`].
    pub name: String,
    /// Whether the detection query fired on this positive attack fixture.
    pub fired: bool,
    /// Human-readable explanation when `fired == false` (absent when `fired == true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Summary of replaying a rule's canary attack fixtures against an nPL query.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct CanaryReplaySummary {
    /// Total canary fixtures evaluated.
    pub total: usize,
    /// Number of canary fixtures that fired (`fired == true`).
    pub passed: usize,
    /// Number of canary fixtures that failed to fire (`fired == false`).
    pub failed: usize,
    /// `true` iff `failed == 0` (note: vacuously `true` when `total == 0`).
    pub all_passed: bool,
    /// Per-fixture evaluation details in input order.
    pub results: Vec<CanaryReplayItem>,
}

impl CanaryReplaySummary {
    /// Format a compact summary sentence matching the `ProposalProofStrip` contract
    /// (e.g., `"3/3 canary attacks fired"` when passing, or
    /// `"Canary regression: 2/3 canary attacks fired (failed: ...)"` when failing).
    pub fn safety_check_details(&self) -> String {
        if self.all_passed {
            format!("{}/{} canary attacks fired", self.passed, self.total)
        } else {
            let failed_parts: Vec<String> = self
                .results
                .iter()
                .filter(|r| !r.fired)
                .map(|r| match r.reason.as_deref() {
                    Some(reason) => format!("'{}' ({})", r.name, reason),
                    None => format!("'{}'", r.name),
                })
                .collect();
            format!(
                "Canary regression: {}/{} canary attacks fired (failed: {})",
                self.passed,
                self.total,
                failed_parts.join("; ")
            )
        }
    }
}

/// Deterministic SHA-256 digest of a rule's canary fixtures (canonical JSON ordering) for
/// binding autonomous tuning validation proofs to the exact fixtures that were replayed.
pub fn digest_canary_events(fixtures: &[CanaryEventFixture]) -> String {
    let canonical: Vec<serde_json::Value> = fixtures
        .iter()
        .map(|f| {
            serde_json::json!({
                "id": f.id,
                "name": f.name,
                "description": f.description,
                "event": canonicalize_json(&f.event),
            })
        })
        .collect();
    let encoded = serde_json::to_vec(&canonical).unwrap_or_default();
    hex::encode(Sha256::digest(encoded))
}

fn canonicalize_json(value: &serde_json::Value) -> serde_json::Value {
    crate::query::complexity::ensure_sufficient_stack(|| match value {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_unstable_by(|(l, _), (r, _)| l.cmp(r));
            let mut out = serde_json::Map::new();
            for (k, v) in entries {
                out.insert(k.clone(), canonicalize_json(v));
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json).collect())
        }
        scalar => scalar.clone(),
    })
}

/// Per-call compiled regex cache and complexity budget enforced up front before any
/// fixture evaluation runs.
#[derive(Default)]
struct CanaryEvalCache {
    globs: HashMap<String, regex::Regex>,
    wildcard_keywords: HashMap<String, regex::Regex>,
    pattern_count: usize,
}

impl CanaryEvalCache {
    fn count_pattern(&mut self, kind: &str) -> Result<(), String> {
        self.pattern_count = self.pattern_count.saturating_add(1);
        if self.pattern_count > MAX_CANARY_REGEX_PREDICATES {
            return Err(format!(
                "Query exceeds maximum of {MAX_CANARY_REGEX_PREDICATES} regex/wildcard/{kind} predicates for canary replay (fail-closed)"
            ));
        }
        Ok(())
    }

    fn compile_and_cache_glob(&mut self, pattern: &str) -> Result<(), String> {
        self.count_pattern("glob")?;
        if self.globs.contains_key(pattern) {
            return Ok(());
        }
        let compiled = compile_glob_regex(pattern).ok_or_else(|| {
            format!("Unsupported or overly complex wildcard pattern '{pattern}' (fail-closed)")
        })?;
        self.globs.insert(pattern.to_owned(), compiled);
        Ok(())
    }

    fn compile_and_cache_wildcard_keyword(&mut self, kw: &str) -> Result<(), String> {
        if kw.len() > MAX_CANARY_WILDCARD_KEYWORD_BYTES {
            return Err(format!(
                "Wildcard keyword exceeds maximum length of {MAX_CANARY_WILDCARD_KEYWORD_BYTES} bytes (fail-closed)"
            ));
        }
        self.count_pattern("keyword")?;
        if self.wildcard_keywords.contains_key(kw) {
            return Ok(());
        }
        let Some(regex_src) = wildcard_keyword_regex_pattern(kw) else {
            return Ok(());
        };
        let compiled = regex::RegexBuilder::new(&regex_src)
            .size_limit(1 << 20)
            .dfa_size_limit(1 << 20)
            .build()
            .map_err(|_| {
                format!("Unsupported or overly complex wildcard keyword '{kw}' (fail-closed)")
            })?;
        self.wildcard_keywords.insert(kw.to_owned(), compiled);
        Ok(())
    }
}

/// Deterministically replay every positive [`CanaryEventFixture`] in `fixtures` against `query`.
///
/// Fails closed if `query` is empty, exceeds [`MAX_CANARY_QUERY_BYTES`], fails to parse,
/// exceeds [`MAX_CANARY_REGEX_PREDICATES`], or uses any unsupported construct (subsearches,
/// live IOC feeds/lookups, `searchmatch(...)`, multi-event aggregations, external lookups/
/// prevalence, invalid/oversized regexes or LIKE patterns, or unknown eval functions).
pub fn evaluate_canary_events(
    query: &str,
    fixtures: &[CanaryEventFixture],
) -> CanaryReplaySummary {
    if fixtures.is_empty() {
        return CanaryReplaySummary {
            total: 0,
            passed: 0,
            failed: 0,
            all_passed: true,
            results: Vec::new(),
        };
    }

    let fail_all = |reason: String| -> CanaryReplaySummary {
        let results = fixtures
            .iter()
            .map(|f| CanaryReplayItem {
                id: f.id.clone(),
                name: f.name.clone(),
                fired: false,
                reason: Some(reason.clone()),
            })
            .collect::<Vec<_>>();
        let total = results.len();
        CanaryReplaySummary {
            total,
            passed: 0,
            failed: total,
            all_passed: false,
            results,
        }
    };

    if query.len() > MAX_CANARY_QUERY_BYTES {
        return fail_all(format!(
            "Query size ({} bytes) exceeds maximum of {MAX_CANARY_QUERY_BYTES} bytes for canary replay (fail-closed)",
            query.len()
        ));
    }

    let clean = strip_comments(query);
    if clean.trim().is_empty() {
        return fail_all("Query is empty (fail-closed)".to_string());
    }

    let parsed = match parse_query(clean.trim()) {
        Ok(q) => q,
        Err(err) => return fail_all(format!("Query failed to parse (fail-closed): {err}")),
    };

    let (base_expr, stages) = unwind_pipeline(&parsed);
    let mut cache = CanaryEvalCache::default();

    if let Err(reason) = validate_canary_search_expr(base_expr, &mut cache) {
        return fail_all(reason);
    }
    for stage in &stages {
        if let Err(reason) = validate_canary_command(stage, &mut cache) {
            return fail_all(reason);
        }
    }

    let mut results = Vec::with_capacity(fixtures.len());
    let mut passed = 0usize;

    for fixture in fixtures {
        let (fired, reason) = evaluate_single_fixture(base_expr, &stages, &fixture.event, &cache);
        if fired {
            passed += 1;
        }
        results.push(CanaryReplayItem {
            id: fixture.id.clone(),
            name: fixture.name.clone(),
            fired,
            reason,
        });
    }

    let total = results.len();
    let failed = total.saturating_sub(passed);
    CanaryReplaySummary {
        total,
        passed,
        failed,
        all_passed: failed == 0,
        results,
    }
}

fn unwind_pipeline(query: &Query) -> (&SearchExpr, Vec<&Command>) {
    let mut stages = Vec::new();
    let mut cur = query;
    loop {
        match cur {
            Query::Search(expr) => {
                stages.reverse();
                return (expr, stages);
            }
            Query::Piped { source, command } => {
                stages.push(command);
                cur = source;
            }
        }
    }
}

fn validate_like_pattern(pattern: &str, cache: &mut CanaryEvalCache) -> Result<(), String> {
    cache.count_pattern("LIKE")?;
    let lowered = pattern.to_ascii_lowercase();
    let regex_src = sql_like_to_regex_pattern(&lowered);
    if compile_predicate_regex(&regex_src).is_none() {
        return Err(
            "Unsupported or oversized LIKE pattern cannot be verified by canary replay (fail-closed)"
                .to_string(),
        );
    }
    Ok(())
}

fn validate_canary_eval_expr(
    expr: &EvalExpression,
    cache: &mut CanaryEvalCache,
) -> Result<(), String> {
    crate::query::complexity::ensure_sufficient_stack(|| {
        match expr {
            EvalExpression::FunctionCall { name, args } => {
                // `searchmatch(...)` parses and executes arbitrary nested search queries at
                // runtime (bypassing up-front AST validation for `ioc=`, `IN [...]`, etc.).
                // Reject fail-closed in canary replay.
                if name.eq_ignore_ascii_case("searchmatch") {
                    return Err(
                        "Unsupported construct: `searchmatch(...)` cannot be verified by canary replay (fail-closed)"
                            .to_string(),
                    );
                }
                if (name.eq_ignore_ascii_case("match") || name.eq_ignore_ascii_case("replace"))
                    && args.len() >= 2
                {
                    if let EvalExpression::Literal(Value::String(_) | Value::Regex(_)) = &args[1] {
                        cache.count_pattern("eval-regex")?;
                    }
                }
                for arg in args {
                    validate_canary_eval_expr(arg, cache)?;
                }
            }
            EvalExpression::BinaryOp { left, right, .. } => {
                validate_canary_eval_expr(left, cache)?;
                validate_canary_eval_expr(right, cache)?;
            }
            EvalExpression::Field(_) | EvalExpression::Literal(_) => {}
        }
        validate_post_stage_expression(expr)
            .map_err(|err| format!("Unsupported expression in canary replay (fail-closed): {err}"))
    })
}

fn validate_canary_search_expr(
    expr: &SearchExpr,
    cache: &mut CanaryEvalCache,
) -> Result<(), String> {
    crate::query::complexity::ensure_sufficient_stack(|| {
        match expr {
            SearchExpr::InSubsearch { .. } => {
                return Err(
                    "Unsupported construct: subsearch (`IN [...]`) cannot be verified by single-event canary replay (fail-closed)"
                        .to_string(),
                );
            }
            SearchExpr::IocMatch { .. } => {
                return Err(
                    "Unsupported construct: live IOC feed/lookup (`ioc`) cannot be verified by single-event canary replay (fail-closed)"
                        .to_string(),
                );
            }
            SearchExpr::FieldFilter {
                op: Comparator::Eq | Comparator::Ne,
                value: Value::String(pattern),
                ..
            } if pattern != "*"
                && (pattern.contains('*') || pattern.contains('?'))
                && !is_cidr_literal(pattern) =>
            {
                cache.compile_and_cache_glob(pattern)?;
            }
            SearchExpr::FieldFilter {
                op: Comparator::Like | Comparator::NotLike,
                value: Value::String(pattern),
                ..
            } => {
                validate_like_pattern(pattern, cache)?;
            }
            SearchExpr::FieldFilter {
                value: Value::Regex(_),
                ..
            } => {
                cache.count_pattern("regex")?;
            }
            SearchExpr::FieldFilter {
                value: Value::Interval(..),
                ..
            } => {
                return Err(
                    "Unsupported construct: interval literal in direct field filter cannot be verified by single-event canary replay (fail-closed)"
                        .to_string(),
                );
            }
            SearchExpr::FunctionFilter {
                function,
                op,
                value,
            } => {
                validate_canary_eval_expr(function, cache)?;
                match (op, value) {
                    (_, Value::Regex(_)) => cache.count_pattern("regex")?,
                    (Comparator::Like | Comparator::NotLike, Value::String(pattern)) => {
                        validate_like_pattern(pattern, cache)?;
                    }
                    _ => {}
                }
            }
            SearchExpr::BooleanFunction(inner)
            | SearchExpr::EvalPredicate(inner)
            | SearchExpr::FieldFunctionFilter {
                function: inner, ..
            } => {
                validate_canary_eval_expr(inner, cache)?;
            }
            SearchExpr::Keyword(kw) => {
                let trimmed = kw.trim();
                if !trimmed.is_empty()
                    && trimmed != "*"
                    && (trimmed.contains('*') || trimmed.contains('?'))
                {
                    cache.compile_and_cache_wildcard_keyword(kw)?;
                }
            }
            SearchExpr::And(l, r) | SearchExpr::Or(l, r) => {
                validate_canary_search_expr(l, cache)?;
                validate_canary_search_expr(r, cache)?;
                return Ok(());
            }
            SearchExpr::Not(inner) | SearchExpr::Group(inner) => {
                return validate_canary_search_expr(inner, cache);
            }
            _ => {}
        }
        validate_post_stage_condition(expr)
            .map_err(|err| format!("Unsupported or invalid predicate (fail-closed): {err}"))
    })
}

fn validate_canary_command(cmd: &Command, cache: &mut CanaryEvalCache) -> Result<(), String> {
    match cmd {
        Command::Where { condition } => validate_canary_search_expr(condition, cache),
        Command::Eval { assignments } => {
            for assignment in assignments {
                validate_canary_eval_expr(&assignment.expression, cache).map_err(|err| {
                    format!(
                        "Unsupported expression in '| eval {}' (fail-closed): {err}",
                        assignment.field
                    )
                })?;
            }
            Ok(())
        }
        Command::Rename { .. }
        | Command::Fillnull { .. }
        | Command::Fields { .. }
        | Command::Table { .. }
        | Command::Sort { .. }
        | Command::Head { .. }
        | Command::Tail { .. }
        | Command::Dedup { .. }
        | Command::Reverse
        | Command::Sample { .. }
        | Command::Risk { .. }
        | Command::Output { .. } => Ok(()),
        other => Err(format!(
            "Unsupported pipeline stage '| {}' cannot be verified by single-event canary replay (fail-closed)",
            command_stage_name(other)
        )),
    }
}

fn command_stage_name(cmd: &Command) -> &'static str {
    match cmd {
        Command::Stats { .. } => "stats",
        Command::Chart { .. } => "chart",
        Command::StreamStats { .. } => "streamstats",
        Command::EventStats { .. } => "eventstats",
        Command::Timechart { .. } => "timechart",
        Command::Lookup { .. } => "lookup",
        Command::InputLookup { .. } => "inputlookup",
        Command::Bin { .. } => "bin",
        Command::Rex { .. } => "rex",
        Command::Top { .. } => "top",
        Command::Rare { .. } => "rare",
        Command::Transaction { .. } => "transaction",
        Command::Mvexpand { .. } => "mvexpand",
        Command::Spath { .. } => "spath",
        Command::Append { .. } => "append",
        Command::Join { .. } => "join",
        Command::Format { .. } => "format",
        Command::Return { .. } => "return",
        Command::Prevalence { .. } => "prevalence",
        Command::Sequence { .. } => "sequence",
        Command::Funnel { .. } => "funnel",
        Command::Anomaly { .. } => "anomaly",
        Command::Tree { .. } => "tree",
        Command::ResolveIdentity { .. } => "resolve_identity",
        Command::Asset { .. } => "asset",
        Command::Cloud { .. } => "cloud",
        Command::Lateral { .. } => "lateral",
        Command::Ai { .. } => "ai",
        Command::Services => "services",
        Command::Service { .. } => "service",
        Command::Trace { .. } => "trace",
        Command::Metric { .. } => "metric",
        Command::Retro { .. } => "retro",
        Command::Baseline { .. } => "baseline",
        Command::Where { .. } => "where",
        Command::Sort { .. } => "sort",
        Command::Head { .. } => "head",
        Command::Tail { .. } => "tail",
        Command::Table { .. } => "table",
        Command::Rename { .. } => "rename",
        Command::Eval { .. } => "eval",
        Command::Dedup { .. } => "dedup",
        Command::Fields { .. } => "fields",
        Command::Fillnull { .. } => "fillnull",
        Command::Risk { .. } => "risk",
        Command::Sample { .. } => "sample",
        Command::Reverse => "reverse",
        Command::Output { .. } => "output",
    }
}

/// Iteratively flatten top-level `AND` / `Group` conjuncts and evaluate each at most once (O(N)).
fn eval_top_level_search(
    expr: &SearchExpr,
    row: &serde_json::Value,
    cache: &CanaryEvalCache,
) -> (bool, Option<String>) {
    let mut stack = vec![expr];
    let mut conjuncts = Vec::new();
    while let Some(cur) = stack.pop() {
        match cur {
            SearchExpr::And(left, right) => {
                stack.push(right);
                stack.push(left);
            }
            SearchExpr::Group(inner) => stack.push(inner),
            other => conjuncts.push(other),
        }
    }

    for conjunct in conjuncts {
        if !eval_canary_expr_tri(conjunct, row, cache).unwrap_or(false) {
            return (false, Some(miss_reason_for_conjunct(conjunct)));
        }
    }
    (true, None)
}

fn miss_reason_for_conjunct(conjunct: &SearchExpr) -> String {
    if is_negated_expr(conjunct) {
        "Suppressed by exclusion clause (`NOT (...)` or negative filter)".to_string()
    } else {
        "Event did not match search predicate".to_string()
    }
}

fn is_negated_expr(expr: &SearchExpr) -> bool {
    crate::query::complexity::ensure_sufficient_stack(|| match expr {
        SearchExpr::Not(_) => true,
        SearchExpr::Group(inner) => is_negated_expr(inner),
        SearchExpr::FieldFilter { op, .. } | SearchExpr::FunctionFilter { op, .. } => matches!(
            op,
            Comparator::Ne
                | Comparator::NotRegex
                | Comparator::NotLike
                | Comparator::NotContains
                | Comparator::NotStartsWith
                | Comparator::NotEndsWith
        ),
        SearchExpr::InList { negated: true, .. } => true,
        _ => false,
    })
}

fn evaluate_single_fixture(
    base_expr: &SearchExpr,
    stages: &[&Command],
    event: &serde_json::Value,
    cache: &CanaryEvalCache,
) -> (bool, Option<String>) {
    if !event.is_object() {
        return (
            false,
            Some("Canary event payload must be a JSON object".to_string()),
        );
    }

    let mut working_row = event.clone();
    let mut eval_budget = EvalStringBudget::for_row();

    let (matched, miss_reason) = eval_top_level_search(base_expr, &working_row, cache);
    if !matched {
        return (false, miss_reason);
    }

    for stage in stages {
        match stage {
            Command::Where { condition } => {
                let (ok, _) = eval_top_level_search(condition, &working_row, cache);
                if !ok {
                    return (false, Some("Filtered out by '| where' stage".to_string()));
                }
            }
            Command::Eval { assignments } => {
                for assignment in assignments {
                    let stage_before = eval_budget.checkpoint_stage();
                    let computed = working_row.as_object().and_then(|obj| {
                        evaluate_eval_expression_with_budget(
                            &assignment.expression,
                            obj,
                            &mut eval_budget,
                        )
                    });
                    if let Some(err_msg) = eval_budget.exceeded_error() {
                        return (
                            false,
                            Some(format!(
                                "Eval stage exceeded resource limit (fail-closed): {err_msg}"
                            )),
                        );
                    }
                    let next_val = computed.unwrap_or(serde_json::Value::Null);
                    let new_bytes = retained_json_value_bytes(&next_val);
                    // Remove any stale nested OCSF copy on dotted paths (e.g. `process.cmd_line`)
                    // so assigning `null` or `""` never falls back to the unmutated nested object.
                    if assignment.field.contains('.') {
                        remove_nested_field(&mut working_row, &assignment.field);
                    }
                    let old_bytes = working_row
                        .as_object_mut()
                        .and_then(|obj| obj.insert(assignment.field.clone(), next_val))
                        .as_ref()
                        .map_or(0, retained_json_value_bytes);
                    eval_budget.commit_retained_delta(stage_before, old_bytes, new_bytes);
                }
            }
            Command::Rename { mappings } => {
                for mapping in mappings {
                    let resolved_source = effective_field_for_row(&working_row, &mapping.from)
                        .into_owned();
                    if let Some(val) =
                        resolve_ocsf_field(&working_row, &mapping.from).map(Cow::into_owned)
                    {
                        remove_nested_field(&mut working_row, &mapping.from);
                        if resolved_source != mapping.from {
                            remove_nested_field(&mut working_row, &resolved_source);
                        }
                        if mapping.to.contains('.') {
                            remove_nested_field(&mut working_row, &mapping.to);
                        }
                        set_row_field(&mut working_row, &mapping.to, val);
                    }
                }
            }
            Command::Fillnull { value, fields } => match fields {
                Some(targets) => {
                    if let Some(obj) = working_row.as_object_mut() {
                        for target in targets {
                            let missing_or_null = resolve_nested_value_from_map(obj, target)
                                .is_none_or(|v| v.is_null());
                            if missing_or_null {
                                obj.insert(
                                    target.clone(),
                                    serde_json::Value::String(value.clone()),
                                );
                            }
                        }
                    }
                }
                None => {
                    fillnull_recursive(&mut working_row, value);
                }
            },
            Command::Fields { fields, keep } => {
                if *keep {
                    if !fields.iter().any(|f| f == "*") {
                        let mut projected = serde_json::Map::new();
                        for f in fields {
                            if let Some(val) = resolve_ocsf_field(&working_row, f) {
                                projected.insert(f.clone(), val.into_owned());
                            }
                        }
                        working_row = serde_json::Value::Object(projected);
                    }
                } else {
                    for f in fields {
                        let resolved = effective_field_for_row(&working_row, f).into_owned();
                        remove_nested_field(&mut working_row, f);
                        if resolved != *f {
                            remove_nested_field(&mut working_row, &resolved);
                        }
                    }
                }
            }
            Command::Table { fields } => {
                if !fields.iter().any(|f| f.name == "*") {
                    let mut projected = serde_json::Map::new();
                    for tf in fields {
                        if let Some(val) = resolve_ocsf_field(&working_row, &tf.name) {
                            let key = tf.alias.clone().unwrap_or_else(|| tf.name.clone());
                            projected.insert(key, val.into_owned());
                        }
                    }
                    working_row = serde_json::Value::Object(projected);
                }
            }
            Command::Head { count } | Command::Tail { count } | Command::Sample { limit: count } => {
                if *count == 0 {
                    return (
                        false,
                        Some("Dropped by zero-limit pipeline stage".to_string()),
                    );
                }
            }
            Command::Sort { .. }
            | Command::Dedup { .. }
            | Command::Reverse
            | Command::Risk { .. }
            | Command::Output { .. } => {}
            other => {
                return (
                    false,
                    Some(format!(
                        "Unsupported pipeline stage '| {}' (fail-closed)",
                        command_stage_name(other)
                    )),
                );
            }
        }
    }

    (true, None)
}

fn set_row_field(row: &mut serde_json::Value, field: &str, value: serde_json::Value) {
    if let Some(obj) = row.as_object_mut() {
        obj.insert(field.to_string(), value);
    }
}

/// Remove a field from both top-level flattened dotted keys (`row["a.b"]`) and nested
/// JSON object paths (`row["a"]["b"]`), handling OCSF 1.10 nested event mutations cleanly.
fn remove_nested_field(row: &mut serde_json::Value, path: &str) {
    let Some(root) = row.as_object_mut() else {
        return;
    };
    root.remove(path);
    if !path.contains('.') {
        return;
    }
    let segments: Vec<&str> = path.split('.').filter(|s| !s.is_empty()).collect();
    if segments.len() < 2 {
        return;
    }
    fn remove_segments(map: &mut serde_json::Map<String, serde_json::Value>, segs: &[&str]) {
        let Some((&first, rest)) = segs.split_first() else {
            return;
        };
        if rest.is_empty() {
            map.remove(first);
            return;
        }
        // Also support hybrid dotted keys nested partway down (e.g. `unmapped["a.b"]`).
        let joined_rest = segs.join(".");
        map.remove(&joined_rest);
        if let Some(serde_json::Value::Object(child)) = map.get_mut(first) {
            remove_segments(child, rest);
        }
    }
    remove_segments(root, &segments);
}

fn fillnull_recursive(value: &mut serde_json::Value, replacement: &str) {
    crate::query::complexity::ensure_sufficient_stack(|| match value {
        serde_json::Value::Object(map) => {
            for v in map.values_mut() {
                if v.is_null() {
                    *v = serde_json::Value::String(replacement.to_string());
                } else if v.is_object() {
                    fillnull_recursive(v, replacement);
                }
            }
        }
        _ => {}
    });
}

fn ocsf_profile() -> &'static OcsfProfile {
    static PROFILE: OnceLock<OcsfProfile> = OnceLock::new();
    PROFILE.get_or_init(OcsfProfile::new)
}

/// Resolve a field path on an OCSF event, preferring exact dotted/nested OCSF paths first
/// and falling back to [`OcsfProfile`] legacy aliases only if the literal key is absent.
fn resolve_ocsf_field<'a>(
    row: &'a serde_json::Value,
    field: &str,
) -> Option<Cow<'a, serde_json::Value>> {
    if let Some(found) = resolve_nested_value(row, field) {
        return Some(found);
    }
    if let Some(alias_path) = legacy_alias_target(field) {
        if let Some(found) = resolve_nested_value(row, &alias_path) {
            return Some(found);
        }
    }
    None
}

fn legacy_alias_target(field: &str) -> Option<String> {
    let normalized = field.trim().to_ascii_lowercase();
    match ocsf_profile().resolve(&normalized) {
        FieldResolution::ExplicitColumn(col) | FieldResolution::Alias(col)
            if col != normalized =>
        {
            Some(col)
        }
        FieldResolution::JsonPath { col, path } => {
            if col == "event" && !path.is_empty() {
                let dotted = path.join(".");
                if dotted != normalized {
                    return Some(dotted);
                }
            }
            None
        }
        _ => None,
    }
}

fn effective_field_for_row<'a>(row: &serde_json::Value, field: &'a str) -> Cow<'a, str> {
    if resolve_nested_value(row, field).is_some() {
        return Cow::Borrowed(field);
    }
    if let Some(alias_path) = legacy_alias_target(field) {
        if resolve_nested_value(row, &alias_path).is_some() {
            return Cow::Owned(alias_path);
        }
    }
    Cow::Borrowed(field)
}

fn is_cidr_literal(text: &str) -> bool {
    text.contains('/') && is_valid_cidr(text.trim())
}

fn compile_glob_regex(pattern: &str) -> Option<regex::Regex> {
    if pattern.len() > 4096 {
        return None;
    }
    let mut regex_src = String::with_capacity(pattern.len() * 2 + 8);
    regex_src.push_str("^(?:");
    for ch in pattern.chars() {
        match ch {
            '*' => regex_src.push_str(".*"),
            '?' => regex_src.push('.'),
            other => regex_src.push_str(&regex::escape(&other.to_string())),
        }
    }
    regex_src.push_str(")$");
    regex::RegexBuilder::new(&regex_src)
        .case_insensitive(true)
        .dot_matches_new_line(true)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .build()
        .ok()
}

fn eval_canary_expr_tri(
    expr: &SearchExpr,
    row: &serde_json::Value,
    cache: &CanaryEvalCache,
) -> Option<bool> {
    crate::query::complexity::ensure_sufficient_stack(|| {
        match expr {
            // Short-circuit 3VL AND: FALSE AND anything == FALSE.
            SearchExpr::And(left, right) => {
                let l = eval_canary_expr_tri(left, row, cache);
                if l == Some(false) {
                    return Some(false);
                }
                let r = eval_canary_expr_tri(right, row, cache);
                return match (l, r) {
                    (Some(true), Some(true)) => Some(true),
                    (_, Some(false)) => Some(false),
                    _ => None,
                };
            }
            // Short-circuit 3VL OR: TRUE OR anything == TRUE.
            SearchExpr::Or(left, right) => {
                let l = eval_canary_expr_tri(left, row, cache);
                if l == Some(true) {
                    return Some(true);
                }
                let r = eval_canary_expr_tri(right, row, cache);
                return match (l, r) {
                    (_, Some(true)) => Some(true),
                    (Some(false), Some(false)) => Some(false),
                    _ => None,
                };
            }
            SearchExpr::Not(inner) => return sql_not(eval_canary_expr_tri(inner, row, cache)),
            SearchExpr::Group(inner) => return eval_canary_expr_tri(inner, row, cache),
            SearchExpr::Keyword(kw) => {
                let trimmed = kw.trim();
                if trimmed.is_empty() || trimmed == "*" {
                    return Some(true);
                }
                if let Some(compiled) = cache.wildcard_keywords.get(kw) {
                    let hit = ["message", "raw_data"].iter().any(|col| {
                        get_nested_value(row, col)
                            .and_then(|v| v.as_str())
                            .is_some_and(|text| compiled.is_match(&text.to_ascii_lowercase()))
                    });
                    return Some(hit);
                }
                return evaluate_condition_tri(expr, row);
            }
            SearchExpr::FieldFilter { field, op, value } => {
                // Inline time bounds (e.g. `earliest=-24h`) constrain log window, not event fields.
                if field.eq_ignore_ascii_case("earliest") || field.eq_ignore_ascii_case("latest") {
                    return Some(true);
                }

                // Wildcard glob semantics for `field="*foo*"` / `field!="bar?"` matching ClickHouse nPL,
                // using the pre-compiled per-call regex cache.
                if let (Comparator::Eq | Comparator::Ne, Value::String(pattern)) = (op, value) {
                    if pattern != "*"
                        && (pattern.contains('*') || pattern.contains('?'))
                        && !is_cidr_literal(pattern)
                    {
                        let compiled = cache.globs.get(pattern)?;
                        let resolved = resolve_ocsf_field(row, field);
                        let Some(val) = resolved.as_deref() else {
                            return Some(*op == Comparator::Ne);
                        };
                        if val.is_null() {
                            return None;
                        }
                        let matched = match val {
                            serde_json::Value::Array(items) => items.iter().any(|item| {
                                json_scalar_string(item)
                                    .is_some_and(|text| compiled.is_match(&text))
                            }),
                            other => json_scalar_string(other)
                                .is_some_and(|text| compiled.is_match(&text)),
                        };
                        return Some(if *op == Comparator::Eq {
                            matched
                        } else {
                            !matched
                        });
                    }
                }

                // Keep negated string operators symmetric with `!=` when a field is absent on the
                // event (ClickHouse non-null OCSF columns default to empty string `''`). Explicit
                // JSON `null` still resolves to `Some(Value::Null)` and stays UNKNOWN (`None`).
                if matches!(
                    op,
                    Comparator::NotLike
                        | Comparator::NotContains
                        | Comparator::NotStartsWith
                        | Comparator::NotEndsWith
                ) && resolve_ocsf_field(row, field).is_none()
                {
                    return Some(true);
                }

                let eff = effective_field_for_row(row, field);
                if eff.as_ref() != field.as_str() {
                    let rewritten = SearchExpr::FieldFilter {
                        field: eff.into_owned(),
                        op: *op,
                        value: value.clone(),
                    };
                    return evaluate_condition_tri(&rewritten, row);
                }
                return evaluate_condition_tri(expr, row);
            }
            SearchExpr::InList {
                field,
                values,
                negated,
            } => {
                let eff = effective_field_for_row(row, field);
                if eff.as_ref() != field.as_str() {
                    let rewritten = SearchExpr::InList {
                        field: eff.into_owned(),
                        values: values.clone(),
                        negated: *negated,
                    };
                    return evaluate_condition_tri(&rewritten, row);
                }
                return evaluate_condition_tri(expr, row);
            }
            SearchExpr::FieldFunctionFilter {
                field,
                op,
                function,
            } => {
                let eff = effective_field_for_row(row, field);
                if eff.as_ref() != field.as_str() {
                    let rewritten = SearchExpr::FieldFunctionFilter {
                        field: eff.into_owned(),
                        op: *op,
                        function: function.clone(),
                    };
                    return evaluate_condition_tri(&rewritten, row);
                }
                return evaluate_condition_tri(expr, row);
            }
            SearchExpr::InSubsearch { .. } | SearchExpr::IocMatch { .. } => {
                return Some(false);
            }
            _ => evaluate_condition_tri(expr, row),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ps_canary() -> CanaryEventFixture {
        CanaryEventFixture {
            id: Some("canary-ps-1".to_string()),
            name: "Encoded PowerShell cradle".to_string(),
            description: Some("Obfuscated IEX download cradle".to_string()),
            event: json!({
                "class_uid": 1007,
                "activity_id": 1,
                "metadata": { "log_source": "windows_sysmon" },
                "process": {
                    "name": "PowerShell.EXE",
                    "cmd_line": "powershell.exe -NoP -NonI -W Hidden -EncodedCommand SQBFAFgA"
                },
                "actor": {
                    "user": { "name": "CORP\\jdoe" }
                },
                "device": { "hostname": "ws-finance-01" },
                "src_endpoint": { "ip": "10.20.30.40" }
            }),
        }
    }

    fn auth_canary() -> CanaryEventFixture {
        CanaryEventFixture {
            id: Some("canary-auth-1".to_string()),
            name: "Brute force admin failure".to_string(),
            description: None,
            event: json!({
                "class_uid": 3002,
                "activity_id": 1,
                "status_id": 2,
                "user": { "name": "admin" },
                "src_endpoint": { "ip": "198.51.100.42" },
                "device": { "hostname": "dc-01" }
            }),
        }
    }

    #[test]
    fn replays_ocsf_predicates_wildcards_case_insensitivity_and_exclusions() {
        let query = r#"
            // Detect encoded PowerShell execution
            class_uid=1007
            AND process.name="powershell.exe"
            AND process.cmd_line="*-encodedcommand*"
            AND NOT (actor.user.name="svc-deploy" AND device.hostname="build-01")
        "#;
        let summary = evaluate_canary_events(query, &[ps_canary()]);
        assert_eq!(summary.total, 1);
        assert_eq!(summary.passed, 1);
        assert_eq!(summary.failed, 0);
        assert!(summary.all_passed);
        assert!(summary.results[0].fired);
        assert_eq!(summary.results[0].reason, None);
        assert_eq!(summary.safety_check_details(), "1/1 canary attacks fired");
    }

    #[test]
    fn detects_canary_regression_when_exclusion_suppresses_attack() {
        let query = r#"
            (class_uid=1007 AND process.name="powershell.exe" AND process.cmd_line CONTAINS "EncodedCommand")
            AND NOT (actor.user.name="corp\jdoe")
        "#;
        let summary = evaluate_canary_events(query, &[ps_canary()]);
        assert_eq!(summary.total, 1);
        assert_eq!(summary.passed, 0);
        assert_eq!(summary.failed, 1);
        assert!(!summary.all_passed);
        assert!(!summary.results[0].fired);
        assert!(summary.results[0]
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("exclusion")));
        assert!(summary
            .safety_check_details()
            .contains("Canary regression: 0/1 canary attacks fired"));
    }

    #[test]
    fn handles_not_equal_wildcards_regex_in_list_and_piped_where_eval() {
        let query = r#"
            *
            | where class_uid IN (1007, 3002)
            | eval host_lc = lower(device.hostname)
            | where host_lc STARTSWITH "ws-" AND process.name != "*chrome*" AND process.cmd_line = /encodedcommand/
        "#;
        let summary = evaluate_canary_events(query, &[ps_canary(), auth_canary()]);
        assert_eq!(summary.total, 2);
        assert_eq!(summary.passed, 1);
        assert_eq!(summary.failed, 1);
        assert!(!summary.all_passed);
        assert!(summary.results[0].fired);
        assert!(!summary.results[1].fired);
    }

    #[test]
    fn handles_flattened_dotted_ocsf_keys_and_absent_field_negation() {
        let flat = CanaryEventFixture {
            id: None,
            name: "Flattened OCSF event".to_string(),
            description: None,
            event: json!({
                "class_uid": 3002,
                "status_id": 2,
                "user.name": "Administrator",
                "src_endpoint.ip": "203.0.113.9",
                "explicit_null_field": null
            }),
        };
        let query = r#"class_uid=3002 AND status_id=2 AND user.name="administrator" AND process.name != "*backup*" AND process.cmd_line NOT CONTAINS "safe" AND process.cmd_line NOT STARTSWITH "ok" AND process.cmd_line NOT ENDSWITH ".log" AND process.cmd_line NOT LIKE "%benign%" AND NOT (device.hostname="scanner-01")"#;
        let summary = evaluate_canary_events(query, &[flat.clone()]);
        assert!(summary.all_passed, "{summary:?}");

        // Explicit JSON null must remain UNKNOWN (NOT evaluate to true for NOT CONTAINS).
        let null_q = r#"class_uid=3002 AND explicit_null_field NOT CONTAINS "anything""#;
        let null_res = evaluate_canary_events(null_q, &[flat]);
        assert!(!null_res.all_passed, "explicit JSON null must stay UNKNOWN");
    }

    #[test]
    fn p1_1_handles_unquoted_value_ip_predicates_exclusions_and_in_list() {
        let fixtures = vec![ps_canary()];

        // Direct unquoted IP equality fires
        let eq_res = evaluate_canary_events("class_uid=1007 AND src_endpoint.ip=10.20.30.40", &fixtures);
        assert!(eq_res.all_passed, "{eq_res:?}");

        // Negated unquoted IP exclusion MUST fail the canary (previously bypassed via Value::Ip => false!)
        let excl_res = evaluate_canary_events(
            "class_uid=1007 AND NOT (src_endpoint.ip=10.20.30.40)",
            &fixtures,
        );
        assert!(!excl_res.all_passed, "unquoted IP exclusion must suppress canary: {excl_res:?}");

        // Unquoted IP in NOT IN (...) MUST fail the canary
        let not_in_res = evaluate_canary_events(
            "class_uid=1007 AND src_endpoint.ip NOT IN (10.20.30.40, 10.20.30.41)",
            &fixtures,
        );
        assert!(
            !not_in_res.all_passed,
            "unquoted IP NOT IN must suppress canary: {not_in_res:?}"
        );

        // Unquoted IP in IN (...) fires
        let in_res = evaluate_canary_events(
            "class_uid=1007 AND src_endpoint.ip IN (10.20.30.40, 10.20.30.41)",
            &fixtures,
        );
        assert!(in_res.all_passed, "{in_res:?}");

        // Unquoted CIDR exclusion MUST fail the canary
        let cidr_excl = evaluate_canary_events(
            "class_uid=1007 AND NOT (src_endpoint.ip=10.20.0.0/16)",
            &fixtures,
        );
        assert!(!cidr_excl.all_passed, "CIDR exclusion must suppress canary: {cidr_excl:?}");

        // IPv6 CIDR and canonical Value::Ip(IpAddr::V6) equivalence
        let ipv6_canary = CanaryEventFixture {
            id: Some("v6".into()),
            name: "IPv6 attack".into(),
            description: None,
            event: json!({
                "class_uid": 4001,
                "src_endpoint": { "ip": "2001:0db8:0000:0000:0000:0000:0000:0001" }
            }),
        };
        assert!(
            evaluate_canary_events(
                "class_uid=4001 AND src_endpoint.ip=2001:db8::/32",
                &[ipv6_canary.clone()]
            )
            .all_passed
        );
        assert!(
            !evaluate_canary_events(
                "class_uid=4001 AND NOT (src_endpoint.ip=2001:db8::/32)",
                &[ipv6_canary.clone()]
            )
            .all_passed
        );
        let v6_expr = SearchExpr::FieldFilter {
            field: "src_endpoint.ip".to_string(),
            op: Comparator::Eq,
            value: Value::Ip("2001:db8::1".parse().unwrap()),
        };
        assert_eq!(evaluate_condition_tri(&v6_expr, &ipv6_canary.event), Some(true));
        let v6_ne_expr = SearchExpr::FieldFilter {
            field: "src_endpoint.ip".to_string(),
            op: Comparator::Ne,
            value: Value::Ip("2001:db8::1".parse().unwrap()),
        };
        assert_eq!(evaluate_condition_tri(&v6_ne_expr, &ipv6_canary.event), Some(false));
    }

    #[test]
    fn p2_3_handles_nested_ocsf_mutations_in_fields_rename_eval_and_fillnull() {
        let fixtures = vec![ps_canary()];

        // `| fields - process.cmd_line` removes nested OCSF path so subsequent match fails
        let fields_drop = evaluate_canary_events(
            r#"class_uid=1007 | fields - process.cmd_line | where process.cmd_line CONTAINS "EncodedCommand""#,
            &fixtures,
        );
        assert!(!fields_drop.all_passed, "fields - must drop nested OCSF field");

        // `| rename process.cmd_line AS cmd` moves nested field and removes old nested path
        let rename_q = evaluate_canary_events(
            r#"class_uid=1007 | rename process.cmd_line AS cmd | where cmd CONTAINS "EncodedCommand" AND NOT (process.cmd_line CONTAINS "EncodedCommand")"#,
            &fixtures,
        );
        assert!(rename_q.all_passed, "{rename_q:?}");

        // `| eval process.cmd_line = ""` overrides nested OCSF path without falling back to stale value
        let eval_clear = evaluate_canary_events(
            r#"class_uid=1007 | eval process.cmd_line = "" | where process.cmd_line CONTAINS "EncodedCommand""#,
            &fixtures,
        );
        assert!(!eval_clear.all_passed, "eval clearing nested OCSF field must not fall back");

        // `| fillnull value="unknown"` fills nested null scalars
        let nested_null = CanaryEventFixture {
            id: None,
            name: "Nested null user".into(),
            description: None,
            event: json!({
                "class_uid": 1007,
                "actor": { "user": { "name": null } }
            }),
        };
        let fill_res = evaluate_canary_events(
            r#"class_uid=1007 | fillnull value="unknown" | where actor.user.name="unknown""#,
            &[nested_null],
        );
        assert!(fill_res.all_passed, "{fill_res:?}");
    }

    #[test]
    fn fails_closed_on_syntax_errors_dos_caps_bypasses_and_unsupported_pipeline_constructs() {
        let fixtures = vec![ps_canary()];

        // Empty query
        let empty = evaluate_canary_events("   // just a comment  ", &fixtures);
        assert!(!empty.all_passed);
        assert_eq!(empty.failed, 1);

        // Oversized query (> 64 KiB) fails closed
        let huge = format!("class_uid=1007 AND process.name=\"{}\"", "a".repeat(MAX_CANARY_QUERY_BYTES + 64));
        let huge_res = evaluate_canary_events(&huge, &fixtures);
        assert!(!huge_res.all_passed);
        assert!(huge_res.results[0].reason.as_deref().is_some_and(|r| r.contains("exceeds maximum")));

        // Too many glob/regex predicates (> 64) fails closed
        let many_globs = (0..=MAX_CANARY_REGEX_PREDICATES)
            .map(|i| format!(r#"process.cmd_line!="*benign_{i}*""#))
            .collect::<Vec<_>>()
            .join(" AND ");
        let many_res = evaluate_canary_events(&format!("class_uid=1007 AND {many_globs}"), &fixtures);
        assert!(!many_res.all_passed);
        assert!(many_res.results[0].reason.as_deref().is_some_and(|r| r.contains("exceeds maximum")));

        // Oversized wildcard keyword (> 256 bytes) fails closed
        let big_kw = format!("class_uid=1007 AND *{}*", "a".repeat(MAX_CANARY_WILDCARD_KEYWORD_BYTES + 10));
        let big_kw_res = evaluate_canary_events(&big_kw, &fixtures);
        assert!(!big_kw_res.all_passed);

        // Oversized LIKE pattern fails closed even under NOT LIKE
        let huge_like = format!(
            r#"class_uid=1007 AND process.cmd_line NOT LIKE "%{}%""#,
            "x".repeat(5000)
        );
        let like_res = evaluate_canary_events(&huge_like, &fixtures);
        assert!(!like_res.all_passed, "oversized NOT LIKE must fail closed");

        // `searchmatch(...)` fails closed (cannot bypass canary validation via eval/where)
        let sm_res = evaluate_canary_events(
            r#"class_uid=1007 | where NOT searchmatch("process.name=powershell.exe")"#,
            &fixtures,
        );
        assert!(!sm_res.all_passed);
        assert!(sm_res.results[0]
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("searchmatch")));

        // Unparseable nPL
        let bad_syntax = evaluate_canary_events("class_uid=1007 AND ((", &fixtures);
        assert!(!bad_syntax.all_passed);
        assert_eq!(bad_syntax.failed, 1);

        // Unsupported multi-event aggregation (`| stats`)
        let stats_q = evaluate_canary_events(
            "class_uid=1007 | stats count by device.hostname | where count >= 5",
            &fixtures,
        );
        assert!(!stats_q.all_passed);
        assert!(stats_q.results[0]
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("| stats")));

        // Unsupported external lookup (`| lookup`)
        let lookup_q = evaluate_canary_events(
            "class_uid=1007 | lookup assets device.hostname OUTPUT tier",
            &fixtures,
        );
        assert!(!lookup_q.all_passed);
        assert!(lookup_q.results[0]
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("| lookup")));

        // Unsupported subsearch (`IN [...]`)
        let subsearch_q = evaluate_canary_events(
            "class_uid=1007 AND src_endpoint.ip IN [class_uid=4001 | fields src_endpoint.ip]",
            &fixtures,
        );
        assert!(!subsearch_q.all_passed);
        assert!(subsearch_q.results[0]
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("subsearch")));

        // Unsupported live IOC match (`ioc=...`)
        let ioc_q = evaluate_canary_events(r#"class_uid=1007 AND ioc="1.2.3.4""#, &fixtures);
        assert!(!ioc_q.all_passed);
        assert!(ioc_q.results[0]
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("IOC")));

        // Unsupported prevalence stage
        let prev_q = evaluate_canary_events(
            "class_uid=1007 | prevalence hash_prevalence < 5 window=24h",
            &fixtures,
        );
        assert!(!prev_q.all_passed);
        assert!(prev_q.results[0]
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("| prevalence")));

        // Zero-limit head drops event
        let head0 = evaluate_canary_events("class_uid=1007 | head 0", &fixtures);
        assert!(!head0.all_passed);

        // Eval string-amplification bomb trips EvalStringBudget and fails closed
        let seed = "a".repeat(2048);
        let mut bomb = format!(r#"class_uid=1007 | eval s0="{seed}""#);
        for i in 1..=12 {
            let prev = format!("s{}", i - 1);
            bomb.push_str(&format!(", s{i} = {prev} + {prev}"));
        }
        let bomb_res = evaluate_canary_events(&bomb, &fixtures);
        assert!(!bomb_res.all_passed);
        assert!(
            bomb_res.results[0]
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("resource limit")),
            "expected EvalStringBudget resource limit reason, got {:?}",
            bomb_res.results[0].reason
        );
    }

    #[test]
    fn digest_is_deterministic_across_json_key_orders() {
        let a = CanaryEventFixture {
            id: Some("1".into()),
            name: "n".into(),
            description: None,
            event: json!({"b": 2, "a": {"y": 1, "x": 2}}),
        };
        let b = CanaryEventFixture {
            id: Some("1".into()),
            name: "n".into(),
            description: None,
            event: json!({"a": {"x": 2, "y": 1}, "b": 2}),
        };
        assert_eq!(digest_canary_events(&[a]), digest_canary_events(&[b]));
    }
}
