// SPDX-License-Identifier: AGPL-3.0-or-later

//! Expression evaluation for post-processing
//!
//! This module provides eval expression evaluation functions including:
//! - Binary operations (arithmetic, comparison, logical)
//! - Function calls (string, encoding, hashing, IP/network, domain/URL, security, conditional, math, type conversion)

use crate::query::{BinaryOperator, EvalExpression, Value};

/// Maximum single string or array value byte size produced by post-processing `eval`/`rex` (`1 MiB`).
pub const MAX_EVAL_VALUE_BYTES: usize = 1024 * 1024;
/// Maximum cumulative string/array allocation budget per row in post-processing `eval`/`rex` (`4 MiB`).
pub const MAX_EVAL_ROW_BYTES: usize = 4 * 1024 * 1024;
/// Maximum cumulative string/array allocation budget across a post-processing `eval`/`rex` stage (`128 MiB`).
pub const MAX_EVAL_STAGE_BYTES: usize = 128 * 1024 * 1024;
/// Per-element heap/enum overhead charged for `serde_json::Value::String` entries in arrays (`split`, `rex_matches`).
pub(super) const EVAL_ARRAY_ELEMENT_OVERHEAD: usize = 56;

/// Cumulative memory budget enforced across post-processing `eval` and `rex` string/array operations.
///
/// Guards against exponential chaining (`a1 = a0 + a0, ...`), empty-pattern `replace("", ...)`
/// blowups, `split` / unnamed `rex` array explosion, `rex mode=sed` amplification, and multi-row
/// memory exhaustion across up to 50k–100k post-pipeline rows.
#[derive(Debug, Clone)]
pub struct EvalStringBudget {
    max_value_bytes: usize,
    row_limit: usize,
    stage_limit: usize,
    row_remaining: usize,
    stage_remaining: usize,
    exceeded: Option<String>,
}

impl EvalStringBudget {
    /// Construct a custom budget with explicit single-value, per-row, and per-stage byte caps.
    pub fn new(max_value_bytes: usize, row_limit: usize, stage_limit: usize) -> Self {
        Self {
            max_value_bytes,
            row_limit,
            stage_limit,
            row_remaining: row_limit,
            stage_remaining: stage_limit,
            exceeded: None,
        }
    }

    /// Default stage budget (`1 MiB` single value, `4 MiB` per row, `128 MiB` stage total).
    pub fn for_stage() -> Self {
        Self::new(MAX_EVAL_VALUE_BYTES, MAX_EVAL_ROW_BYTES, MAX_EVAL_STAGE_BYTES)
    }

    /// Default single-row budget (`1 MiB` single value, `4 MiB` per row).
    pub fn for_row() -> Self {
        Self::new(MAX_EVAL_VALUE_BYTES, MAX_EVAL_ROW_BYTES, MAX_EVAL_ROW_BYTES)
    }

    /// Reset the per-row allowance at the start of a new row (retaining stage balance and any poison error).
    #[inline]
    pub fn begin_row(&mut self) {
        self.row_remaining = self.row_limit;
    }

    /// Snapshot the current stage byte allowance before evaluating an assignment or row rewrite.
    ///
    /// Pair with [`Self::commit_retained_delta`] once the final output value is installed on the
    /// row so temporary, non-retained intermediates (and bytes freed by overwriting an existing
    /// field) do not irreversibly drain the `128 MiB` stage budget across hundreds of thousands
    /// of legitimate rows, while per-value (`1 MiB`), per-row (`4 MiB`), and live peak (`128 MiB`)
    /// ceilings stay strictly enforced during evaluation.
    #[inline]
    pub fn checkpoint_stage(&self) -> usize {
        self.stage_remaining
    }

    /// Reconcile the stage budget after an assignment/rewrite completes cleanly: releases transient
    /// intermediate charges from `stage_remaining` and permanently retains only the net heap growth
    /// (`new_retained_bytes.saturating_sub(old_retained_bytes)`), capped at what was charged during
    /// this operation. Per-row (`row_remaining`) is NEVER refunded.
    #[inline]
    pub fn commit_retained_delta(
        &mut self,
        stage_before: usize,
        old_retained_bytes: usize,
        new_retained_bytes: usize,
    ) {
        if self.exceeded.is_some() {
            return;
        }
        let stage_charged = stage_before.saturating_sub(self.stage_remaining);
        let net_retained = new_retained_bytes
            .saturating_sub(old_retained_bytes)
            .min(stage_charged);
        self.stage_remaining = stage_before
            .saturating_sub(net_retained)
            .min(self.stage_limit);
    }

    /// Configured single-value byte ceiling.
    #[inline]
    pub fn max_value_bytes(&self) -> usize {
        self.max_value_bytes
    }

    /// Remaining per-row byte allowance.
    #[inline]
    pub fn row_remaining(&self) -> usize {
        self.row_remaining
    }

    /// Remaining per-stage byte allowance.
    #[inline]
    pub fn stage_remaining(&self) -> usize {
        self.stage_remaining
    }

    /// Returns `true` once any single-value, per-row, or per-stage limit has been tripped.
    #[inline]
    pub fn is_exceeded(&self) -> bool {
        self.exceeded.is_some()
    }

    /// Human-readable reason the budget was exceeded, if tripped.
    #[inline]
    pub fn exceeded_error(&self) -> Option<&str> {
        self.exceeded.as_deref()
    }

    /// Record a budget violation directly (sticky — first violation wins).
    pub fn fail(&mut self, msg: String) {
        if self.exceeded.is_none() {
            self.exceeded = Some(msg);
        }
        self.row_remaining = 0;
        self.stage_remaining = 0;
    }

    /// Charge `value_bytes` for one constructed string/array value before allocation.
    pub fn charge(&mut self, value_bytes: usize, op: &str) -> bool {
        if self.exceeded.is_some() {
            return false;
        }
        if value_bytes > self.max_value_bytes {
            self.fail(format!(
                "{op} output ({value_bytes} bytes) exceeds maximum value size of {} bytes",
                self.max_value_bytes
            ));
            return false;
        }
        if value_bytes > self.row_remaining {
            self.fail(format!(
                "{op} exceeded per-row string memory budget of {} bytes",
                self.row_limit
            ));
            return false;
        }
        if value_bytes > self.stage_remaining {
            self.fail(format!(
                "{op} exceeded stage string memory budget of {} bytes",
                self.stage_limit
            ));
            return false;
        }
        self.row_remaining -= value_bytes;
        self.stage_remaining -= value_bytes;
        true
    }

    /// Incrementally charge `delta_bytes` while assembling a multi-element value (e.g. `split` or
    /// unnamed `rex_matches`) so neither the value nor the row/stage budget is ever breached.
    pub fn charge_incremental(
        &mut self,
        delta_bytes: usize,
        running_value_bytes: &mut usize,
        op: &str,
    ) -> bool {
        if self.exceeded.is_some() {
            return false;
        }
        let next_value_bytes = running_value_bytes.saturating_add(delta_bytes);
        if next_value_bytes > self.max_value_bytes {
            self.fail(format!(
                "{op} output ({next_value_bytes} bytes) exceeds maximum value size of {} bytes",
                self.max_value_bytes
            ));
            return false;
        }
        if delta_bytes > self.row_remaining {
            self.fail(format!(
                "{op} exceeded per-row string memory budget of {} bytes",
                self.row_limit
            ));
            return false;
        }
        if delta_bytes > self.stage_remaining {
            self.fail(format!(
                "{op} exceeded stage string memory budget of {} bytes",
                self.stage_limit
            ));
            return false;
        }
        *running_value_bytes = next_value_bytes;
        self.row_remaining -= delta_bytes;
        self.stage_remaining -= delta_bytes;
        true
    }
}

/// Estimate the retained string/array heap bytes of a JSON value installed on a row,
/// matching the byte accounting used by [`EvalStringBudget::charge`] and
/// [`EvalStringBudget::charge_incremental`].
pub(super) fn retained_json_value_bytes(val: &serde_json::Value) -> usize {
    fn walk(val: &serde_json::Value, depth: usize) -> usize {
        if depth >= 16 {
            return 0;
        }
        match val {
            serde_json::Value::String(s) => s.len(),
            serde_json::Value::Array(items) => items.iter().fold(0usize, |acc, item| {
                acc.saturating_add(walk(item, depth + 1))
                    .saturating_add(EVAL_ARRAY_ELEMENT_OVERHEAD)
            }),
            serde_json::Value::Object(map) => map.iter().fold(0usize, |acc, (k, v)| {
                acc.saturating_add(k.len())
                    .saturating_add(walk(v, depth + 1))
            }),
            serde_json::Value::Null
            | serde_json::Value::Bool(_)
            | serde_json::Value::Number(_) => 0,
        }
    }
    walk(val, 0)
}

/// Evaluate an eval expression on a row
///
/// # Arguments
/// * `expr` - The expression to evaluate
/// * `row` - The row data to evaluate against
///
/// # Returns
/// * `Some(serde_json::Value)` - The evaluated value
/// * `None` - If evaluation fails, produces null, or exceeds the per-row string budget
pub fn evaluate_eval_expression(
    expr: &EvalExpression,
    row: &serde_json::Map<String, serde_json::Value>,
) -> Option<serde_json::Value> {
    let mut budget = EvalStringBudget::for_row();
    evaluate_eval_expression_with_budget(expr, row, &mut budget)
}

/// Evaluate an eval expression against `row` while enforcing a caller-owned [`EvalStringBudget`].
///
/// Returns `None` once the budget is exceeded; callers executing a stage should inspect
/// [`EvalStringBudget::exceeded_error`] to surface a `SearchError::ResourceLimit`.
pub fn evaluate_eval_expression_with_budget(
    expr: &EvalExpression,
    row: &serde_json::Map<String, serde_json::Value>,
    budget: &mut EvalStringBudget,
) -> Option<serde_json::Value> {
    if budget.is_exceeded() {
        return None;
    }
    // NAN-4917: guarded recursion point (cheap stack-pointer check per node).
    let val = crate::query::complexity::ensure_sufficient_stack(|| {
        evaluate_eval_expression_unguarded(expr, row, budget)
    });
    if budget.is_exceeded() {
        None
    } else {
        val
    }
}

fn lookup_row_field(
    row: &serde_json::Map<String, serde_json::Value>,
    name: &str,
) -> Option<serde_json::Value> {
    super::helpers::resolve_nested_value_from_map(row, name).map(|v| v.into_owned())
}

pub(super) fn eval_value_as_f64(v: &serde_json::Value) -> Option<f64> {
    match v {
        serde_json::Value::Number(n) => n.as_f64(),
        serde_json::Value::String(s) => s.trim().parse::<f64>().ok().filter(|x| x.is_finite()),
        _ => None,
    }
}

pub(super) fn eval_values_equal(
    left: &serde_json::Value,
    right: &serde_json::Value,
) -> bool {
    match (left, right) {
        (serde_json::Value::Array(items), other) if !other.is_array() => {
            items.iter().any(|item| eval_values_equal(item, other))
        }
        (other, serde_json::Value::Array(items)) if !other.is_array() => {
            items.iter().any(|item| eval_values_equal(other, item))
        }
        (serde_json::Value::Number(l), serde_json::Value::Number(r)) => {
            match (l.as_f64(), r.as_f64()) {
                (Some(lf), Some(rf)) => (lf - rf).abs() < f64::EPSILON,
                _ => l == r,
            }
        }
        (serde_json::Value::Number(n), serde_json::Value::String(s))
        | (serde_json::Value::String(s), serde_json::Value::Number(n)) => s
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|x| x.is_finite())
            .is_some_and(|sf| n.as_f64().is_some_and(|nf| (nf - sf).abs() < f64::EPSILON)),
        (serde_json::Value::Bool(b), serde_json::Value::String(s))
        | (serde_json::Value::String(s), serde_json::Value::Bool(b)) => {
            s.eq_ignore_ascii_case(if *b { "true" } else { "false" })
        }
        _ => left == right,
    }
}

fn evaluate_eval_expression_unguarded(
    expr: &EvalExpression,
    row: &serde_json::Map<String, serde_json::Value>,
    budget: &mut EvalStringBudget,
) -> Option<serde_json::Value> {
    if budget.is_exceeded() {
        return None;
    }
    match expr {
        EvalExpression::Field(name) => lookup_row_field(row, name),
        EvalExpression::Literal(val) => Some(match val {
            Value::String(s) => serde_json::Value::String(s.clone()),
            Value::Number(n) => serde_json::json!(n),
            Value::Bool(b) => serde_json::Value::Bool(*b),
            Value::Regex(r) => serde_json::Value::String(r.clone()),
            Value::Ip(ip) => serde_json::Value::String(ip.to_string()),
            Value::Interval(duration, unit) => {
                // Convert interval to a string representation
                serde_json::Value::String(format!(
                    "INTERVAL {} {}",
                    duration.as_secs(),
                    unit.as_str().to_uppercase()
                ))
            }
        }),
        EvalExpression::BinaryOp { left, op, right } => {
            if let Some(result) = array_predicate(left, op, right, row, budget) {
                return result;
            }
            if let Some(result) = literal_predicate(left, op, right, row, budget) {
                return result;
            }
            let left_val = evaluate_eval_expression_with_budget(left, row, budget);
            if budget.is_exceeded() {
                return None;
            }
            let right_val = evaluate_eval_expression_with_budget(right, row, budget);
            if budget.is_exceeded() {
                return None;
            }
            if matches!(op, BinaryOperator::And | BinaryOperator::Or) {
                return sql_logic(op, sql_truth(left_val.as_ref()), sql_truth(right_val.as_ref()))
                    .map(serde_json::Value::Bool);
            }
            // Every other operator propagates NULL, as in ClickHouse.
            let left_val = left_val.filter(|v| !v.is_null())?;
            let right_val = right_val.filter(|v| !v.is_null())?;
            // NAN-3329: a datetime operand of arithmetic or an ordering
            // comparison is epoch seconds, as in the SQL generator, and
            // `<datetime> - <datetime>` is whole seconds. `now()` and the time
            // column are datetime TEXT here, so `now() - time` was NULL.
            if is_numeric_operator(op) {
                let l_ms = datetime_operand_millis(left, &left_val);
                let r_ms = datetime_operand_millis(right, &right_val);
                if let (Some(l), Some(r), BinaryOperator::Sub) = (l_ms, r_ms, op) {
                    return Some(serde_json::json!((l - r).div_euclid(1000)));
                }
                let as_seconds = |ms: Option<i64>, v: serde_json::Value| {
                    ms.map_or(v, |ms| serde_json::json!(ms as f64 / 1000.0))
                };
                return apply_binary_op_with_budget(
                    op,
                    as_seconds(l_ms, left_val),
                    as_seconds(r_ms, right_val),
                    budget,
                );
            }
            apply_binary_op_with_budget(op, left_val, right_val, budget)
        }
        EvalExpression::FunctionCall { name, args } => {
            evaluate_function_call(name, args, row, budget)
        }
    }
}

/// NAN-4902: a value as a SQL truth value — `Some(bool)`, or `None` for
/// UNKNOWN (NULL / absent / a non-boolean, non-numeric value). Numbers are
/// truthy when non-zero, like ClickHouse UInt8 booleans.
pub(super) fn sql_truth(value: Option<&serde_json::Value>) -> Option<bool> {
    match value? {
        serde_json::Value::Bool(b) => Some(*b),
        serde_json::Value::Number(n) => Some(n.as_f64()? != 0.0),
        _ => None,
    }
}

/// NAN-4902: SQL three-valued AND / OR (`None` = UNKNOWN): `false AND x` is
/// false and `true OR x` is true even when `x` is NULL; otherwise any UNKNOWN
/// operand makes the result UNKNOWN.
pub(super) fn sql_logic(op: &BinaryOperator, left: Option<bool>, right: Option<bool>) -> Option<bool> {
    match op {
        BinaryOperator::And => match (left, right) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        },
        BinaryOperator::Or => match (left, right) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// NAN-4902: SQL NOT — NOT UNKNOWN is UNKNOWN.
pub(super) fn sql_not(value: Option<bool>) -> Option<bool> {
    value.map(|b| !b)
}

/// Apply a binary operator to two already-evaluated values.
pub(super) fn apply_binary_op(
    op: &BinaryOperator,
    left_val: serde_json::Value,
    right_val: serde_json::Value,
) -> Option<serde_json::Value> {
    let mut budget = EvalStringBudget::for_row();
    apply_binary_op_with_budget(op, left_val, right_val, &mut budget)
}

fn apply_binary_op_with_budget(
    op: &BinaryOperator,
    left_val: serde_json::Value,
    right_val: serde_json::Value,
    budget: &mut EvalStringBudget,
) -> Option<serde_json::Value> {
    match op {
        // NAN-4303: a string operand concatenates (`"a" + "b"`), as the
        // SQL generator does for a string-typed operand.
        BinaryOperator::Add if left_val.is_string() || right_val.is_string() => {
            let l = plus_text(&left_val)?;
            let r = plus_text(&right_val)?;
            let out_len = l.len().saturating_add(r.len());
            if !budget.charge(out_len, "eval '+'") {
                return None;
            }
            let mut out = String::with_capacity(out_len);
            out.push_str(&l);
            out.push_str(&r);
            Some(serde_json::Value::String(out))
        }
        BinaryOperator::Add => {
            let l = left_val.as_f64()?;
            let r = right_val.as_f64()?;
            Some(serde_json::json!(l + r))
        }
        BinaryOperator::Sub => {
            let l = left_val.as_f64()?;
            let r = right_val.as_f64()?;
            Some(serde_json::json!(l - r))
        }
        BinaryOperator::Mul => {
            let l = left_val.as_f64()?;
            let r = right_val.as_f64()?;
            Some(serde_json::json!(l * r))
        }
        BinaryOperator::Div => {
            let l = left_val.as_f64()?;
            let r = right_val.as_f64()?;
            if r != 0.0 {
                Some(serde_json::json!(l / r))
            } else {
                None
            }
        }
        BinaryOperator::Mod => {
            let l = left_val.as_f64()?;
            let r = right_val.as_f64()?;
            if r != 0.0 {
                Some(serde_json::json!(l % r))
            } else {
                None
            }
        }
        BinaryOperator::Concat => {
            // String concatenation
            let l = left_val
                .as_str()
                .map(|s| s.to_string())
                .unwrap_or_else(|| left_val.to_string());
            let r = right_val
                .as_str()
                .map(|s| s.to_string())
                .unwrap_or_else(|| right_val.to_string());
            let out_len = l.len().saturating_add(r.len());
            if !budget.charge(out_len, "eval concat") {
                return None;
            }
            let mut out = String::with_capacity(out_len);
            out.push_str(&l);
            out.push_str(&r);
            Some(serde_json::Value::String(out))
        }
        // Numbers compare by value, with symmetric bool/string, numeric/string, and array coercion.
        BinaryOperator::Eq | BinaryOperator::Ne => {
            let equal = eval_values_equal(&left_val, &right_val);
            Some(serde_json::json!(equal == matches!(op, BinaryOperator::Eq)))
        }
        BinaryOperator::Gt => {
            let l = eval_value_as_f64(&left_val)?;
            let r = eval_value_as_f64(&right_val)?;
            Some(serde_json::json!(l > r))
        }
        BinaryOperator::Lt => {
            let l = eval_value_as_f64(&left_val)?;
            let r = eval_value_as_f64(&right_val)?;
            Some(serde_json::json!(l < r))
        }
        BinaryOperator::Gte => {
            let l = eval_value_as_f64(&left_val)?;
            let r = eval_value_as_f64(&right_val)?;
            Some(serde_json::json!(l >= r))
        }
        BinaryOperator::Lte => {
            let l = eval_value_as_f64(&left_val)?;
            let r = eval_value_as_f64(&right_val)?;
            Some(serde_json::json!(l <= r))
        }
        BinaryOperator::And => {
            let l = left_val.as_bool()?;
            let r = right_val.as_bool()?;
            Some(serde_json::json!(l && r))
        }
        BinaryOperator::Or => {
            let l = left_val.as_bool()?;
            let r = right_val.as_bool()?;
            Some(serde_json::json!(l || r))
        }
        BinaryOperator::Contains => {
            let l = left_val.as_str()?;
            let r = right_val.as_str()?;
            // NAN-4943: the nPL lowercase match (ClickHouse lower(), ASCII).
            Some(serde_json::json!(l
                .to_ascii_lowercase()
                .contains(&r.to_ascii_lowercase())))
        }
        BinaryOperator::Like => {
            // NAN-4943: `lower(l) LIKE lower(r)` — `%`/`_` wildcards,
            // `\` escapes, every other character literal.
            let l = left_val.as_str()?.to_ascii_lowercase();
            let r = right_val.as_str()?.to_ascii_lowercase();
            Some(serde_json::json!(super::condition::sql_like(&l, &r)))
        }
    }
}

/// Arithmetic and ordering operators: the ones whose datetime operands the SQL
/// generator lowers to epoch seconds (NAN-3329).
fn is_numeric_operator(op: &BinaryOperator) -> bool {
    matches!(
        op,
        BinaryOperator::Add
            | BinaryOperator::Sub
            | BinaryOperator::Mul
            | BinaryOperator::Div
            | BinaryOperator::Mod
            | BinaryOperator::Gt
            | BinaryOperator::Lt
            | BinaryOperator::Gte
            | BinaryOperator::Lte
    )
}

/// Epoch milliseconds of a DATETIME operand: `now()` or the event time column
/// (`timestamp` / `time` / `_time`) whose value parses as a datetime.
fn datetime_operand_millis(expr: &EvalExpression, value: &serde_json::Value) -> Option<i64> {
    let is_datetime_expr = match expr {
        EvalExpression::FunctionCall { name, args } => name.eq_ignore_ascii_case("now") && args.is_empty(),
        EvalExpression::Field(name) => matches!(name.as_str(), "timestamp" | "time" | "_time"),
        _ => false,
    };
    if !is_datetime_expr {
        return None;
    }
    crate::search::evaluator::helpers::parse_datetime_flexible(value.as_str()?)
        .map(|dt| dt.timestamp_millis())
}

/// NAN-4933 (codex P1): an array value against a scalar in eval / if() /
/// risk uses the SQL generator's multivalue semantics
/// (`array_field_predicate`): `=`, CONTAINS, LIKE, regex and the ordered
/// comparisons hold when ANY element does; `!=` when NO element is equal.
/// Before, the array went through `json_scalar_string` (None) and the whole
/// predicate was NULL, so a flag computed after `| prevalence` never matched.
fn array_predicate(
    left: &EvalExpression,
    op: &BinaryOperator,
    right: &EvalExpression,
    row: &serde_json::Map<String, serde_json::Value>,
    budget: &mut EvalStringBudget,
) -> Option<Option<serde_json::Value>> {
    if !matches!(
        op,
        BinaryOperator::Eq
            | BinaryOperator::Ne
            | BinaryOperator::Contains
            | BinaryOperator::Like
            | BinaryOperator::Gt
            | BinaryOperator::Lt
            | BinaryOperator::Gte
            | BinaryOperator::Lte
    ) {
        return None;
    }
    let as_array = |expr: &EvalExpression, budget: &mut EvalStringBudget| match expr {
        EvalExpression::Literal(_) => None,
        _ => match evaluate_eval_expression_with_budget(expr, row, budget) {
            Some(serde_json::Value::Array(items)) => Some(items),
            _ => None,
        },
    };
    let symmetric = matches!(op, BinaryOperator::Eq | BinaryOperator::Ne);
    let left_arr = as_array(left, budget);
    if budget.is_exceeded() {
        return Some(None);
    }
    let right_arr = as_array(right, budget);
    if budget.is_exceeded() {
        return Some(None);
    }
    let (items, scalar) = match (left_arr, right_arr) {
        (Some(_), Some(_)) => return None,
        (Some(items), None) => (items, right),
        (None, Some(items)) if symmetric => (items, left),
        _ => return None,
    };
    let text = |v: &serde_json::Value| json_scalar_string(v).map(|t| t.to_ascii_lowercase());
    let element_hit: Box<dyn Fn(&serde_json::Value) -> bool> = match (op, scalar) {
        (BinaryOperator::Eq | BinaryOperator::Ne, EvalExpression::Literal(Value::Regex(pattern))) => {
            // NAN-4943: the canonical regex classification (`regex_plan`).
            if super::condition::regex_filter_hit(pattern, "").is_none() {
                return Some(None);
            }
            let pattern = pattern.clone();
            Box::new(move |v| {
                json_scalar_string(v)
                    .is_some_and(|t| super::condition::regex_filter_hit(&pattern, &t) == Some(true))
            })
        }
        _ => {
            let needle = match evaluate_eval_expression_with_budget(scalar, row, budget) {
                None | Some(serde_json::Value::Null) => return Some(None),
                Some(v) => v,
            };
            match op {
                BinaryOperator::Eq | BinaryOperator::Ne => {
                    let needle = text(&needle)?;
                    Box::new(move |v| text(v).is_some_and(|t| t == needle))
                }
                BinaryOperator::Contains => {
                    let needle = text(&needle)?;
                    Box::new(move |v| text(v).is_some_and(|t| t.contains(&needle)))
                }
                BinaryOperator::Like => {
                    let pattern = text(&needle)?;
                    Box::new(move |v| text(v).is_some_and(|t| super::condition::sql_like(&t, &pattern)))
                }
                _ => {
                    let bound = needle.as_f64().or_else(|| json_scalar_string(&needle)?.trim().parse().ok())?;
                    let op = *op;
                    Box::new(move |v| {
                        let n = v.as_f64().or_else(|| json_scalar_string(v).and_then(|t| t.trim().parse().ok()));
                        n.is_some_and(|n| match op {
                            BinaryOperator::Gt => n > bound,
                            BinaryOperator::Lt => n < bound,
                            BinaryOperator::Gte => n >= bound,
                            _ => n <= bound,
                        })
                    })
                }
            }
        }
    };
    let any = items.iter().any(|v| element_hit(v));
    Some(Some(serde_json::Value::Bool(if *op == BinaryOperator::Ne { !any } else { any })))
}

/// NAN-3041: `=` / `!=` against a regex or quoted-string literal mean what they
/// mean in `| where` and in the SQL generator: `f=/re/` is a case-insensitive
/// regex match, and `f="x"` is a case-insensitive string comparison. Returns
/// `None` when the operands are not that shape (the generic operator applies).
/// A NULL / absent subject propagates NULL, as in ClickHouse.
fn literal_predicate(
    left: &EvalExpression,
    op: &BinaryOperator,
    right: &EvalExpression,
    row: &serde_json::Map<String, serde_json::Value>,
    budget: &mut EvalStringBudget,
) -> Option<Option<serde_json::Value>> {
    if !matches!(op, BinaryOperator::Eq | BinaryOperator::Ne) {
        return None;
    }
    let negate = |b: bool| Some(serde_json::Value::Bool(if *op == BinaryOperator::Eq { b } else { !b }));
    let mut subject_text = |subject: &EvalExpression| -> Option<String> {
        match evaluate_eval_expression_with_budget(subject, row, budget)? {
            serde_json::Value::Null => None,
            other => json_scalar_string(&other),
        }
    };
    match (left, right) {
        (subject, EvalExpression::Literal(Value::Regex(pattern)))
        | (EvalExpression::Literal(Value::Regex(pattern)), subject) => {
            let Some(text) = subject_text(subject) else { return Some(None) };
            // NAN-4943: the canonical regex classification (`regex_plan`).
            let Some(hit) = super::condition::regex_filter_hit(pattern, &text) else {
                return Some(None);
            };
            Some(negate(hit))
        }
        (subject, EvalExpression::Literal(Value::String(literal)))
        | (EvalExpression::Literal(Value::String(literal)), subject)
            if !matches!(subject, EvalExpression::Literal(_)) =>
        {
            let Some(text) = subject_text(subject) else { return Some(None) };
            Some(negate(text.to_ascii_lowercase() == literal.to_ascii_lowercase()))
        }
        _ => None,
    }
}

const PRIVATE_V4_RANGES: [&str; 3] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];

/// One post-processing function: its canonical name (the dispatch key in
/// `evaluate_function_call`), accepted aliases, and argument count. Arity
/// mirrors the ClickHouse SQL generator's checks, tightened to the arguments the
/// Rust evaluator actually honours (e.g. `tostring(x, fmt)` is rejected rather
/// than silently ignoring the format).
#[derive(Debug)]
pub(super) struct FunctionSpec {
    pub canonical: &'static str,
    pub aliases: &'static [&'static str],
    pub min_args: usize,
    pub max_args: Option<usize>,
}

impl FunctionSpec {
    pub(super) fn accepts(&self, count: usize) -> bool {
        count >= self.min_args && self.max_args.map_or(true, |max| count <= max)
    }

    pub(super) fn arity_message(&self, name: &str) -> String {
        let plural = |n: usize| if n == 1 { "argument" } else { "arguments" };
        match self.max_args {
            Some(max) if max == self.min_args => format!("{name}() requires {max} {}", plural(max)),
            Some(max) => format!("{name}() requires {} to {max} arguments", self.min_args),
            None => format!("{name}() requires at least {} {}", self.min_args, plural(self.min_args)),
        }
    }
}

const fn spec(canonical: &'static str, aliases: &'static [&'static str], min_args: usize, max_args: Option<usize>) -> FunctionSpec {
    FunctionSpec { canonical, aliases, min_args, max_args }
}

/// NAN-4902 capability table: the ONLY functions a post-processing stage can
/// evaluate. Validation rejects anything else (and wrong arity) as a query
/// error; dispatch looks names up here, so the two cannot drift apart.
/// `capability_table_tests` asserts every entry and alias really evaluates.
pub(super) const FUNCTIONS: &[FunctionSpec] = &[
    // String
    spec("lower", &["tolower"], 1, Some(1)),
    spec("upper", &["toupper"], 1, Some(1)),
    spec("len", &["length"], 1, Some(1)),
    spec("trim", &[], 1, Some(1)),
    spec("ltrim", &[], 1, Some(1)),
    spec("rtrim", &[], 1, Some(1)),
    spec("reverse", &[], 1, Some(1)),
    spec("substr", &["substring"], 2, Some(3)),
    spec("replace", &[], 3, Some(3)),
    spec("concat", &[], 1, None),
    spec("split", &[], 2, Some(2)),
    // Encoding / hashing
    spec("base64_encode", &["base64encode"], 1, Some(1)),
    spec("base64_decode", &["base64decode"], 1, Some(1)),
    spec("hex_encode", &["hexencode", "tohex"], 1, Some(1)),
    spec("hex_decode", &["hexdecode", "fromhex"], 1, Some(1)),
    spec("url_encode", &["urlencode"], 1, Some(1)),
    spec("url_decode", &["urldecode"], 1, Some(1)),
    spec("md5", &[], 1, Some(1)),
    spec("sha1", &[], 1, Some(1)),
    spec("sha256", &[], 1, Some(1)),
    // IP / network
    spec("is_private_ip", &["isprivateip", "is_rfc1918"], 1, Some(1)),
    spec("is_public_ip", &["ispublicip"], 1, Some(1)),
    spec("is_loopback", &["isloopback"], 1, Some(1)),
    spec("cidr_match", &["cidrmatch"], 2, None),
    // Pattern matching / array / multivalue
    spec("match", &["regex_match"], 2, Some(2)),
    spec("like", &[], 2, Some(2)),
    spec("array_contains", &["arraycontains", "has"], 2, Some(2)),
    spec("array_length", &["arraylength"], 1, Some(1)),
    spec("array_join", &["arrayjoin"], 1, Some(2)),
    spec("mvindex", &[], 2, Some(3)),
    spec("mvcount", &[], 1, Some(1)),
    spec("mvjoin", &[], 2, Some(2)),
    // Domain / URL / security
    spec("extract_domain", &["extractdomain"], 1, Some(1)),
    spec("extract_tld", &["extracttld"], 1, Some(1)),
    spec("extract_path", &["extractpath"], 1, Some(1)),
    spec("registered_domain", &["extract_root_domain", "extractrootdomain"], 1, Some(1)),
    spec("extract_subdomain", &["extractsubdomain", "first_subdomain"], 1, Some(1)),
    spec("domain_depth", &["subdomain_count"], 1, Some(1)),
    spec("entropy", &["shannon_entropy"], 1, Some(1)),
    spec("defang", &[], 1, Some(1)),
    spec("refang", &[], 1, Some(1)),
    // Conditional / null
    spec("null", &[], 0, Some(0)),
    spec("coalesce", &["nvl"], 1, None),
    spec("if", &["iif"], 3, Some(3)),
    spec("case", &[], 2, None),
    spec("in", &[], 2, None),
    // NAN-4933: type tests and searchmatch, as in the SQL generator.
    spec("isnum", &[], 1, Some(1)),
    spec("isint", &[], 1, Some(1)),
    spec("isstr", &[], 1, Some(1)),
    spec("isbool", &[], 1, Some(1)),
    spec("searchmatch", &[], 1, Some(1)),
    spec("not", &[], 1, Some(1)),
    spec("isnull", &["is_null"], 1, Some(1)),
    spec("isnotnull", &["is_not_null"], 1, Some(1)),
    // Math
    spec("min", &[], 1, None),
    spec("max", &[], 1, None),
    spec("abs", &[], 1, Some(1)),
    spec("ceil", &["ceiling"], 1, Some(1)),
    spec("floor", &[], 1, Some(1)),
    spec("round", &[], 1, Some(2)),
    spec("sqrt", &[], 1, Some(1)),
    spec("pow", &["power"], 2, Some(2)),
    spec("log", &["ln"], 1, Some(1)),
    spec("log10", &[], 1, Some(1)),
    // Type conversion
    spec(
        "tonumber",
        &[
            "to_number",
            "tofloat",
            "to_float",
            "tofloatorzero",
            "tofloat64orzero",
            "to_float_or_zero",
        ],
        1,
        Some(1),
    ),
    spec(
        "toint",
        &[
            "to_int",
            "tolong",
            "tointorzero",
            "to_int_or_zero",
            "toint64orzero",
        ],
        1,
        Some(1),
    ),
    spec("toint32orzero", &["to_int32_or_zero"], 1, Some(1)),
    spec("tostring", &["to_string"], 1, Some(1)),
    // Time
    spec("now", &[], 0, Some(0)),
    spec("dayofweek", &["dow"], 1, Some(1)),
    spec("strftime", &["to_char"], 2, Some(2)),
];

/// Case-insensitive lookup by canonical name or alias.
pub(super) fn lookup_function(name: &str) -> Option<&'static FunctionSpec> {
    let lower = name.to_ascii_lowercase();
    FUNCTIONS
        .iter()
        .find(|f| f.canonical == lower || f.aliases.contains(&lower.as_str()))
}

/// Render a JSON scalar the way ClickHouse's toString would for matching.
/// nPL numeric literals evaluate to f64, and serde renders `443.0` as "443.0";
/// ClickHouse's `toString(443.0)` is "443", so an integral float is rendered
/// without the fraction (otherwise `has(dst_ports, 443)` never matches 443).
pub(super) fn json_scalar_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(match n.as_f64() {
            Some(f) if n.is_f64() && f.is_finite() && f.fract() == 0.0 && f.abs() < 1e15 => {
                format!("{}", f as i64)
            }
            _ => n.to_string(),
        }),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Maximum allowed `strftime()` format string length (bytes).
const MAX_STRFTIME_FORMAT_BYTES: usize = 128;
/// Maximum formatted output length produced by `strftime()` (bytes).
const MAX_STRFTIME_OUTPUT_BYTES: usize = 512;

/// Parse a timestamp JSON value for post-processing `strftime()`: accepts
/// RFC3339 / ISO-8601 / ClickHouse datetime strings (and `YYYY-MM-DD`),
/// numeric epoch timestamps (seconds, milliseconds if `|n| >= 1e11` matching
/// `nano-spool`, microseconds if `|n| >= 1e15`, nanoseconds if `|n| >= 1e18`),
/// or numeric strings representing those epochs.
fn parse_eval_timestamp_utc(value: &serde_json::Value) -> Option<chrono::DateTime<chrono::Utc>> {
    let from_i64 = |n: i64| -> Option<chrono::DateTime<chrono::Utc>> {
        let abs = n.unsigned_abs();
        if abs >= 1_000_000_000_000_000_000 {
            Some(chrono::DateTime::from_timestamp_nanos(n))
        } else if abs >= 1_000_000_000_000_000 {
            chrono::DateTime::from_timestamp_micros(n)
        } else if abs >= 100_000_000_000 {
            chrono::DateTime::from_timestamp_millis(n)
        } else {
            chrono::DateTime::from_timestamp(n, 0)
        }
    };
    let from_f64 = |f: f64| -> Option<chrono::DateTime<chrono::Utc>> {
        if !f.is_finite() {
            return None;
        }
        let abs = f.abs();
        if abs >= 1e18 {
            if abs >= 1e22 {
                return None;
            }
            let secs = (f / 1e9).floor();
            let rem_ns = (f - secs * 1e9).round();
            let (secs_i, ns_u) = if rem_ns >= 1e9 {
                ((secs as i64).checked_add(1)?, 0u32)
            } else if rem_ns < 0.0 {
                ((secs as i64).checked_sub(1)?, (rem_ns + 1e9) as u32)
            } else {
                (secs as i64, rem_ns as u32)
            };
            chrono::DateTime::from_timestamp(secs_i, ns_u)
        } else if abs >= 1e15 {
            chrono::DateTime::from_timestamp_micros(f.trunc() as i64)
        } else if abs >= 1e11 {
            chrono::DateTime::from_timestamp_millis(f.trunc() as i64)
        } else {
            let ms = (f * 1000.0).round();
            chrono::DateTime::from_timestamp_millis(ms as i64)
        }
    };

    match value {
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                from_i64(i)
            } else {
                n.as_f64().and_then(from_f64)
            }
        }
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Some(dt) = crate::search::evaluator::helpers::parse_datetime_flexible(trimmed) {
                return Some(dt);
            }
            if let Ok(nd) = chrono::NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
                return nd.and_hms_opt(0, 0, 0).map(|ndt| ndt.and_utc());
            }
            if let Ok(i) = trimmed.parse::<i64>() {
                return from_i64(i);
            }
            if let Ok(f) = trimmed.parse::<f64>() {
                return from_f64(f);
            }
            None
        }
        _ => None,
    }
}

struct BoundedFmtWriter {
    buf: String,
    limit: usize,
    overflowed: bool,
}

impl std::fmt::Write for BoundedFmtWriter {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        if self.buf.len().saturating_add(s.len()) > self.limit {
            self.overflowed = true;
            return Err(std::fmt::Error);
        }
        self.buf.push_str(s);
        Ok(())
    }
}

/// Format `dt` using a validated, length-bounded chrono strftime format string
/// without panicking on invalid specifiers or allocating an intermediate `Vec`,
/// charging the result against `budget`.
fn format_strftime_bounded(
    dt: chrono::DateTime<chrono::Utc>,
    fmt: &str,
    budget: &mut EvalStringBudget,
) -> Option<String> {
    use std::fmt::Write as _;

    if fmt.is_empty() || fmt.len() > MAX_STRFTIME_FORMAT_BYTES {
        return None;
    }
    if chrono::format::StrftimeItems::new(fmt)
        .any(|item| matches!(item, chrono::format::Item::Error))
    {
        return None;
    }

    let mut writer = BoundedFmtWriter {
        buf: String::with_capacity(fmt.len().min(MAX_STRFTIME_OUTPUT_BYTES)),
        limit: MAX_STRFTIME_OUTPUT_BYTES,
        overflowed: false,
    };
    if write!(
        writer,
        "{}",
        dt.format_with_items(chrono::format::StrftimeItems::new(fmt))
    )
    .is_err()
        || writer.overflowed
    {
        return None;
    }
    if !budget.charge(writer.buf.len(), "eval strftime") {
        return None;
    }
    Some(writer.buf)
}

/// Parse an address; IPv4-mapped IPv6 is folded to IPv4 like ClickHouse does.
fn parse_ip(s: &str) -> Option<std::net::IpAddr> {
    let ip: std::net::IpAddr = s.trim().parse().ok()?;
    Some(match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(ip),
        v4 => v4,
    })
}

/// Evaluate the first argument as an IP: `None` = the arg itself is absent (null
/// result), `Some(None)` = present but empty/malformed (never in any range).
fn ip_arg(
    args: &[EvalExpression],
    row: &serde_json::Map<String, serde_json::Value>,
    budget: &mut EvalStringBudget,
) -> Option<Option<std::net::IpAddr>> {
    let arg = args
        .first()
        .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
    Some(arg.as_str().and_then(parse_ip))
}

/// Parse `net/bits`, rejecting a prefix length beyond the address family.
fn parse_cidr(cidr: &str) -> Option<(std::net::IpAddr, u32)> {
    let (net, bits) = cidr.trim().split_once('/')?;
    let net = parse_ip(net)?;
    let bits: u32 = bits.parse().ok()?;
    let max = if net.is_ipv4() { 32 } else { 128 };
    (bits <= max).then_some((net, bits))
}

/// `Some(bool)` for a valid CIDR (family mismatch = false), `None` if the CIDR is invalid.
pub(super) fn ip_in_cidr(ip: std::net::IpAddr, cidr: &str) -> Option<bool> {
    let (net, bits) = parse_cidr(cidr)?;
    Some(match (ip, net) {
        (std::net::IpAddr::V4(ip), std::net::IpAddr::V4(net)) => {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            u32::from(ip) & mask == u32::from(net) & mask
        }
        (std::net::IpAddr::V6(ip), std::net::IpAddr::V6(net)) => {
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            u128::from(ip) & mask == u128::from(net) & mask
        }
        _ => false,
    })
}

/// Validate a literal CIDR argument up front (ClickHouse rejects a bad prefix).
pub(super) fn is_valid_cidr(cidr: &str) -> bool {
    parse_cidr(cidr).is_some()
}

/// Slice the host component from a URL or hostname in original casing (zero-alloc),
/// stripping RFC 3986 `scheme://`, path/query/fragment, `user@`, `:port`, and
/// trailing DNS root dots. Returns `""` for empty inputs or IPv6 literals.
fn extract_host_slice(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "";
    }
    let rest = if let Some(idx) = trimmed.find("://") {
        let scheme = &trimmed[..idx];
        let bytes = scheme.as_bytes();
        if !bytes.is_empty()
            && bytes[0].is_ascii_alphabetic()
            && bytes
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            &trimmed[idx + 3..]
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.starts_with('[') || parse_ip(host_port).is_some() {
        return "";
    }
    let host = host_port.split(':').next().unwrap_or(host_port);
    host.strip_suffix('.').unwrap_or(host)
}

/// Zero-alloc slice of the registrable domain (eTLD+1) using the Mozilla Public
/// Suffix List, matching ClickHouse's `cutToFirstSignificantSubdomain()`:
/// preserves input casing (so `parent_domain == query.hostname` identifies
/// mixed-case apex queries), avoids allocating for already-lowercase hostnames,
/// and returns `""` for IP addresses, malformed/consecutive-dot hosts,
/// whitespace/control chars, single-label names, bare TLDs/public suffixes, or
/// empty inputs.
fn extract_registered_domain_slice(raw: &str) -> &str {
    use std::borrow::Cow;
    let host = extract_host_slice(raw);
    if host.is_empty()
        || !host.contains('.')
        || parse_ip(host).is_some()
        || host.split('.').any(str::is_empty)
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return "";
    }
    let lower: Cow<'_, str> = if host.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    };
    match psl::domain_str(&lower) {
        Some(reg) if !reg.is_empty() && reg.contains('.') && !reg.starts_with('.') => {
            // `to_ascii_lowercase()` is 1:1 on UTF-8 byte lengths, so slicing the
            // matching suffix from `host` preserves original casing safely.
            let start = host.len().saturating_sub(reg.len());
            &host[start..]
        }
        _ => "",
    }
}

/// Zero-alloc slice of the first significant subdomain (the label immediately
/// before the public suffix), matching ClickHouse's `firstSignificantSubdomain()`
/// (preserving input casing).
fn extract_first_subdomain_slice(raw: &str) -> &str {
    let reg = extract_registered_domain_slice(raw);
    if reg.is_empty() {
        return "";
    }
    reg.split('.').next().unwrap_or("")
}

/// Count dot-separated domain labels after stripping a leading `www.`
/// (case-insensitive). Empty inputs and IP literals return `0`.
fn compute_domain_depth(raw: &str) -> usize {
    let host = extract_host_slice(raw);
    if host.is_empty()
        || parse_ip(host).is_some()
        || host.split('.').any(str::is_empty)
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return 0;
    }
    let stripped = if host.len() >= 4 && host.as_bytes()[..4].eq_ignore_ascii_case(b"www.") {
        &host[4..]
    } else {
        host
    };
    if stripped.is_empty() {
        return 0;
    }
    stripped.split('.').count()
}

/// Shannon entropy in bits over the Unicode scalar values of `s`, matching
/// ClickHouse's `arrayReduce('entropy', extractAll(s, '.'))` and `nano-spool`.
fn compute_shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    if s.is_ascii() {
        let mut counts = [0usize; 128];
        for &b in s.as_bytes() {
            counts[b as usize] += 1;
        }
        let total_f = s.len() as f64;
        let mut h = 0.0f64;
        for &cnt in &counts {
            if cnt > 0 {
                let p = (cnt as f64) / total_f;
                h -= p * p.log2();
            }
        }
        return if h == 0.0 { 0.0 } else { h };
    }
    let mut counts: std::collections::HashMap<char, usize> = std::collections::HashMap::new();
    let mut total = 0usize;
    for ch in s.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    if total == 0 {
        return 0.0;
    }
    let total_f = total as f64;
    let mut h = 0.0f64;
    for &cnt in counts.values() {
        let p = (cnt as f64) / total_f;
        h -= p * p.log2();
    }
    if h == 0.0 { 0.0 } else { h }
}

/// Join an array or scalar value with `sep`, charging `budget` BEFORE allocating
/// the output buffer (and charging the scalar path too so `EvalStringBudget`
/// cannot be bypassed).
fn eval_join_multivalue(
    val: serde_json::Value,
    sep: &str,
    budget: &mut EvalStringBudget,
    op: &str,
) -> Option<serde_json::Value> {
    use std::borrow::Cow;
    match val {
        serde_json::Value::Array(items) => {
            let mut total_items_len = 0usize;
            let mut parts: Vec<Cow<'_, str>> = Vec::with_capacity(items.len());
            for v in &items {
                let piece: Cow<'_, str> = match v {
                    serde_json::Value::String(s) => Cow::Borrowed(s.as_str()),
                    serde_json::Value::Null => Cow::Borrowed(""),
                    other => Cow::Owned(json_scalar_string(other).unwrap_or_default()),
                };
                total_items_len = total_items_len.saturating_add(piece.len());
                parts.push(piece);
            }
            let sep_total = parts.len().saturating_sub(1).saturating_mul(sep.len());
            let out_len = total_items_len.saturating_add(sep_total);
            if !budget.charge(out_len, op) {
                return None;
            }
            let mut out = String::with_capacity(out_len);
            for (i, p) in parts.iter().enumerate() {
                if i > 0 {
                    out.push_str(sep);
                }
                out.push_str(p);
            }
            Some(serde_json::Value::String(out))
        }
        serde_json::Value::Null => None,
        serde_json::Value::String(s) => {
            if !budget.charge(s.len(), op) {
                return None;
            }
            Some(serde_json::Value::String(s))
        }
        other => {
            let s = json_scalar_string(&other)?;
            if !budget.charge(s.len(), op) {
                return None;
            }
            Some(serde_json::Value::String(s))
        }
    }
}

/// Evaluate a function call in an eval expression
///
/// # Arguments
/// * `name` - The function name
/// * `args` - The function arguments
/// * `row` - The row data to evaluate against
///
/// # Returns
/// * `Some(serde_json::Value)` - The function result
/// * `None` - If evaluation fails
fn evaluate_function_call(
    name: &str,
    args: &[EvalExpression],
    row: &serde_json::Map<String, serde_json::Value>,
    budget: &mut EvalStringBudget,
) -> Option<serde_json::Value> {
    if budget.is_exceeded() {
        return None;
    }
    // NAN-4902: dispatch only through the capability table, so a name the
    // validator accepts is exactly a name this function evaluates.
    let spec = lookup_function(name)?;
    if !spec.accepts(args.len()) {
        return None;
    }
    match spec.canonical {
        // ============================================================
        // String Functions
        // ============================================================
        "lower" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            Some(serde_json::Value::String(arg.as_str()?.to_ascii_lowercase()))
        }
        "upper" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            Some(serde_json::Value::String(arg.as_str()?.to_ascii_uppercase()))
        }
        "len" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            Some(serde_json::json!(arg.as_str()?.len()))
        }
        "trim" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            Some(serde_json::Value::String(arg.as_str()?.trim().to_string()))
        }
        "ltrim" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            Some(serde_json::Value::String(
                arg.as_str()?.trim_start().to_string(),
            ))
        }
        "rtrim" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            Some(serde_json::Value::String(
                arg.as_str()?.trim_end().to_string(),
            ))
        }
        "reverse" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            Some(serde_json::Value::String(
                arg.as_str()?.chars().rev().collect(),
            ))
        }
        "substr" => {
            let s = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let start = args
                .get(1)
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let s_str = s.as_str()?;
            let start_idx = start.as_f64()?.max(0.0) as usize;
            if args.len() >= 3 {
                let len = args
                    .get(2)
                    .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
                let len_val = len.as_f64()?.max(0.0) as usize;
                Some(serde_json::Value::String(
                    s_str.chars().skip(start_idx).take(len_val).collect(),
                ))
            } else {
                Some(serde_json::Value::String(
                    s_str.chars().skip(start_idx).collect(),
                ))
            }
        }
        "replace" => {
            let s = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let from = args
                .get(1)
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let to = args
                .get(2)
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let s_str = s.as_str()?;
            let from_str = from.as_str()?;
            let to_str = to.as_str()?;
            // Pre-compute the exact output size before allocating so empty-pattern `replace(s, "", payload)`
            // or multiplicative replacements can never blow up RAM.
            let out_len = if from_str.is_empty() {
                if !to_str.is_empty() && !s_str.is_empty() {
                    let hits = s_str.chars().count().saturating_add(1);
                    let projected = s_str
                        .len()
                        .saturating_add(hits.saturating_mul(to_str.len()));
                    if !budget.charge(projected, "eval replace") {
                        return None;
                    }
                    // Empty search pattern cannot match any meaningful substring without inserting
                    // at every UTF-8 char boundary; reject blowups when projected > budget, or if
                    // pattern is empty with non-empty replacement and would multiply the string.
                    projected
                } else {
                    let projected = s_str.len().saturating_add(to_str.len());
                    if !budget.charge(projected, "eval replace") {
                        return None;
                    }
                    projected
                }
            } else {
                let hits = s_str.matches(from_str).count();
                let projected = if to_str.len() >= from_str.len() {
                    s_str
                        .len()
                        .saturating_add(hits.saturating_mul(to_str.len() - from_str.len()))
                } else {
                    s_str
                        .len()
                        .saturating_sub(hits.saturating_mul(from_str.len() - to_str.len()))
                };
                if !budget.charge(projected, "eval replace") {
                    return None;
                }
                projected
            };
            let _ = out_len;
            Some(serde_json::Value::String(s_str.replace(from_str, to_str)))
        }
        "concat" => {
            let mut parts: Vec<String> = Vec::with_capacity(args.len());
            let mut total_len = 0usize;
            for a in args {
                let Some(val) = evaluate_eval_expression_with_budget(a, row, budget) else {
                    if budget.is_exceeded() {
                        return None;
                    }
                    continue;
                };
                if let Some(s) = val.as_str() {
                    total_len = total_len.saturating_add(s.len());
                    if total_len > budget.max_value_bytes() {
                        budget.charge(total_len, "eval concat");
                        return None;
                    }
                    parts.push(s.to_string());
                }
            }
            if !budget.charge(total_len, "eval concat") {
                return None;
            }
            let mut out = String::with_capacity(total_len);
            for p in parts {
                out.push_str(&p);
            }
            Some(serde_json::Value::String(out))
        }
        "split" => {
            let s = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let delim = args
                .get(1)
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let s_str = s.as_str()?;
            let delim_str = delim.as_str()?;
            let mut parts = Vec::new();
            let mut running_val_bytes = 0usize;
            for p in s_str.split(delim_str) {
                let elem_bytes = p.len().saturating_add(EVAL_ARRAY_ELEMENT_OVERHEAD);
                if !budget.charge_incremental(elem_bytes, &mut running_val_bytes, "eval split") {
                    return None;
                }
                parts.push(serde_json::Value::String(p.to_string()));
            }
            Some(serde_json::Value::Array(parts))
        }

        // ============================================================
        // Encoding/Decoding Functions (Security Essential)
        // ============================================================
        "base64_encode" => {
            use base64::Engine;
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let input = arg.as_str()?.as_bytes();
            let out_len = input.len().div_ceil(3).saturating_mul(4);
            if !budget.charge(out_len, "eval base64_encode") {
                return None;
            }
            let encoded = base64::engine::general_purpose::STANDARD.encode(input);
            Some(serde_json::Value::String(encoded))
        }
        "base64_decode" => {
            use base64::Engine;
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(arg.as_str()?)
                .ok()?;
            let decoded_str = String::from_utf8(decoded).ok()?;
            Some(serde_json::Value::String(decoded_str))
        }
        "hex_encode" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let input = arg.as_str()?.as_bytes();
            let out_len = input.len().saturating_mul(2);
            if !budget.charge(out_len, "eval hex_encode") {
                return None;
            }
            let encoded = hex::encode(input);
            Some(serde_json::Value::String(encoded))
        }
        "hex_decode" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let decoded = hex::decode(arg.as_str()?).ok()?;
            let decoded_str = String::from_utf8(decoded).ok()?;
            Some(serde_json::Value::String(decoded_str))
        }
        "url_encode" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let s_str = arg.as_str()?;
            let out_len: usize = s_str.bytes().fold(0usize, |acc, b| {
                let step = if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                    1
                } else {
                    3
                };
                acc.saturating_add(step)
            });
            if !budget.charge(out_len, "eval url_encode") {
                return None;
            }
            let encoded = urlencoding::encode(s_str);
            Some(serde_json::Value::String(encoded.into_owned()))
        }
        "url_decode" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let decoded = urlencoding::decode(arg.as_str()?).ok()?;
            Some(serde_json::Value::String(decoded.into_owned()))
        }

        // ============================================================
        // Hashing Functions (Security Essential)
        // ============================================================
        "md5" => {
            use md5::{Digest, Md5};
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let mut hasher = Md5::new();
            hasher.update(arg.as_str()?.as_bytes());
            let result = hasher.finalize();
            Some(serde_json::Value::String(hex::encode(result)))
        }
        "sha1" => {
            use sha1::{Digest, Sha1};
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let mut hasher = Sha1::new();
            hasher.update(arg.as_str()?.as_bytes());
            let result = hasher.finalize();
            Some(serde_json::Value::String(hex::encode(result)))
        }
        "sha256" => {
            use sha2::{Digest, Sha256};
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let mut hasher = Sha256::new();
            hasher.update(arg.as_str()?.as_bytes());
            let result = hasher.finalize();
            Some(serde_json::Value::String(hex::encode(result)))
        }

        // ============================================================
        // IP/Network Functions (Security Essential)
        // ============================================================
        // NAN-4902: these mirror the SQL generator's
        // `length(x) > 0 AND isIPAddressInRange(...)` forms, so an empty or
        // malformed address is never private, public or loopback. The old
        // prefix checks made `is_public_ip("")` TRUE after a post-processing
        // stage while the same predicate in ClickHouse was FALSE.
        "is_private_ip" => {
            let ip = ip_arg(args, row, budget)?;
            Some(serde_json::Value::Bool(ip.is_some_and(|ip| {
                PRIVATE_V4_RANGES.iter().any(|cidr| ip_in_cidr(ip, cidr) == Some(true))
            })))
        }
        "is_public_ip" => {
            let ip = ip_arg(args, row, budget)?;
            Some(serde_json::Value::Bool(ip.is_some_and(|ip| {
                !PRIVATE_V4_RANGES
                    .iter()
                    .chain(std::iter::once(&"127.0.0.0/8"))
                    .any(|cidr| ip_in_cidr(ip, cidr) == Some(true))
            })))
        }
        "is_loopback" => {
            let ip = ip_arg(args, row, budget)?;
            Some(serde_json::Value::Bool(
                ip.is_some_and(|ip| ip_in_cidr(ip, "127.0.0.0/8") == Some(true)),
            ))
        }
        "cidr_match" => {
            // Same argument resolution as the SQL generator (NAN-2020): with two
            // args the CIDR is the one containing '/', defaulting to (ip, cidr);
            // with more, the first arg is the IP and the rest are CIDRs (OR).
            let mut values = Vec::with_capacity(args.len());
            for a in args {
                let Some(v) = evaluate_eval_expression_with_budget(a, row, budget)
                    .and_then(|v| json_scalar_string(&v))
                else {
                    return None;
                };
                values.push(v);
            }
            if values.len() < 2 {
                return None;
            }
            let (ip, cidrs): (&String, Vec<&String>) = if values.len() == 2
                && values[0].contains('/')
                && !values[1].contains('/')
            {
                (&values[1], vec![&values[0]])
            } else {
                (&values[0], values[1..].iter().collect())
            };
            let Some(ip) = parse_ip(ip) else {
                return Some(serde_json::Value::Bool(false));
            };
            let mut hit = false;
            for cidr in cidrs {
                // An unparseable CIDR is a query error in ClickHouse; literal
                // CIDRs are rejected before filtering, a computed one yields null.
                hit |= ip_in_cidr(ip, cidr)?;
            }
            Some(serde_json::Value::Bool(hit))
        }
        "match" => {
            // ClickHouse match(): case-SENSITIVE RE2 (the `(?i)` prefix only
            // applies to `field=/re/` filters), dot matches newline.
            let [haystack, pattern] = args else { return None };
            let haystack = json_scalar_string(&evaluate_eval_expression_with_budget(haystack, row, budget)?)?;
            let pattern = json_scalar_string(&evaluate_eval_expression_with_budget(pattern, row, budget)?)?;
            let re = super::condition::compile_case_sensitive_regex(&pattern)?;
            Some(serde_json::Value::Bool(re.is_match(&haystack)))
        }
        "like" => {
            // NAN-3041: like() compiles to ClickHouse `iLike` (as the `where`
            // LIKE comparator): case-insensitive, `%`/`_` wildcards, `\` escape.
            let [haystack, pattern] = args else { return None };
            let haystack = json_scalar_string(&evaluate_eval_expression_with_budget(haystack, row, budget)?)?.to_ascii_lowercase();
            let pattern = json_scalar_string(&evaluate_eval_expression_with_budget(pattern, row, budget)?)?.to_ascii_lowercase();
            Some(serde_json::Value::Bool(super::condition::sql_like(&haystack, &pattern)))
        }
        "array_contains" => {
            // SQL: positionCaseInsensitive(toString(arr), needle) > 0 — an
            // ASCII-case-insensitive substring test over the rendered value.
            let [haystack, needle] = args else { return None };
            let haystack = evaluate_eval_expression_with_budget(haystack, row, budget)?;
            let needle = json_scalar_string(&evaluate_eval_expression_with_budget(needle, row, budget)?)?
                .to_ascii_lowercase();
            let contains = |v: &serde_json::Value| {
                json_scalar_string(v).is_some_and(|s| s.to_ascii_lowercase().contains(&needle))
            };
            Some(serde_json::Value::Bool(match &haystack {
                serde_json::Value::Array(items) => items.iter().any(contains),
                serde_json::Value::Null => false,
                other => contains(other),
            }))
        }
        "array_length" => {
            let val = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))
                .unwrap_or(serde_json::Value::Null);
            let n = match &val {
                serde_json::Value::Array(items) => items.len(),
                serde_json::Value::String(s) => s.len(),
                _ => 0,
            };
            Some(serde_json::json!(n))
        }
        "array_join" => {
            let val = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let sep = match args.get(1) {
                Some(a) => {
                    let s = evaluate_eval_expression_with_budget(a, row, budget)?;
                    json_scalar_string(&s)?
                }
                None => ",".to_string(),
            };
            eval_join_multivalue(val, &sep, budget, "eval array_join")
        }
        "mvindex" => {
            let raw = evaluate_eval_expression_with_budget(&args[0], row, budget)
                .unwrap_or(serde_json::Value::Null);
            if budget.is_exceeded() {
                return None;
            }
            let start_num = evaluate_eval_expression_with_budget(&args[1], row, budget)?
                .as_f64()?;
            if !start_num.is_finite() {
                return None;
            }
            let mut items: Vec<serde_json::Value> = match raw {
                serde_json::Value::Array(v) => v,
                serde_json::Value::Null => Vec::new(),
                serde_json::Value::String(s) if s.is_empty() => Vec::new(),
                other => vec![other],
            };
            let len = items.len() as isize;
            let start_raw = start_num.trunc() as isize;
            let start_idx = if start_raw < 0 {
                len.saturating_add(start_raw)
            } else {
                start_raw
            };
            if let Some(end_arg) = args.get(2) {
                let end_num = evaluate_eval_expression_with_budget(end_arg, row, budget)?
                    .as_f64()?;
                if !end_num.is_finite() {
                    return None;
                }
                let end_raw = end_num.trunc() as isize;
                let end_idx = if end_raw < 0 {
                    len.saturating_add(end_raw)
                } else {
                    end_raw
                };
                if len == 0 || start_idx >= len || end_idx < 0 || start_idx > end_idx {
                    return Some(serde_json::Value::Array(Vec::new()));
                }
                let lo = start_idx.max(0) as usize;
                let hi = end_idx.min(len - 1) as usize;
                // Charge budget BEFORE extracting/allocating the slice.
                let slice_bytes: usize = items[lo..=hi]
                    .iter()
                    .map(|v| retained_json_value_bytes(v).saturating_add(EVAL_ARRAY_ELEMENT_OVERHEAD))
                    .fold(0usize, usize::saturating_add);
                if !budget.charge(slice_bytes, "eval mvindex") {
                    return None;
                }
                let mut slice: Vec<serde_json::Value> = items.drain(lo..=hi).collect();
                if slice.len() == 1 {
                    Some(slice.pop().unwrap())
                } else {
                    Some(serde_json::Value::Array(slice))
                }
            } else if start_idx >= 0 && start_idx < len {
                let idx = start_idx as usize;
                let elem_bytes = retained_json_value_bytes(&items[idx]);
                if !budget.charge(elem_bytes, "eval mvindex") {
                    return None;
                }
                Some(items.swap_remove(idx))
            } else {
                Some(serde_json::Value::String(String::new()))
            }
        }
        "mvcount" => {
            let val = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))
                .unwrap_or(serde_json::Value::Null);
            let n = match &val {
                serde_json::Value::Array(items) => items.len(),
                serde_json::Value::Null => 0,
                serde_json::Value::String(s) if s.is_empty() => 0,
                _ => 1,
            };
            Some(serde_json::json!(n))
        }
        "mvjoin" => {
            let val = evaluate_eval_expression_with_budget(&args[0], row, budget)?;
            let sep_val = evaluate_eval_expression_with_budget(&args[1], row, budget)?;
            let sep = json_scalar_string(&sep_val)?;
            eval_join_multivalue(val, &sep, budget, "eval mvjoin")
        }

        // ============================================================
        // Domain/URL Extraction Functions (Security Essential)
        // ============================================================
        "extract_domain" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let url = arg.as_str()?;
            // Remove protocol
            let without_protocol = url
                .trim_start_matches("http://")
                .trim_start_matches("https://")
                .trim_start_matches("ftp://");
            // Get domain (before first /)
            let domain = without_protocol
                .split('/')
                .next()
                .unwrap_or(without_protocol);
            // Remove port if present
            let domain = domain.split(':').next().unwrap_or(domain);
            Some(serde_json::Value::String(domain.to_string()))
        }
        "extract_tld" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let url = arg.as_str()?;
            let without_protocol = url
                .trim_start_matches("http://")
                .trim_start_matches("https://");
            let domain = without_protocol
                .split('/')
                .next()
                .unwrap_or(without_protocol);
            let domain = domain.split(':').next().unwrap_or(domain);
            let tld = domain.rsplit('.').next().unwrap_or("");
            Some(serde_json::Value::String(tld.to_string()))
        }
        "extract_path" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let url = arg.as_str()?;
            let without_protocol = url
                .trim_start_matches("http://")
                .trim_start_matches("https://");
            let path = without_protocol
                .find('/')
                .map(|i| &without_protocol[i..])
                .unwrap_or("/");
            Some(serde_json::Value::String(path.to_string()))
        }
        "registered_domain" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let raw = arg.as_str()?;
            let reg = extract_registered_domain_slice(raw);
            if !budget.charge(reg.len(), "eval registered_domain") {
                return None;
            }
            Some(serde_json::Value::String(reg.to_string()))
        }
        "extract_subdomain" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let raw = arg.as_str()?;
            let sub = extract_first_subdomain_slice(raw);
            if !budget.charge(sub.len(), "eval extract_subdomain") {
                return None;
            }
            Some(serde_json::Value::String(sub.to_string()))
        }
        "domain_depth" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let raw = arg.as_str()?;
            Some(serde_json::json!(compute_domain_depth(raw)))
        }

        // ============================================================
        // Security-Specific Functions
        // ============================================================
        "entropy" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let s = arg.as_str()?;
            let h = compute_shannon_entropy(s);
            serde_json::Number::from_f64(h).map(serde_json::Value::Number)
        }
        "defang" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let s_str = arg.as_str()?;
            let dots = s_str.bytes().filter(|&b| b == b'.').count();
            let schemes = s_str.matches("://").count();
            let out_len = s_str
                .len()
                .saturating_add(dots.saturating_mul(2))
                .saturating_add(schemes.saturating_mul(2));
            if !budget.charge(out_len, "eval defang") {
                return None;
            }
            let defanged = s_str
                .replace("http", "hxxp")
                .replace(".", "[.]")
                .replace("://", "[://]");
            Some(serde_json::Value::String(defanged))
        }
        "refang" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let refanged = arg
                .as_str()?
                .replace("hxxp", "http")
                .replace("[.]", ".")
                .replace("[://]", "://");
            Some(serde_json::Value::String(refanged))
        }

        // ============================================================
        // Conditional Functions
        // ============================================================
        "null" => Some(serde_json::Value::Null),
        "coalesce" => {
            for arg in args {
                if let Some(val) = evaluate_eval_expression_with_budget(arg, row, budget) {
                    if !val.is_null() {
                        return Some(val);
                    }
                }
                if budget.is_exceeded() {
                    return None;
                }
            }
            None
        }
        "if" => {
            if args.len() >= 3 {
                // ClickHouse `if(NULL, a, b)` takes the else branch.
                let cond = evaluate_eval_expression_with_budget(&args[0], row, budget)
                    .unwrap_or(serde_json::Value::Null);
                if budget.is_exceeded() {
                    return None;
                }
                let is_true = match cond {
                    serde_json::Value::Bool(b) => b,
                    serde_json::Value::Number(n) => n.as_f64().map(|v| v != 0.0).unwrap_or(false),
                    serde_json::Value::String(s) => !s.is_empty(),
                    _ => false,
                };
                if is_true {
                    evaluate_eval_expression_with_budget(&args[1], row, budget)
                } else {
                    evaluate_eval_expression_with_budget(&args[2], row, budget)
                }
            } else {
                None
            }
        }
        "case" => {
            // Flat iterative pair loop (`case(c1, v1, c2, v2, ..., [default])`) matching
            // `nano-spool/src/query/npl.rs:2587-2600` — O(1) stack depth even for 45k pairs.
            let mut i = 0;
            while i + 1 < args.len() {
                let cond = evaluate_eval_expression_with_budget(&args[i], row, budget)
                    .unwrap_or(serde_json::Value::Null);
                if budget.is_exceeded() {
                    return None;
                }
                let is_true = match cond {
                    serde_json::Value::Bool(b) => b,
                    serde_json::Value::Number(n) => n.as_f64().is_some_and(|v| v != 0.0),
                    serde_json::Value::String(s) => !s.is_empty(),
                    _ => false,
                };
                if is_true {
                    return evaluate_eval_expression_with_budget(&args[i + 1], row, budget);
                }
                i += 2;
            }
            if i < args.len() {
                evaluate_eval_expression_with_budget(&args[i], row, budget)
            } else {
                None
            }
        }
        // NAN-4933: type tests with the SQL generator's semantics. NULL /
        // absent is false. isnum / isint read the value's text
        // (`toFloat64OrNull(toString(x))`), so "5" counts; isstr / isbool are
        // type tests ("5" is a string, 5 is not).
        "isnum" => {
            let v = evaluate_eval_expression_with_budget(args.first()?, row, budget);
            Some(serde_json::Value::Bool(v.as_ref().is_some_and(|v| match v {
                serde_json::Value::Number(_) => true,
                serde_json::Value::String(s) => s.trim().parse::<f64>().is_ok(),
                _ => false,
            })))
        }
        "isint" => {
            let v = evaluate_eval_expression_with_budget(args.first()?, row, budget);
            Some(serde_json::Value::Bool(v.as_ref().is_some_and(|v| match v {
                serde_json::Value::Number(n) => n.is_i64() || n.is_u64() || n.as_f64().is_some_and(|f| f.fract() == 0.0),
                serde_json::Value::String(s) => s.trim().parse::<i64>().is_ok(),
                _ => false,
            })))
        }
        "isstr" => {
            let v = evaluate_eval_expression_with_budget(args.first()?, row, budget);
            Some(serde_json::Value::Bool(matches!(v, Some(serde_json::Value::String(_)))))
        }
        "isbool" => {
            // A JSON boolean, or a schema boolean stored as UInt8 (UDM).
            let v = evaluate_eval_expression_with_budget(args.first()?, row, budget);
            let schema_bool = match args.first() {
                Some(EvalExpression::Field(name)) => {
                    use crate::schema::SchemaProfile;
                    crate::schema::UdmProfile::new().field_type(name)
                        == Some(crate::schema::FieldType::Boolean)
                }
                _ => false,
            };
            Some(serde_json::Value::Bool(match v {
                Some(serde_json::Value::Bool(_)) => true,
                Some(serde_json::Value::Number(_)) => schema_bool,
                _ => false,
            }))
        }
        "searchmatch" => {
            let call = EvalExpression::FunctionCall { name: "searchmatch".into(), args: args.to_vec() };
            // Base-search semantics: `f=adm*` is a wildcard (LIKE), as in SQL.
            let search = crate::query::search_wildcards_to_like(
                crate::query::searchmatch_search_expr(&call)?,
            );
            Some(serde_json::Value::Bool(super::condition::evaluate_condition_on_json(
                &search,
                &serde_json::Value::Object(row.clone()),
            )))
        }
        // NAN-3041: `in(x, a, b)` / `x IN (a, b)`: numbers compare as numbers,
        // anything else as case-insensitive text (as `| where x IN (…)`).
        // NULL subject is NULL, as in ClickHouse.
        "in" => {
            let subject = evaluate_eval_expression_with_budget(args.first()?, row, budget)
                .filter(|v| !v.is_null())?;
            // An array subject is a member when any element is (as in SQL).
            if let serde_json::Value::Array(items) = &subject {
                let mut members = Vec::with_capacity(args.len().saturating_sub(1));
                for m in &args[1..] {
                    if let Some(v) = evaluate_eval_expression_with_budget(m, row, budget) {
                        members.push(v);
                    }
                    if budget.is_exceeded() {
                        return None;
                    }
                }
                let hit = items.iter().any(|item| {
                    members.iter().any(|m| match (item.as_f64(), m.as_f64()) {
                        (Some(l), Some(r)) => l == r,
                        _ => matches!((json_scalar_string(item), json_scalar_string(m)),
                            (Some(l), Some(r)) if l.to_ascii_lowercase() == r.to_ascii_lowercase()),
                    })
                });
                return Some(serde_json::Value::Bool(hit));
            }
            for member in &args[1..] {
                let Some(member) = evaluate_eval_expression_with_budget(member, row, budget) else {
                    if budget.is_exceeded() {
                        return None;
                    }
                    continue;
                };
                let hit = match (subject.as_f64(), member.as_f64()) {
                    (Some(l), Some(r)) => l == r,
                    _ => match (json_scalar_string(&subject), json_scalar_string(&member)) {
                        (Some(l), Some(r)) => l.to_ascii_lowercase() == r.to_ascii_lowercase(),
                        _ => false,
                    },
                };
                if hit {
                    return Some(serde_json::Value::Bool(true));
                }
            }
            Some(serde_json::Value::Bool(false))
        }
        "not" => {
            // Unary `NOT expr` (parser lowers it to `not(expr)`). Mirrors
            // ClickHouse: NOT NULL is NULL (None), NOT of a number is
            // `n == 0`, and a non-boolean, non-numeric operand (a string,
            // where ClickHouse raises) yields no value.
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget));
            sql_not(sql_truth(arg.as_ref())).map(serde_json::Value::Bool)
        }
        "isnull" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget));
            Some(serde_json::Value::Bool(
                arg.is_none() || arg.as_ref().map(|v| v.is_null()).unwrap_or(true),
            ))
        }
        "isnotnull" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget));
            Some(serde_json::Value::Bool(
                arg.is_some() && !arg.as_ref().map(|v| v.is_null()).unwrap_or(true),
            ))
        }

        // ============================================================
        // Math Functions
        // ============================================================
        "min" | "max" => {
            let mut best = evaluate_eval_expression_with_budget(args.first()?, row, budget)?;
            for arg in &args[1..] {
                let candidate = evaluate_eval_expression_with_budget(arg, row, budget)?;
                let ordering = match (best.as_f64(), candidate.as_f64()) {
                    (Some(left), Some(right)) => left.partial_cmp(&right),
                    _ => match (best.as_str(), candidate.as_str()) {
                        (Some(left), Some(right)) => Some(left.cmp(right)),
                        _ => None,
                    },
                }?;
                let take_candidate = if spec.canonical == "min" {
                    ordering.is_gt()
                } else {
                    ordering.is_lt()
                };
                if take_candidate {
                    best = candidate;
                }
            }
            Some(best)
        }
        "abs" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let n = arg.as_f64()?;
            Some(serde_json::json!(n.abs()))
        }
        "ceil" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let n = arg.as_f64()?;
            Some(serde_json::json!(n.ceil()))
        }
        "floor" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let n = arg.as_f64()?;
            Some(serde_json::json!(n.floor()))
        }
        "round" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let n = arg.as_f64()?;
            if args.len() >= 2 {
                let decimals = args
                    .get(1)
                    .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
                let d = decimals.as_f64()? as i32;
                let factor = 10_f64.powi(d);
                Some(serde_json::json!((n * factor).round() / factor))
            } else {
                Some(serde_json::json!(n.round()))
            }
        }
        "sqrt" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let n = arg.as_f64()?;
            Some(serde_json::json!(n.sqrt()))
        }
        "pow" => {
            let base = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let exp = args
                .get(1)
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            Some(serde_json::json!(base.as_f64()?.powf(exp.as_f64()?)))
        }
        "log" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let n = arg.as_f64()?;
            Some(serde_json::json!(n.ln()))
        }
        "log10" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let n = arg.as_f64()?;
            Some(serde_json::json!(n.log10()))
        }

        // ============================================================
        // Type Conversion Functions
        // ============================================================
        "tonumber" => {
            // SQL: toFloat64OrZero(toString(x)) — missing, null, unparseable, NaN, and +/-Inf become 0.0.
            let arg = evaluate_eval_expression_with_budget(&args[0], row, budget);
            if budget.is_exceeded() {
                return None;
            }
            let parsed = match arg.as_ref() {
                Some(serde_json::Value::Number(n)) => n.as_f64().filter(|f| f.is_finite()),
                Some(serde_json::Value::String(s)) => {
                    s.trim().parse::<f64>().ok().filter(|f| f.is_finite())
                }
                Some(serde_json::Value::Bool(b)) => Some(f64::from(u8::from(*b))),
                _ => None,
            };
            Some(serde_json::json!(parsed.unwrap_or(0.0)))
        }
        "toint" => {
            // SQL: toInt64OrZero(x) — missing, null, unparseable, NaN/Inf, or i64 overflow become 0.
            let arg = evaluate_eval_expression_with_budget(&args[0], row, budget);
            if budget.is_exceeded() {
                return None;
            }
            let parsed = match arg.as_ref() {
                Some(serde_json::Value::Number(n)) => n.as_i64().or_else(|| {
                    n.as_f64().filter(|f| f.is_finite()).and_then(|f| {
                        let t = f.trunc();
                        (t >= i64::MIN as f64 && t < 9_223_372_036_854_775_808.0)
                            .then_some(t as i64)
                    })
                }),
                Some(serde_json::Value::String(s)) => s.trim().parse::<i64>().ok(),
                Some(serde_json::Value::Bool(b)) => Some(i64::from(*b)),
                _ => None,
            };
            Some(serde_json::json!(parsed.unwrap_or(0)))
        }
        "toint32orzero" => {
            // SQL: toInt32OrZero(x) — i32 range only; out-of-range, missing, null, NaN/Inf, or unparseable -> 0.
            let arg = evaluate_eval_expression_with_budget(&args[0], row, budget);
            if budget.is_exceeded() {
                return None;
            }
            let parsed: Option<i32> = match arg.as_ref() {
                Some(serde_json::Value::Number(n)) => n
                    .as_i64()
                    .and_then(|i| i32::try_from(i).ok())
                    .or_else(|| {
                        n.as_f64().filter(|f| f.is_finite()).and_then(|f| {
                            let t = f.trunc();
                            (t >= i32::MIN as f64 && t <= i32::MAX as f64).then_some(t as i32)
                        })
                    }),
                Some(serde_json::Value::String(s)) => s.trim().parse::<i32>().ok(),
                Some(serde_json::Value::Bool(b)) => Some(i32::from(*b)),
                _ => None,
            };
            Some(serde_json::json!(parsed.unwrap_or(0)))
        }
        "now" => Some(serde_json::Value::String(chrono::Utc::now().to_rfc3339())),
        "dayofweek" => {
            // SQL: toDayOfWeek(ts) — ISO numbering, Monday = 1 … Sunday = 7.
            use chrono::Datelike;
            let arg = evaluate_eval_expression_with_budget(&args[0], row, budget)?;
            let dt = crate::search::evaluator::helpers::parse_datetime_flexible(arg.as_str()?)?;
            Some(serde_json::json!(dt.weekday().number_from_monday()))
        }
        "strftime" => {
            // SQL & nano/spool parity: strftime(timestamp, format).
            let ts_val = evaluate_eval_expression_with_budget(&args[0], row, budget)?;
            let fmt_val = evaluate_eval_expression_with_budget(&args[1], row, budget)?;
            let dt = parse_eval_timestamp_utc(&ts_val)?;
            let fmt = fmt_val.as_str()?;
            let formatted = format_strftime_bounded(dt, fmt, budget)?;
            Some(serde_json::Value::String(formatted))
        }
        "tostring" => {
            let arg = args
                .first()
                .and_then(|a| evaluate_eval_expression_with_budget(a, row, budget))?;
            let rendered = match arg {
                serde_json::Value::String(s) => s,
                serde_json::Value::Number(n) => n.to_string(),
                serde_json::Value::Bool(b) => b.to_string(),
                other => {
                    let s = other.to_string();
                    if !budget.charge(s.len(), "eval tostring") {
                        return None;
                    }
                    s
                }
            };
            Some(serde_json::Value::String(rendered))
        }

        _ => None,
    }
}

#[cfg(test)]
mod nan2331_scalar_min_max_tests {
    use super::*;

    #[test]
    fn evaluates_case_insensitive_scalar_min_max() {
        let row = serde_json::Map::new();
        let expression = EvalExpression::FunctionCall {
            name: "MAX".to_string(),
            args: vec![
                EvalExpression::Literal(Value::Number(1.0)),
                EvalExpression::Literal(Value::Number(3.0)),
                EvalExpression::Literal(Value::Number(2.0)),
            ],
        };

        assert_eq!(
            evaluate_eval_expression(&expression, &row),
            Some(serde_json::json!(3.0))
        );
    }

    #[test]
    fn case_evaluates_45k_pairs_iteratively_without_stack_overflow() {
        std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(|| {
                let row = serde_json::Map::new();
                // 45,000 false pairs + trailing default fallback (odd arg count)
                let mut args = Vec::with_capacity(90_001);
                for _ in 0..45_000 {
                    args.push(EvalExpression::Literal(Value::Number(0.0)));
                    args.push(EvalExpression::Literal(Value::Number(1.0)));
                }
                args.push(EvalExpression::Literal(Value::String("fallback".to_string())));
                let expr = EvalExpression::FunctionCall {
                    name: "case".to_string(),
                    args,
                };
                assert_eq!(
                    evaluate_eval_expression(&expr, &row),
                    Some(serde_json::json!("fallback"))
                );

                // Even length with no match returns None (null)
                let even_miss = EvalExpression::FunctionCall {
                    name: "case".to_string(),
                    args: vec![
                        EvalExpression::Literal(Value::Bool(false)),
                        EvalExpression::Literal(Value::String("a".to_string())),
                        EvalExpression::Literal(Value::Number(0.0)),
                        EvalExpression::Literal(Value::String("b".to_string())),
                    ],
                };
                assert_eq!(evaluate_eval_expression(&even_miss, &row), None);

                // First truthy branch wins and short-circuits
                let short_circuit = EvalExpression::FunctionCall {
                    name: "case".to_string(),
                    args: vec![
                        EvalExpression::Literal(Value::Bool(false)),
                        EvalExpression::Literal(Value::String("first".to_string())),
                        EvalExpression::Literal(Value::Bool(true)),
                        EvalExpression::Literal(Value::String("second".to_string())),
                        EvalExpression::Literal(Value::Bool(true)),
                        EvalExpression::Literal(Value::String("third".to_string())),
                    ],
                };
                assert_eq!(
                    evaluate_eval_expression(&short_circuit, &row),
                    Some(serde_json::json!("second"))
                );
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn eval_string_budget_rejects_exponential_plus_and_empty_pattern_replace() {
        use crate::query::{Command, EvalAssignment};
        use crate::search::processing::post_processing::apply_post_prevalence_commands;
        use crate::search::SearchError;

        // 1. Chained exponential `a0 = 16B, a1 = a0 + a0, ..., a22 = a21 + a21` -> rejected at >1 MiB
        let mut assignments = vec![EvalAssignment {
            field: "a0".to_string(),
            expression: EvalExpression::Literal(Value::String("0123456789abcdef".to_string())),
        }];
        for i in 1..=22 {
            let prev = format!("a{}", i - 1);
            assignments.push(EvalAssignment {
                field: format!("a{i}"),
                expression: EvalExpression::BinaryOp {
                    left: Box::new(EvalExpression::Field(prev.clone())),
                    op: BinaryOperator::Add,
                    right: Box::new(EvalExpression::Field(prev)),
                },
            });
        }
        let err = apply_post_prevalence_commands(
            vec![serde_json::json!({})],
            &[Command::Eval { assignments }],
        )
        .err()
        .expect("exponential a+a chain must be rejected by EvalStringBudget");
        assert!(
            matches!(err, SearchError::ResourceLimit(_)),
            "expected ResourceLimit, got {err:?}"
        );

        // 2. `replace(s_4kb, "", payload_1kb)` blowup -> rejected BEFORE allocating 4 MiB
        let msg = "A".repeat(4 * 1024);
        let payload = "B".repeat(1024);
        let replace_cmd = Command::Eval {
            assignments: vec![EvalAssignment {
                field: "out".to_string(),
                expression: EvalExpression::FunctionCall {
                    name: "replace".to_string(),
                    args: vec![
                        EvalExpression::Field("message".to_string()),
                        EvalExpression::Literal(Value::String(String::new())),
                        EvalExpression::Literal(Value::String(payload)),
                    ],
                },
            }],
        };
        let err = apply_post_prevalence_commands(
            vec![serde_json::json!({ "message": msg })],
            &[replace_cmd],
        )
        .err()
        .expect("replace('', payload) blowup must be rejected");
        assert!(matches!(err, SearchError::ResourceLimit(_)), "{err:?}");

        // 3. `split(s_20kb, "")` array overhead exceeds 1 MiB value limit -> rejected
        let split_cmd = Command::Eval {
            assignments: vec![EvalAssignment {
                field: "parts".to_string(),
                expression: EvalExpression::FunctionCall {
                    name: "split".to_string(),
                    args: vec![
                        EvalExpression::Field("raw".to_string()),
                        EvalExpression::Literal(Value::String(String::new())),
                    ],
                },
            }],
        };
        let err = apply_post_prevalence_commands(
            vec![serde_json::json!({ "raw": "x".repeat(25 * 1024) })],
            &[split_cmd],
        )
        .err()
        .expect("split on empty delimiter over 25 KiB must exceed 1 MiB array cap");
        assert!(matches!(err, SearchError::ResourceLimit(_)), "{err:?}");

        // 4. Amplifying encoders (`base64_encode`, `hex_encode`, `url_encode`, `defang`, `concat`)
        //    enforce single-value, per-row, and stage budgets.
        let mut row = serde_json::Map::new();
        // `". "` repeated 350k times = 700 KiB:
        // - hex_encode: 1.4 MiB (> 1 MiB)
        // - url_encode: space -> %20 (+2 B/pair) = 1.4 MiB (> 1 MiB)
        // - defang: '.' -> '[.]' (+2 B/pair) = 1.4 MiB (> 1 MiB)
        // - base64_encode: ~933 KiB (> 700 KiB tight limit, or 2nd call > 1 MiB row limit)
        row.insert("s".to_string(), serde_json::json!(". ".repeat(350 * 1024)));
        for func in ["base64_encode", "hex_encode", "url_encode", "defang"] {
            let mut b = EvalStringBudget::new(1024 * 1024, 4 * 1024 * 1024, 128 * 1024 * 1024);
            let expr = EvalExpression::FunctionCall {
                name: func.to_string(),
                args: vec![EvalExpression::Field("s".to_string())],
            };
            if func == "base64_encode" {
                let mut tight = EvalStringBudget::new(700 * 1024, 4 * 1024 * 1024, 128 * 1024 * 1024);
                assert_eq!(evaluate_eval_expression_with_budget(&expr, &row, &mut tight), None);
                assert!(tight.is_exceeded(), "{func} must trip budget");
            } else {
                assert_eq!(evaluate_eval_expression_with_budget(&expr, &row, &mut b), None);
                assert!(b.is_exceeded(), "{func} must trip 1 MiB budget");
            }
        }

        // 5. Per-row 4 MiB budget trips across 5 x 900 KiB assignments on the same row.
        let big_450k = "Z".repeat(450 * 1024);
        let mut row_budget_assignments = Vec::new();
        for i in 0..5 {
            row_budget_assignments.push(EvalAssignment {
                field: format!("c{i}"),
                expression: EvalExpression::FunctionCall {
                    name: "concat".to_string(),
                    args: vec![
                        EvalExpression::Literal(Value::String(big_450k.clone())),
                        EvalExpression::Literal(Value::String(big_450k.clone())),
                    ],
                },
            });
        }
        let err = apply_post_prevalence_commands(
            vec![serde_json::json!({})],
            &[Command::Eval {
                assignments: row_budget_assignments,
            }],
        )
        .err()
        .expect("5 x 900 KiB on one row must trip 4 MiB per-row budget");
        assert!(matches!(err, SearchError::ResourceLimit(_)), "{err:?}");
    }

    #[test]
    fn fable_p2_eval_budget_allows_500k_non_amplifying_replace_and_temporary_intermediates() {
        use crate::query::{Command, EvalAssignment};
        use crate::search::processing::post_processing::apply_post_prevalence_commands;
        use crate::search::SearchError;

        // 1. 500k rows with 100-byte strings + 3 chained `replace()` calls:
        //    Raw transient charges = 500,000 * 3 * 100 B = 150 MiB (> 128 MiB stage cap),
        //    while net retained output `c` is only ~50 MiB (< 128 MiB) — MUST SUCCEED!
        //    Plus a second in-place overwrite `eval c = replace(c, "b", "d")` (+0 B net)
        //    and a temporary-only `eval n = len(replace(c, "d", "e"))` (+0 B net)!
        let base_payload = format!("prefix_aaa_ccc_eee_{}", "x".repeat(81)); // 100 bytes
        let rows: Vec<serde_json::Value> = (0..500_000)
            .map(|_| serde_json::json!({ "msg": base_payload }))
            .collect();
        let nested_replace = EvalExpression::FunctionCall {
            name: "replace".to_string(),
            args: vec![
                EvalExpression::FunctionCall {
                    name: "replace".to_string(),
                    args: vec![
                        EvalExpression::FunctionCall {
                            name: "replace".to_string(),
                            args: vec![
                                EvalExpression::Field("msg".to_string()),
                                EvalExpression::Literal(Value::String("aaa".to_string())),
                                EvalExpression::Literal(Value::String("bbb".to_string())),
                            ],
                        },
                        EvalExpression::Literal(Value::String("ccc".to_string())),
                        EvalExpression::Literal(Value::String("ddd".to_string())),
                    ],
                },
                EvalExpression::Literal(Value::String("eee".to_string())),
                EvalExpression::Literal(Value::String("fff".to_string())),
            ],
        };
        let inplace_replace = EvalExpression::FunctionCall {
            name: "replace".to_string(),
            args: vec![
                EvalExpression::Field("c".to_string()),
                EvalExpression::Literal(Value::String("bbb".to_string())),
                EvalExpression::Literal(Value::String("ggg".to_string())),
            ],
        };
        let temp_len = EvalExpression::FunctionCall {
            name: "len".to_string(),
            args: vec![EvalExpression::FunctionCall {
                name: "replace".to_string(),
                args: vec![
                    EvalExpression::Field("c".to_string()),
                    EvalExpression::Literal(Value::String("ggg".to_string())),
                    EvalExpression::Literal(Value::String("hhh".to_string())),
                ],
            }],
        };
        let out = apply_post_prevalence_commands(
            rows,
            &[
                Command::Eval {
                    assignments: vec![
                        EvalAssignment {
                            field: "c".to_string(),
                            expression: nested_replace,
                        },
                        EvalAssignment {
                            field: "c".to_string(),
                            expression: inplace_replace,
                        },
                        EvalAssignment {
                            field: "n".to_string(),
                            expression: temp_len,
                        },
                    ],
                },
            ],
        )
        .expect("500k-row non-amplifying eval replace must succeed without hitting 128 MiB stage cap");
        assert_eq!(out.results.len(), 500_000);
        assert!(out.results[0]["c"]
            .as_str()
            .unwrap()
            .starts_with("prefix_ggg_ddd_fff_"));
        assert_eq!(out.results[0]["n"], serde_json::json!(100));

        // 2. Exponential in-place blowup `a = a + a` repeated 22 times on one row MUST STILL FAIL!
        let mut inplace_bomb = vec![EvalAssignment {
            field: "a".to_string(),
            expression: EvalExpression::Literal(Value::String("0123456789abcdef".to_string())),
        }];
        for _ in 0..22 {
            inplace_bomb.push(EvalAssignment {
                field: "a".to_string(),
                expression: EvalExpression::BinaryOp {
                    left: Box::new(EvalExpression::Field("a".to_string())),
                    op: BinaryOperator::Add,
                    right: Box::new(EvalExpression::Field("a".to_string())),
                },
            });
        }
        let err = apply_post_prevalence_commands(
            vec![serde_json::json!({})],
            &[Command::Eval {
                assignments: inplace_bomb,
            }],
        )
        .err()
        .expect("in-place exponential a = a + a bomb must still be rejected");
        assert!(matches!(err, SearchError::ResourceLimit(_)), "{err:?}");
    }

    #[test]
    fn domain_entropy_and_multivalue_eval_functions_match_clickhouse_semantics() {
        let eval_one = |name: &str, args: Vec<EvalExpression>, row: serde_json::Value| {
            let expr = EvalExpression::FunctionCall {
                name: name.to_string(),
                args,
            };
            evaluate_eval_expression(&expr, row.as_object().unwrap())
        };

        // 1. registered_domain / extract_root_domain / extractrootdomain (PSL-aware + case-preserving)
        for (input, expected) in [
            ("www.mail.google.com", "google.com"),
            ("Google.COM", "Google.COM"),
            ("https://Sub.Evil.Co.UK:8443/a/b?q=1", "Evil.Co.UK"),
            ("abcd1234.exfil-rc1-demo.example.", "exfil-rc1-demo.example"),
            ("foo.corp.local", "corp.local"),
            ("192.168.1.100", ""),
            ("[2001:db8::1]:443", ""),
            ("2001:db8::1", ""),
            ("127.0.0.1://evil.com", ""),
            ("foo..com", ""),
            ("..com", ""),
            ("example.com..", ""),
            ("foo bar.com", ""),
            ("localhost", ""),
            ("co.uk", ""),
            ("com", ""),
            ("", ""),
        ] {
            let got = eval_one(
                "registered_domain",
                vec![EvalExpression::Literal(Value::String(input.to_string()))],
                serde_json::json!({}),
            );
            assert_eq!(got, Some(serde_json::json!(expected)), "registered_domain({input})");
        }

        // 2. extract_subdomain / first_subdomain & domain_depth
        assert_eq!(
            eval_one(
                "extract_subdomain",
                vec![EvalExpression::Literal(Value::String("https://news.yandex.com.tr/".to_string()))],
                serde_json::json!({}),
            ),
            Some(serde_json::json!("yandex"))
        );
        assert_eq!(
            eval_one(
                "domain_depth",
                vec![EvalExpression::Literal(Value::String("www.mail.google.com".to_string()))],
                serde_json::json!({}),
            ),
            Some(serde_json::json!(3))
        );
        assert_eq!(
            eval_one(
                "domain_depth",
                vec![EvalExpression::Literal(Value::String("2001:db8::1".to_string()))],
                serde_json::json!({}),
            ),
            Some(serde_json::json!(0))
        );
        assert_eq!(
            eval_one(
                "domain_depth",
                vec![EvalExpression::Literal(Value::String("".to_string()))],
                serde_json::json!({}),
            ),
            Some(serde_json::json!(0))
        );

        // 6. EvalStringBudget enforcement on mvindex 2-arg, mvindex 3-arg, mvjoin, registered_domain
        let mut tight = EvalStringBudget::new(64, 64, 64);
        let big_row = serde_json::json!({
            "arr": ["x".repeat(80), "y".repeat(80)],
            "host": format!("{}.example.com", "a".repeat(80)),
        });
        let big_map = big_row.as_object().unwrap();
        assert!(
            evaluate_eval_expression_with_budget(
                &EvalExpression::FunctionCall {
                    name: "mvindex".to_string(),
                    args: vec![
                        EvalExpression::Field("arr".to_string()),
                        EvalExpression::Literal(Value::Number(0.0)),
                    ],
                },
                big_map,
                &mut tight,
            )
            .is_none()
                && tight.is_exceeded(),
            "mvindex 2-arg must charge EvalStringBudget"
        );
        let mut tight_join = EvalStringBudget::new(64, 64, 64);
        assert!(
            evaluate_eval_expression_with_budget(
                &EvalExpression::FunctionCall {
                    name: "mvjoin".to_string(),
                    args: vec![
                        EvalExpression::Field("arr".to_string()),
                        EvalExpression::Literal(Value::String(",".to_string())),
                    ],
                },
                big_map,
                &mut tight_join,
            )
            .is_none()
                && tight_join.is_exceeded(),
            "mvjoin must charge EvalStringBudget before allocating"
        );
        let mut tight_dom = EvalStringBudget::new(8, 8, 8);
        assert!(
            evaluate_eval_expression_with_budget(
                &EvalExpression::FunctionCall {
                    name: "registered_domain".to_string(),
                    args: vec![EvalExpression::Field("host".to_string())],
                },
                big_map,
                &mut tight_dom,
            )
            .is_none()
                && tight_dom.is_exceeded(),
            "registered_domain must charge EvalStringBudget"
        );
        let mut tight_mv3 = EvalStringBudget::new(64, 64, 64);
        assert!(
            evaluate_eval_expression_with_budget(
                &EvalExpression::FunctionCall {
                    name: "mvindex".to_string(),
                    args: vec![
                        EvalExpression::Field("arr".to_string()),
                        EvalExpression::Literal(Value::Number(0.0)),
                        EvalExpression::Literal(Value::Number(1.0)),
                    ],
                },
                big_map,
                &mut tight_mv3,
            )
            .is_none()
                && tight_mv3.is_exceeded(),
            "mvindex 3-arg must charge EvalStringBudget before slicing"
        );
        let mut tight_scalar_join = EvalStringBudget::new(16, 16, 16);
        assert!(
            evaluate_eval_expression_with_budget(
                &EvalExpression::FunctionCall {
                    name: "mvjoin".to_string(),
                    args: vec![
                        EvalExpression::Field("host".to_string()),
                        EvalExpression::Literal(Value::String(",".to_string())),
                    ],
                },
                big_map,
                &mut tight_scalar_join,
            )
            .is_none()
                && tight_scalar_join.is_exceeded(),
            "mvjoin scalar path must charge EvalStringBudget"
        );
        let mut tight_sub = EvalStringBudget::new(4, 4, 4);
        assert!(
            evaluate_eval_expression_with_budget(
                &EvalExpression::FunctionCall {
                    name: "extract_subdomain".to_string(),
                    args: vec![EvalExpression::Field("host".to_string())],
                },
                big_map,
                &mut tight_sub,
            )
            .is_none()
                && tight_sub.is_exceeded(),
            "extract_subdomain must charge EvalStringBudget before allocating"
        );

        // 3. Shannon entropy
        assert_eq!(
            eval_one(
                "entropy",
                vec![EvalExpression::Literal(Value::String(String::new()))],
                serde_json::json!({}),
            ),
            Some(serde_json::json!(0.0))
        );
        assert_eq!(
            eval_one(
                "entropy",
                vec![EvalExpression::Literal(Value::String("aaaa".to_string()))],
                serde_json::json!({}),
            ),
            Some(serde_json::json!(0.0))
        );
        let h4 = eval_one(
            "entropy",
            vec![EvalExpression::Literal(Value::String("abcd".to_string()))],
            serde_json::json!({}),
        )
        .and_then(|v| v.as_f64())
        .unwrap();
        assert!((h4 - 2.0).abs() < 1e-12, "entropy(abcd) = {h4}");

        // 4. mvindex (nested split, 0-based, negative index, 3-arg slice, OOB -> "")
        let split_host = EvalExpression::FunctionCall {
            name: "split".to_string(),
            args: vec![
                EvalExpression::Field("q".to_string()),
                EvalExpression::Literal(Value::String(".".to_string())),
            ],
        };
        let row = serde_json::json!({ "q": "lbl0.exfil.example", "tags": ["a", "b", "c"] });
        assert_eq!(
            eval_one("mvindex", vec![split_host.clone(), EvalExpression::Literal(Value::Number(0.0))], row.clone()),
            Some(serde_json::json!("lbl0"))
        );
        assert_eq!(
            eval_one("mvindex", vec![split_host.clone(), EvalExpression::Literal(Value::Number(-1.0))], row.clone()),
            Some(serde_json::json!("example"))
        );
        assert_eq!(
            eval_one("mvindex", vec![split_host.clone(), EvalExpression::Literal(Value::Number(9.0))], row.clone()),
            Some(serde_json::json!(""))
        );
        assert_eq!(
            eval_one(
                "mvindex",
                vec![
                    EvalExpression::Field("tags".to_string()),
                    EvalExpression::Literal(Value::Number(0.0)),
                    EvalExpression::Literal(Value::Number(1.0)),
                ],
                row.clone(),
            ),
            Some(serde_json::json!(["a", "b"]))
        );

        // 5. mvcount, array_length, mvjoin, array_join
        assert_eq!(
            eval_one("mvcount", vec![EvalExpression::Field("tags".to_string())], row.clone()),
            Some(serde_json::json!(3))
        );
        assert_eq!(
            eval_one("array_length", vec![EvalExpression::Field("tags".to_string())], row.clone()),
            Some(serde_json::json!(3))
        );
        assert_eq!(
            eval_one(
                "mvjoin",
                vec![
                    EvalExpression::Field("tags".to_string()),
                    EvalExpression::Literal(Value::String("|".to_string())),
                ],
                row.clone(),
            ),
            Some(serde_json::json!("a|b|c"))
        );
        assert_eq!(
            eval_one("array_join", vec![EvalExpression::Field("tags".to_string())], row),
            Some(serde_json::json!("a,b,c"))
        );
    }

    #[test]
    fn nan6432_strftime_and_conversion_aliases_evaluate_safely() {
        let eval_one = |name: &str, args: Vec<EvalExpression>, row: serde_json::Value| {
            let expr = EvalExpression::FunctionCall {
                name: name.to_string(),
                args,
            };
            evaluate_eval_expression(&expr, row.as_object().unwrap())
        };

        // 1. toIntOrZero / toInt32OrZero / toFloatOrZero / to_float_or_zero / to_float aliases
        //    including missing fields, null, NaN/Inf, and i32 bounds checking.
        for (func, input, expected) in [
            ("toIntOrZero", "42", serde_json::json!(42)),
            ("toIntOrZero", "not_int", serde_json::json!(0)),
            ("toIntOrZero", "NaN", serde_json::json!(0)),
            ("toIntOrZero", "inf", serde_json::json!(0)),
            ("toInt64OrZero", "-99", serde_json::json!(-99)),
            ("toInt64OrZero", "9999999999", serde_json::json!(9_999_999_999i64)),
            ("toInt32OrZero", "1234", serde_json::json!(1234)),
            ("toInt32OrZero", "2147483647", serde_json::json!(2_147_483_647)),
            ("toInt32OrZero", "-2147483648", serde_json::json!(-2_147_483_648)),
            ("toInt32OrZero", "9999999999", serde_json::json!(0)),
            ("to_int_or_zero", "7", serde_json::json!(7)),
            ("toFloatOrZero", "3.25", serde_json::json!(3.25)),
            ("toFloatOrZero", "bad", serde_json::json!(0.0)),
            ("toFloatOrZero", "NaN", serde_json::json!(0.0)),
            ("toFloatOrZero", "inf", serde_json::json!(0.0)),
            ("toFloatOrZero", "-inf", serde_json::json!(0.0)),
            ("toFloat64OrZero", "-0.5", serde_json::json!(-0.5)),
            ("to_float_or_zero", "9.5", serde_json::json!(9.5)),
            ("toFloat", "1.5", serde_json::json!(1.5)),
            ("to_float", "2.5", serde_json::json!(2.5)),
        ] {
            assert_eq!(
                eval_one(
                    func,
                    vec![EvalExpression::Literal(Value::String(input.to_string()))],
                    serde_json::json!({}),
                ),
                Some(expected),
                "{func}({input})"
            );
        }

        // Missing fields and explicit nulls coerce to 0 / 0.0 (never null).
        for (func, expected) in [
            ("toIntOrZero", serde_json::json!(0)),
            ("toInt64OrZero", serde_json::json!(0)),
            ("toInt32OrZero", serde_json::json!(0)),
            ("to_int_or_zero", serde_json::json!(0)),
            ("toFloatOrZero", serde_json::json!(0.0)),
            ("toFloat64OrZero", serde_json::json!(0.0)),
            ("to_float_or_zero", serde_json::json!(0.0)),
        ] {
            assert_eq!(
                eval_one(
                    func,
                    vec![EvalExpression::Field("does_not_exist".to_string())],
                    serde_json::json!({ "present_null": null }),
                ),
                Some(expected.clone()),
                "{func}(missing)"
            );
            assert_eq!(
                eval_one(
                    func,
                    vec![EvalExpression::Field("present_null".to_string())],
                    serde_json::json!({ "present_null": null }),
                ),
                Some(expected),
                "{func}(null)"
            );
        }
        // Numeric i32 overflow literal for toInt32OrZero -> 0
        assert_eq!(
            eval_one(
                "toInt32OrZero",
                vec![EvalExpression::Literal(Value::Number(9_999_999_999.0))],
                serde_json::json!({}),
            ),
            Some(serde_json::json!(0))
        );

        // 2. strftime / to_char(timestamp, format): RFC3339, ClickHouse timestamp, epoch sec/ms/us/ns,
        //    pre-2001 ms epoch (1e11 cutoff), and negative pre-1970 epochs.
        //    2023-11-14T23:14:21Z == 1_700_003_661 s == 1_700_003_661_000 ms
        let row = serde_json::json!({
            "rfc3339": "2023-11-14T23:14:21Z",
            "rfc3339_offset": "2023-11-15T01:14:21+02:00",
            "ch_ts": "2023-11-14 23:14:21.000000",
            "epoch_sec": 1_700_003_661i64,
            "epoch_sec_f": 1_700_003_661.0f64,
            "epoch_ms": 1_700_003_661_000i64,
            "epoch_ms_str": "1700003661000",
            "epoch_us": 1_700_003_661_000_000i64,
            "epoch_ns": 1_700_003_661_000_000_000i64,
            "epoch_ns_f": 1_700_003_661_000_000_000.0f64,
            "epoch_ns_str": "1700003661000000000",
            "pre_2001_ms": 946_684_800_000i64,
            "pre_1970_sec": -86_400i64,
            "pre_1970_ms": -315_619_200_000i64,
        });
        for field in [
            "rfc3339",
            "rfc3339_offset",
            "ch_ts",
            "epoch_sec",
            "epoch_sec_f",
            "epoch_ms",
            "epoch_ms_str",
            "epoch_us",
            "epoch_ns",
            "epoch_ns_f",
            "epoch_ns_str",
        ] {
            assert_eq!(
                eval_one(
                    "strftime",
                    vec![
                        EvalExpression::Field(field.to_string()),
                        EvalExpression::Literal(Value::String("%Y-%m-%d %H:%M:%S".to_string())),
                    ],
                    row.clone(),
                ),
                Some(serde_json::json!("2023-11-14 23:14:21")),
                "strftime({field})"
            );
        }
        // `to_char` alias parity
        assert_eq!(
            eval_one(
                "to_char",
                vec![
                    EvalExpression::Field("rfc3339".to_string()),
                    EvalExpression::Literal(Value::String("%Y-%m-%d".to_string())),
                ],
                row.clone(),
            ),
            Some(serde_json::json!("2023-11-14"))
        );
        // Pre-2001 millisecond epoch (`>= 1e11` cutoff, matching nano-spool) -> 2000-01-01
        assert_eq!(
            eval_one(
                "strftime",
                vec![
                    EvalExpression::Field("pre_2001_ms".to_string()),
                    EvalExpression::Literal(Value::String("%Y-%m-%d %H:%M:%S".to_string())),
                ],
                row.clone(),
            ),
            Some(serde_json::json!("2000-01-01 00:00:00"))
        );
        // Negative pre-1970 epoch seconds & milliseconds
        assert_eq!(
            eval_one(
                "strftime",
                vec![
                    EvalExpression::Field("pre_1970_sec".to_string()),
                    EvalExpression::Literal(Value::String("%Y-%m-%d %H:%M:%S".to_string())),
                ],
                row.clone(),
            ),
            Some(serde_json::json!("1969-12-31 00:00:00"))
        );
        assert_eq!(
            eval_one(
                "strftime",
                vec![
                    EvalExpression::Field("pre_1970_ms".to_string()),
                    EvalExpression::Literal(Value::String("%Y-%m-%d".to_string())),
                ],
                row.clone(),
            ),
            Some(serde_json::json!("1960-01-01"))
        );

        // Literal numeric epoch seconds & milliseconds (Value::Number is f64)
        assert_eq!(
            eval_one(
                "strftime",
                vec![
                    EvalExpression::Literal(Value::Number(1_700_003_661.0)),
                    EvalExpression::Literal(Value::String("%Y-%m-%d %H:%M".to_string())),
                ],
                serde_json::json!({}),
            ),
            Some(serde_json::json!("2023-11-14 23:14"))
        );
        assert_eq!(
            eval_one(
                "strftime",
                vec![
                    EvalExpression::Literal(Value::Number(1_700_003_661_000.0)),
                    EvalExpression::Literal(Value::String("%H".to_string())),
                ],
                serde_json::json!({}),
            ),
            Some(serde_json::json!("23"))
        );

        // 3. Invalid format specifiers, empty/overlong format strings, and expansion bombs return None without panic
        for bad_fmt in [
            "".to_string(),
            "%".to_string(),
            "%Q".to_string(),
            "%9999999Y".to_string(),
            "%Q%!%+%-%:::z".to_string(),
            "x".repeat(MAX_STRFTIME_FORMAT_BYTES + 1),
            "%c".repeat(40), // 80 bytes format -> ~960 bytes output (> 512 byte cap)
        ] {
            assert_eq!(
                eval_one(
                    "strftime",
                    vec![
                        EvalExpression::Field("rfc3339".to_string()),
                        EvalExpression::Literal(Value::String(bad_fmt.clone())),
                    ],
                    row.clone(),
                ),
                None,
                "invalid/pathological strftime format must return None without panicking: {bad_fmt:?}"
            );
        }

        // 4. Out-of-range / non-finite epoch values return None without panic
        for bad_ts in [
            EvalExpression::Literal(Value::Number(1e308)),
            EvalExpression::Literal(Value::Number(-1e308)),
            EvalExpression::Literal(Value::String("not-a-date".to_string())),
        ] {
            assert_eq!(
                eval_one(
                    "strftime",
                    vec![bad_ts, EvalExpression::Literal(Value::String("%Y".to_string()))],
                    serde_json::json!({}),
                ),
                None
            );
        }

        // 5. Tight EvalStringBudget trips cleanly on strftime output
        let mut tight = EvalStringBudget::new(8, 8, 8);
        let expr = EvalExpression::FunctionCall {
            name: "strftime".to_string(),
            args: vec![
                EvalExpression::Field("rfc3339".to_string()),
                EvalExpression::Literal(Value::String("%Y-%m-%d %H:%M:%S".to_string())),
            ],
        };
        assert_eq!(
            evaluate_eval_expression_with_budget(&expr, row.as_object().unwrap(), &mut tight),
            None
        );
        assert!(tight.is_exceeded(), "strftime must charge EvalStringBudget");
    }
}

/// NAN-4303: one `+` operand as the text ClickHouse `toString` gives it
/// (integral numbers without a fraction); NULL makes the result NULL.
pub(super) fn plus_text(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(match n.as_f64() {
            Some(f) if f.fract() == 0.0 && f.abs() < 1e15 => format!("{}", f as i64),
            _ => n.to_string(),
        }),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}
