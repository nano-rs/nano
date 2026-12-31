// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pretty-print implementations for eval expressions and aggregations.

use super::super::ast::*;
use super::helpers::{npl_field_only, npl_name, npl_quoted_literal};
use super::PrettyPrint;

impl PrettyPrint for EvalExpression {
    fn pretty_print(&self) -> String {
        print_eval(self, 0)
    }
}

/// Binding strength of an eval node, loosest first, mirroring the parser's
/// `logical_or > logical_and > not > comparison > additive > multiplicative >
/// concat > primary` ladder.
const LEVEL_NOT: u8 = 3;
/// The level `eval_operand_expression` parses: the right side of a `where`
/// comparison.
pub(super) const LEVEL_ADDITIVE: u8 = 5;
const LEVEL_PRIMARY: u8 = 8;

fn binary_level(op: BinaryOperator) -> u8 {
    match op {
        BinaryOperator::Or => 1,
        BinaryOperator::And => 2,
        BinaryOperator::Eq
        | BinaryOperator::Ne
        | BinaryOperator::Gt
        | BinaryOperator::Lt
        | BinaryOperator::Gte
        | BinaryOperator::Lte
        | BinaryOperator::Contains
        | BinaryOperator::Like => 4,
        BinaryOperator::Add | BinaryOperator::Sub => LEVEL_ADDITIVE,
        BinaryOperator::Mul | BinaryOperator::Div | BinaryOperator::Mod => 6,
        BinaryOperator::Concat => 7,
    }
}

/// Print `expr` where the grammar expects something binding at least as
/// tightly as `min_level`, adding parentheses when it binds looser. Without
/// them `(a + b) * c` printed as `a + b * c`, a different query.
pub(super) fn print_eval(expr: &EvalExpression, min_level: u8) -> String {
    print_eval_at(expr, Place { min_level, below_not: false, before_dot: false })
}

/// Print the operand of a `where` comparison (`eval_operand_expression`).
pub(super) fn print_eval_operand(expr: &EvalExpression) -> String {
    print_eval_at(expr, Place { min_level: LEVEL_ADDITIVE, below_not: true, before_dot: false })
}

/// Where in the grammar an eval node is printed.
#[derive(Clone, Copy)]
struct Place {
    min_level: u8,
    /// The text starts at a rule below the unary NOT, so `not(x)` there is an
    /// ordinary call. Elsewhere `not(x) = y` reads as `NOT ((x) = y)`.
    below_not: bool,
    /// A `.` follows, which `unmapped."a b"` would take as part of its path.
    before_dot: bool,
}

fn print_eval_at(expr: &EvalExpression, place: Place) -> String {
    // NAN-4917: guarded recursion point.
    crate::query::complexity::ensure_sufficient_stack(|| {
        let (level, body) = match expr {
            EvalExpression::Field(name) => {
                let printed = npl_field_only(name);
                if place.before_dot && printed.ends_with('"') {
                    (LEVEL_PRIMARY, format!("({printed})"))
                } else {
                    (LEVEL_PRIMARY, printed)
                }
            }
            EvalExpression::Literal(value) => (LEVEL_PRIMARY, print_eval_literal(value)),
            EvalExpression::BinaryOp { left, op, right } => {
                let level = binary_level(*op);
                // In parentheses this node starts and ends a new expression.
                let bare = level >= place.min_level;
                let left_str = print_eval_at(left, Place {
                    min_level: level,
                    below_not: bare && place.below_not,
                    before_dot: *op == BinaryOperator::Concat,
                });
                // The parser folds every chain to the left.
                let right_str = print_eval_at(right, Place {
                    min_level: level + 1,
                    below_not: level > LEVEL_NOT,
                    before_dot: bare && place.before_dot,
                });
                (level, format!("{} {} {}", left_str, op.as_str(), right_str))
            }
            EvalExpression::FunctionCall { name, args } => {
                let arg_strs = args
                    .iter()
                    .map(|a| print_eval(a, 0))
                    .collect::<Vec<_>>()
                    .join(", ");
                // `not(x)` reads back through the unary NOT, which binds
                // looser than a comparison.
                let level = if !place.below_not
                    && args.len() == 1
                    && name.eq_ignore_ascii_case("not")
                {
                    LEVEL_NOT
                } else {
                    LEVEL_PRIMARY
                };
                (level, format!("{}({})", print_function_name(name), arg_strs))
            }
        };
        if level < place.min_level {
            format!("({body})")
        } else {
            body
        }
    })
}

/// Always quote string literals to distinguish them from field names.
/// NAN-2006: never emit the no-op `\"` escape (the parser has no working
/// backslash escape, NAN-1157) — `npl_quoted_literal` picks a delimiter the
/// literal cannot terminate, so an eval literal cannot break out of the gate's
/// pretty_print -> re-parse round-trip.
fn print_eval_literal(value: &Value) -> String {
    match value {
        Value::String(s) => super::helpers::npl_quoted_literal(s),
        Value::Regex(pattern) => {
            let text = super::helpers::npl_regex_literal(pattern);
            // After a space, `//` and `/*` start a comment.
            if text.starts_with("//") || text.starts_with("/*") {
                format!("({text})")
            } else {
                text
            }
        }
        _ => value.to_string(),
    }
}

/// A function name is `[alphanumeric _]+` in every grammar position, so any
/// other character cannot have come from the parser and is dropped.
pub(super) fn print_function_name(name: &str) -> String {
    name.chars().filter(|c| c.is_alphanumeric() || *c == '_').collect()
}

impl PrettyPrint for Aggregation {
    fn pretty_print(&self) -> String {
        let field_str = if let Some(expr) = &self.field_expr {
            let text = expr.pretty_print();
            // Alone, a name, a string or `true` is the FIELD, and `eval` opens the
            // conditional form.
            let alone = matches!(
                expr,
                EvalExpression::Field(_)
                    | EvalExpression::Literal(Value::String(_) | Value::Bool(_))
            );
            if alone || starts_with_eval(&text) { format!("({text})") } else { text }
        } else {
            match self.field.as_deref() {
                // `sum(evaluation)` reads `eval` as the conditional form.
                Some(f) if starts_with_eval(f) => npl_quoted_literal(f),
                Some(f) => npl_name(f),
                None => String::new(),
            }
        };

        // Handle percentile specially since it has a parameter
        let base = match self.func {
            // `percentile(x, N)` takes only a name. The shorthand takes the
            // conditional and expression forms.
            AggFunc::Percentile(pct) if self.condition.is_some() => format!(
                "p{}(eval({}))",
                pct,
                self.condition
                    .as_ref()
                    .map(|c| c.pretty_print())
                    .unwrap_or_default()
            ),
            AggFunc::Percentile(pct) if self.field_expr.is_some() || self.field.is_none() => {
                format!("p{}({})", pct, field_str)
            }
            AggFunc::Percentile(pct) => format!("percentile({}, {})", field_str, pct),
            // NAN-1528: histogram_quantile carries a percentile arg too; emit it
            // so the query round-trips (parser expects `histogram_quantile(f, N)`).
            AggFunc::HistogramQuantile(pct) => {
                format!("histogram_quantile({}, {})", field_str, pct)
            }
            // NAN-2361: a CONDITIONAL aggregation must round-trip its predicate.
            //
            // This printed `func(field)` and dropped `condition` entirely, so
            // `count(eval(<predicate>))` serialized back to a bare `count()`.
            // That is not cosmetic: the lake path pretty-prints the AST to nPL
            // and sends THAT to the worker, so the predicate never reached
            // storage and every conditional aggregate silently returned the
            // unconditional result. Measured live on 2,345 proxy events,
            // `count(eval(query.hostname=<value>))` returned 2,345 for a column
            // NULL on all of them — the worker was correct, it was simply asked
            // the wrong question. Every layer downstream (parser, ClickHouse
            // codegen, lake compiler) already handled the condition properly;
            // the loss happened here, on the way out.
            _ if self.condition.is_some() => {
                // Safe to unwrap: guarded by the match arm.
                let condition = self
                    .condition
                    .as_ref()
                    .expect("condition present in this arm");
                format!("{}(eval({}))", self.func.as_str(), condition.pretty_print())
            }
            _ => format!("{}({})", self.func.as_str(), field_str),
        };

        match &self.alias {
            // No literal holds both kinds of quote, so nobody typed this alias:
            // it is the name the parser gives `p90(…)` on its own.
            Some(alias)
                if alias.contains('"') && alias.contains('\'') && !alias.starts_with("unmapped.") =>
            {
                base
            }
            // NAN-4279: a display-name alias (`dc(a)`) or one written quoted
            // (`as "Total Bytes"`) must stay quoted to re-parse; the lake
            // sends the printed query to the worker.
            Some(alias) if !is_plain_alias(alias) => {
                format!("{} as {}", base, super::helpers::npl_quoted_name(alias))
            }
            Some(alias) => format!("{} as {}", base, alias),
            None => base,
        }
    }
}

fn starts_with_eval(name: &str) -> bool {
    name.get(..4).is_some_and(|head| head.eq_ignore_ascii_case("eval"))
}

/// An alias the parser reads back as a bare `field_name`.
fn is_plain_alias(alias: &str) -> bool {
    alias.split('.').all(|segment| {
        segment
            .chars()
            .next()
            .is_some_and(|c| c == '_' || c.is_alphabetic())
            && segment.chars().all(|c| c == '_' || c.is_alphanumeric())
    })
}

#[cfg(test)]
mod nan2361_tests {
    use super::*;
    use crate::query::parse_query;

    #[test]
    fn nan2361_conditional_aggregation_round_trips_its_predicate() {
        let printed = parse_query(r#"* | stats count(eval(status="error")) as errors"#)
            .expect("parses").pretty_print();
        assert!(printed.contains("eval("), "predicate dropped: {printed}");
        let plain = parse_query("* | stats count() as c").expect("parses").pretty_print();
        assert!(!plain.contains("eval("));
    }
}
