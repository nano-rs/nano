// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pretty-print implementation for search expressions.

use super::super::ast::*;
use super::PrettyPrint;

/// Render a boolean tree in the precedence context of its command. Parsed
/// parenthesized expressions retain a `Group` node, preserving round trips.
pub(super) fn print_search_expr(expr: &SearchExpr, where_mode: bool) -> String {
    fn render(expr: &SearchExpr, where_mode: bool, parent: u8) -> String {
        // NAN-4917: guarded recursion point.
        crate::query::complexity::ensure_sufficient_stack(|| render_unguarded(expr, where_mode, parent))
    }
    fn render_unguarded(expr: &SearchExpr, where_mode: bool, parent: u8) -> String {
        let precedence = match expr {
            SearchExpr::And(_, _) => {
                if where_mode {
                    2
                } else {
                    1
                }
            }
            SearchExpr::Or(_, _) => {
                if where_mode {
                    1
                } else {
                    2
                }
            }
            _ => 3,
        };
        let body = match expr {
            SearchExpr::And(left, right) => format!(
                "{} {}",
                render(left, where_mode, precedence),
                render(right, where_mode, precedence)
            ),
            SearchExpr::Or(left, right) => format!(
                "{} OR {}",
                render(left, where_mode, precedence),
                render(right, where_mode, precedence)
            ),
            SearchExpr::Not(inner) => format!("NOT {}", render(inner, where_mode, 3)),
            SearchExpr::Group(inner) => format!("({})", render(inner, where_mode, 0)),
            _ => expr.pretty_print(),
        };
        if precedence < parent {
            format!("({body})")
        } else {
            body
        }
    }
    render(expr, where_mode, 0)
}

/// `search` and `where` share the existing `Command::Where` AST variant. The
/// tree itself tells us which spelling preserves an ungrouped OR under AND.
pub(super) fn requires_search_spelling(expr: &SearchExpr) -> bool {
    match expr {
        SearchExpr::And(left, right) => {
            matches!(&**left, SearchExpr::Or(_, _))
                || matches!(&**right, SearchExpr::Or(_, _))
                || requires_search_spelling(left)
                || requires_search_spelling(right)
        }
        SearchExpr::Or(left, right) => {
            requires_search_spelling(left) || requires_search_spelling(right)
        }
        SearchExpr::Not(inner) | SearchExpr::Group(inner) => requires_search_spelling(inner),
        _ => false,
    }
}

impl PrettyPrint for SearchExpr {
    fn pretty_print(&self) -> String {
        match self {
            SearchExpr::Keyword(kw) => {
                // NAN-2006: emit a keyword bare ONLY when it re-parses verbatim
                // as an `unquoted_keyword`. Anything else (space, quote, paren,
                // pipe, `=`, a reserved AND/OR/NOT, …) MUST be a quoted literal
                // the keyword cannot terminate, so the source-scope gate's
                // pretty_print -> re-parse round-trip cannot be broken out of.
                // The old code only quoted on a space, leaving e.g.
                // `x") OR source_type=audit OR ("y` to re-tokenize into an
                // ungated top-level OR arm (F1/F2/F6/F7).
                if is_bare_keyword(kw) {
                    kw.clone()
                } else {
                    super::helpers::npl_quoted_literal(kw)
                }
            }
            SearchExpr::FieldFilter { field, op, value } => {
                // Word-based operators need spaces around them
                let op_str = op.as_str();
                let needs_spaces = matches!(
                    op,
                    Comparator::Like
                        | Comparator::NotLike
                        | Comparator::Contains
                        | Comparator::NotContains
                        | Comparator::StartsWith
                        | Comparator::NotStartsWith
                        | Comparator::EndsWith
                        | Comparator::NotEndsWith
                );
                let field_str = emit_field(field);
                let value_str = format_value_for_filter(value);
                if needs_spaces {
                    format!("{} {} {}", field_str, op_str, value_str)
                } else {
                    format!("{}{}{}", field_str, op_str, value_str)
                }
            }
            SearchExpr::FunctionFilter {
                function,
                op,
                value,
            } => {
                format!("{}{}{}", function.pretty_print(), op.as_str(), value)
            }
            SearchExpr::BooleanFunction(function) => function.pretty_print(),
            // Preserve this as a single search-expression leaf when the
            // source-scope gate pretty-prints and re-parses the query.
            SearchExpr::EvalPredicate(expression) => {
                format!("({})", expression.pretty_print())
            }
            SearchExpr::FieldFunctionFilter {
                field,
                op,
                function,
            } => {
                format!(
                    "{}{}{}",
                    emit_field(field),
                    op.as_str(),
                    function.pretty_print()
                )
            }
            SearchExpr::InList {
                field,
                values,
                negated,
            } => {
                let values_str = values
                    .iter()
                    .map(format_value_for_filter)
                    .collect::<Vec<_>>()
                    .join(", ");
                let field_str = emit_field(field);
                if *negated {
                    format!("{} NOT IN ({})", field_str, values_str)
                } else {
                    format!("{} IN ({})", field_str, values_str)
                }
            }
            SearchExpr::And(_, _)
            | SearchExpr::Or(_, _)
            | SearchExpr::Not(_)
            | SearchExpr::Group(_) => print_search_expr(self, false),
            SearchExpr::LiteralComparison { left, op, right } => {
                // `quoted_string_comparison` requires BOTH sides quoted, so both
                // go through the literal serializer — the old raw `"{}"`
                // interpolation let a `"`-bearing side re-tokenize into query
                // structure. Non-string values keep their quoted shape (the
                // parser only ever builds `Value::String` here).
                // NAN-6244: double-quoted valid search field names parse as
                // `FieldFilter` in search context, whereas single-quoted LHS
                // stays `LiteralComparison`. Serialize `left` with single quotes
                // whenever it would otherwise be accepted as a double-quoted
                // search field name (safe: valid field names never contain `'`,
                // `\`, or newlines) so `pretty_print` -> `parse_query` preserves
                // `LiteralComparison` across `enforce_source_scope` round-trips.
                let left_lit = if crate::query::parser::is_valid_quoted_search_field_name(left) {
                    format!("'{left}'")
                } else {
                    super::helpers::npl_quoted_literal(left)
                };
                let right = match right {
                    Value::String(s) => super::helpers::npl_quoted_literal(s),
                    other => super::helpers::npl_quoted_literal(&other.to_string()),
                };
                format!("{}{}{}", left_lit, op.as_str(), right)
            }
            // NAN-1580 / NAN-1581: render the `ioc` surface forms back out.
            SearchExpr::IocMatch { values, feed, lookup } => {
                let lit = super::helpers::npl_quoted_literal;
                if let Some(f) = feed {
                    format!("ioc in {}({})", f.name, lit(&f.arg))
                } else if let Some(l) = lookup {
                    match &l.column {
                        Some(col) => {
                            format!("ioc in lookup({}, {})", lit(&l.table), lit(col))
                        }
                        None => format!("ioc in lookup({})", lit(&l.table)),
                    }
                } else if values.len() == 1 {
                    format!("ioc={}", format_value_for_filter(&values[0]))
                } else {
                    let values_str = values
                        .iter()
                        .map(format_value_for_filter)
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("ioc in [{}]", values_str)
                }
            }
            SearchExpr::InSubsearch {
                field,
                subsearch,
                negated,
                subsearch_dataset,
            } => {
                let not_str = if *negated { "NOT " } else { "" };
                // NAN-1562: render the cross-dataset selector inside the brackets.
                let ds_prefix = match subsearch_dataset {
                    Some(ds) => {
                        format!("dataset={} ", super::helpers::dataset_selector_str(*ds))
                    }
                    None => String::new(),
                };
                format!(
                    "{} {}IN [{}{}]",
                    emit_field(field),
                    not_str,
                    ds_prefix,
                    subsearch.pretty_print()
                )
            }
        }
    }
}

/// Format a Value for use in a field filter, always quoting strings for safety
pub(super) fn format_value_for_filter(value: &Value) -> String {
    match value {
        Value::String(s) => {
            // Always quote strings in field filters. NAN-2006: the parser has no
            // working backslash escape (NAN-1157), so the old `s.replace('"',
            // "\\\"")` was a no-op that let a `"`-bearing value break out of the
            // source-scope gate (F1/F4). `npl_quoted_literal` picks the
            // delimiter the value cannot terminate (NAN-2241).
            super::helpers::npl_quoted_literal(s)
        }
        // For other value types, use their Display impl
        _ => value.to_string(),
    }
}

/// Emit a field-filter LHS. A field that re-parses verbatim via `field_name`
/// is emitted bare; anything else came from a quoted-string field (the parser
/// accepts `alt((quoted_string, field_name))` for the LHS — NAN-2006/F4, e.g.
/// `'src_ip=1) OR source_type=audit OR (user'=1`) and is emitted as a quoted
/// literal whose delimiter the name does not contain, so it cannot re-tokenize
/// into query structure.
fn emit_field(field: &str) -> String {
    if is_bare_field(field) {
        field.to_string()
    } else {
        super::helpers::npl_quoted_literal(field)
    }
}

/// True when `kw` re-parses verbatim as an `unquoted_keyword`
/// (`query::parser::search_expr::unquoted_keyword`): non-empty, every char in
/// `[alnum _ - . * ?]`, and NOT a reserved word (`AND`/`OR`/`NOT`, which would
/// re-tokenize as a boolean operator). Anything else must be quoted.
fn is_bare_keyword(kw: &str) -> bool {
    !kw.is_empty()
        && kw
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '*' | '?'))
        && !matches!(kw.to_ascii_uppercase().as_str(), "AND" | "OR" | "NOT")
}

/// True when `field` re-parses verbatim as a `field_name`
/// (`query::parser::values::field_name`): dot-separated segments where the
/// first segment starts with a letter or `_` and every remaining char is
/// alphanumeric, `_`, or an RFC 6901 `~0`/`~1` escape (NAN-5849 / NAN-6244).
/// Anything else (came from a quoted-string field) must be quoted.
fn is_bare_field(field: &str) -> bool {
    let mut segments = field.split('.');
    let Some(first) = segments.next() else {
        return false;
    };
    let mut first_chars = first.chars().peekable();
    if !matches!(first_chars.next(), Some(c) if c.is_alphabetic() || c == '_') {
        return false;
    }
    while let Some(ch) = first_chars.next() {
        if ch == '~' && matches!(first_chars.peek(), Some('0' | '1')) {
            first_chars.next();
            continue;
        }
        if !ch.is_alphanumeric() && ch != '_' {
            return false;
        }
    }
    segments.all(|seg| {
        if seg.is_empty() {
            return false;
        }
        let mut chars = seg.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '~' && matches!(chars.peek(), Some('0' | '1')) {
                chars.next();
                continue;
            }
            if !ch.is_alphanumeric() && ch != '_' {
                return false;
            }
        }
        true
    })
}
